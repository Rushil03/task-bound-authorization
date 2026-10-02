"""Explicit gateway startup from pre-provisioned state and owner-only keys."""

import ipaddress
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import Field, field_validator

from least_privilege_agent.contracts.base import Identifier, Mode, StrictModel
from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.gateway.baseline_action import BaselineActionOrchestrator
from least_privilege_agent.gateway.recovery_state import run_has_unresolved_in
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.gateway.tool_dispatch import ToolClient, ToolDispatcher
from least_privilege_agent.identity.catalog import load_catalog
from least_privilege_agent.identity.credentials import AgentCredentials, AgentKey
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.auth import GatewayServiceIssuer, ServiceKey
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.runtime import read_secret


class GatewaySettings(StrictModel):
    control_database_path: Path
    business_database_path: Path
    principal_catalog_path: Path
    workflow_catalog_path: Path
    risk_policy_path: Path
    task_key_path: Path
    baseline_key_path: Path
    tool_gateway_key_path: Path
    agent_issuer: str = Field(min_length=1, max_length=256)
    task_key_id: Identifier
    baseline_key_id: Identifier
    tool_issuer: str = Field(min_length=1, max_length=256)
    tool_subject: Identifier
    tool_gateway_key_id: Identifier
    tool_base_url: str
    configuration: Mode
    operation_timeout_seconds: int = Field(ge=1, le=300)
    per_operation_result_bytes: int = Field(ge=1, le=60_000)
    host: str = "127.0.0.1"
    port: int = Field(default=8080, ge=1, le=65535)

    @field_validator(
        "control_database_path",
        "business_database_path",
        "principal_catalog_path",
        "workflow_catalog_path",
        "risk_policy_path",
        "task_key_path",
        "baseline_key_path",
        "tool_gateway_key_path",
    )
    @classmethod
    def absolute_path(cls, value):
        if not value.is_absolute():
            raise ValueError("gateway runtime paths must be absolute")
        return value

    @field_validator("host")
    @classmethod
    def literal_ip(cls, value):
        ipaddress.ip_address(value)
        return value

    @field_validator("tool_base_url")
    @classmethod
    def service_origin(cls, value):
        parsed = urlsplit(value)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or not parsed.port
        ):
            raise ValueError("tool base URL must be an explicit service origin")
        return value


def load_gateway_runtime(config_path: Path):
    """Start only when trusted state exists and every recovery barrier is clear."""
    if not config_path.is_absolute():
        raise ValueError("startup requires an absolute configuration path")
    settings = parse_wire(GatewaySettings, config_path.read_bytes())
    for path in (settings.control_database_path, settings.business_database_path):
        if not path.is_file():
            raise ValueError("pre-provisioned gateway database is missing")
    task_secret = read_secret(settings.task_key_path)
    baseline_secret = read_secret(settings.baseline_key_path)
    gateway_secret = read_secret(settings.tool_gateway_key_path)
    if len({task_secret, baseline_secret, gateway_secret}) != 3:
        raise ValueError("gateway runtime keys must be distinct")
    principals = load_catalog(settings.principal_catalog_path)
    workflows = load_workflow_catalog(settings.workflow_catalog_path)
    risk = load_risk_policy(settings.risk_policy_path)
    snapshot = snapshot_policy(
        workflows, risk, operation_timeout_seconds=settings.operation_timeout_seconds
    )
    control = ControlStore(settings.control_database_path)
    business = Database(settings.business_database_path)
    with business.connect() as connection:
        connection.execute("SELECT run_id FROM runs LIMIT 1").fetchone()
    credentials = AgentCredentials(
        issuer=settings.agent_issuer,
        task_key=AgentKey(settings.task_key_id, task_secret),
        baseline_key=AgentKey(settings.baseline_key_id, baseline_secret),
        store=control,
        principals=principals,
    )
    issuer = GatewayServiceIssuer(
        issuer=settings.tool_issuer,
        subject=settings.tool_subject,
        key=ServiceKey(settings.tool_gateway_key_id, gateway_secret),
    )
    client = httpx.Client(base_url=settings.tool_base_url, timeout=5, trust_env=False)
    dispatcher = ToolDispatcher(control, ToolClient(client, issuer.issue, timeout_seconds=5))
    try:
        with control.transaction() as connection:
            run_ids = [row["run_id"] for row in connection.execute("SELECT run_id FROM runs")]
            for run_id in run_ids:
                run, _, _ = control.current_run_in(connection, run_id)
                if run.active and (
                    run.configuration != settings.configuration
                    or run.policy_hash != snapshot.policy_hash
                ):
                    raise ValueError("active run differs from gateway runtime configuration")
        for run_id in run_ids:
            dispatcher.recover_run(run_id)
        with control.transaction() as connection:
            if any(run_has_unresolved_in(connection, run_id) for run_id in run_ids):
                raise ValueError("gateway recovery is incomplete")
        orchestrator_type = (
            TaskActionOrchestrator
            if settings.configuration == "TASK_BOUND"
            else BaselineActionOrchestrator
        )
        orchestrator = orchestrator_type(
            control, business, credentials, workflows, risk, snapshot, dispatcher
        )

        def readiness() -> bool:
            try:
                if (
                    load_catalog(settings.principal_catalog_path).catalog_hash
                    != principals.catalog_hash
                ):
                    return False
                current_policy = snapshot_policy(
                    load_workflow_catalog(settings.workflow_catalog_path),
                    load_risk_policy(settings.risk_policy_path),
                    operation_timeout_seconds=settings.operation_timeout_seconds,
                )
                if current_policy.policy_hash != snapshot.policy_hash:
                    return False
                with business.connect() as connection:
                    connection.execute("SELECT run_id FROM runs LIMIT 1").fetchone()
                with control.transaction() as connection:
                    for row in connection.execute("SELECT run_id FROM runs"):
                        run_id = row["run_id"]
                        run, _, _ = control.current_run_in(connection, run_id)
                        if run.active and (
                            run.configuration != settings.configuration
                            or run.policy_hash != snapshot.policy_hash
                        ):
                            return False
                        if run_has_unresolved_in(connection, run_id):
                            return False
                return True
            except OSError, ValueError, RuntimeError, sqlite3.Error:
                return False

        return create_app(
            orchestrator,
            per_operation_result_bytes=settings.per_operation_result_bytes,
            readiness=readiness,
        ), settings
    except sqlite3.Error, ValueError, RuntimeError:
        client.close()
        raise
