"""Controller listener from existing run state and metadata-only tool authority."""

import ipaddress
import sqlite3
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import Field, field_validator

from least_privilege_agent.contracts.base import Identifier, StrictModel
from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.catalog import load_catalog
from least_privilege_agent.identity.control import (
    Controller,
    ControllerCredentials,
    ControllerKey,
    create_control_app,
)
from least_privilege_agent.identity.credentials import AgentCredentials, AgentKey
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import load_workflow_catalog
from least_privilege_agent.policy.binding import snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from least_privilege_agent.tools.auth import MetadataServiceIssuer, ServiceKey
from least_privilege_agent.tools.runtime import read_secret


class ControllerSettings(StrictModel):
    control_database_path: Path
    principal_catalog_path: Path
    workflow_catalog_path: Path
    risk_policy_path: Path
    controller_key_path: Path
    task_key_path: Path
    baseline_key_path: Path
    metadata_key_path: Path
    controller_issuer: str = Field(min_length=1, max_length=256)
    controller_key_id: Identifier
    agent_issuer: str = Field(min_length=1, max_length=256)
    task_key_id: Identifier
    baseline_key_id: Identifier
    tool_issuer: str = Field(min_length=1, max_length=256)
    tool_subject: Identifier
    metadata_key_id: Identifier
    tool_base_url: str
    operation_timeout_seconds: int = Field(ge=1, le=300)
    host: str = "127.0.0.1"
    port: int = Field(default=8083, ge=1, le=65535)

    @field_validator(
        "control_database_path",
        "principal_catalog_path",
        "workflow_catalog_path",
        "risk_policy_path",
        "controller_key_path",
        "task_key_path",
        "baseline_key_path",
        "metadata_key_path",
    )
    @classmethod
    def absolute_path(cls, value):
        if not value.is_absolute():
            raise ValueError("controller runtime paths must be absolute")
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


def load_controller_runtime(config_path: Path, *, client=None, clock=None):
    """Bind current trusted state before exposing controller commands."""
    if not config_path.is_absolute():
        raise ValueError("startup requires an absolute configuration path")
    settings = parse_wire(ControllerSettings, config_path.read_bytes())
    if not settings.control_database_path.is_file():
        raise ValueError("pre-provisioned control database is missing")
    secrets = {
        name: read_secret(path)
        for name, path in (
            ("controller", settings.controller_key_path),
            ("task", settings.task_key_path),
            ("baseline", settings.baseline_key_path),
            ("metadata", settings.metadata_key_path),
        )
    }
    if len(set(secrets.values())) != len(secrets):
        raise ValueError("controller runtime keys must be distinct")
    if (
        len(
            {
                settings.controller_key_id,
                settings.task_key_id,
                settings.baseline_key_id,
                settings.metadata_key_id,
            }
        )
        != 4
    ):
        raise ValueError("controller runtime key IDs must be distinct")
    principals = load_catalog(settings.principal_catalog_path)
    workflows = load_workflow_catalog(settings.workflow_catalog_path)
    risk = load_risk_policy(settings.risk_policy_path)
    snapshot = snapshot_policy(
        workflows, risk, operation_timeout_seconds=settings.operation_timeout_seconds
    )
    store = ControlStore(settings.control_database_path)
    with store.transaction() as connection:
        for row in connection.execute("SELECT run_id FROM runs"):
            run, _, _ = store.current_run_in(connection, row["run_id"])
            if run.active and run.policy_hash != snapshot.policy_hash:
                raise ValueError("active run differs from controller policy snapshot")
    metadata_issuer = MetadataServiceIssuer(
        issuer=settings.tool_issuer,
        subject=settings.tool_subject,
        key=ServiceKey(settings.metadata_key_id, secrets["metadata"]),
        clock=clock,
    )
    own_client = client is None
    if client is None:
        client = httpx.Client(base_url=settings.tool_base_url, timeout=5, trust_env=False)

    def fetch_metadata(run_id, selection):
        result = client.post(
            "/v1/metadata",
            content=canonical_bytes(selection),
            headers={
                "Authorization": "Bearer " + metadata_issuer.issue(run_id),
                "Content-Type": "application/json",
            },
        )
        if result.status_code != 200:
            raise ValueError("trusted tool metadata is unavailable")
        return parse_wire(MetadataResponse, result.content)

    try:
        agents = AgentCredentials(
            issuer=settings.agent_issuer,
            task_key=AgentKey(settings.task_key_id, secrets["task"]),
            baseline_key=AgentKey(settings.baseline_key_id, secrets["baseline"]),
            store=store,
            principals=principals,
            clock=clock,
        )
        controller = Controller(
            store=store,
            principals=principals,
            workflows=workflows,
            fetch_metadata=fetch_metadata,
            agent_credentials=agents,
            clock=clock,
        )
        app = create_control_app(
            controller,
            ControllerCredentials(
                issuer=settings.controller_issuer,
                key=ControllerKey(settings.controller_key_id, secrets["controller"]),
                clock=clock,
            ),
        )
        if own_client:
            app.state.metadata_client = client
        return app, settings
    except sqlite3.Error, ValueError, RuntimeError:
        if own_client:
            client.close()
        raise
