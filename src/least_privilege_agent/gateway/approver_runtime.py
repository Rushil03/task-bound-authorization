"""Explicit approver listener with a reloaded, trusted eligibility directory."""

import ipaddress
from pathlib import Path
from typing import Annotated

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Identifier, StrictModel, VersionedModel
from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.gateway.approver_control import (
    ApproverControl,
    ApproverCredentials,
    ApproverKey,
    create_approver_app,
)
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.tools.runtime import read_secret


class ApproverEntry(VersionedModel):
    actor_id: Identifier
    role: Identifier
    workflow_ids: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=4)]
    active: bool

    @model_validator(mode="after")
    def unique_workflows(self):
        if len(set(self.workflow_ids)) != len(self.workflow_ids):
            raise ValueError("duplicate approver workflow")
        return self


class ApproverDirectory(VersionedModel):
    entries: Annotated[tuple[ApproverEntry, ...], Field(max_length=128)]

    @model_validator(mode="after")
    def unique_entries(self):
        if len({(entry.actor_id, entry.role) for entry in self.entries}) != len(self.entries):
            raise ValueError("duplicate approver identity and role")
        return self

    def eligible(self, actor_id: str, role: str, workflow_id: str) -> bool:
        return any(
            entry.actor_id == actor_id
            and entry.role == role
            and workflow_id in entry.workflow_ids
            and entry.active
            for entry in self.entries
        )


class ApproverSettings(StrictModel):
    control_database_path: Path
    directory_path: Path
    approver_key_path: Path
    approver_issuer: str = Field(min_length=1, max_length=256)
    approver_key_id: Identifier
    host: str = "127.0.0.1"
    port: int = Field(default=8081, ge=1, le=65535)

    @model_validator(mode="after")
    def explicit_paths_and_host(self):
        if not all(
            path.is_absolute()
            for path in (self.control_database_path, self.directory_path, self.approver_key_path)
        ):
            raise ValueError("approver runtime paths must be absolute")
        ipaddress.ip_address(self.host)
        return self


def load_approver_runtime(config_path: Path, *, clock=None):
    """Reload eligibility on each request so a changed directory fails closed."""
    if not config_path.is_absolute():
        raise ValueError("startup requires an absolute configuration path")
    settings = parse_wire(ApproverSettings, config_path.read_bytes())
    if not settings.control_database_path.is_file():
        raise ValueError("pre-provisioned control database is missing")
    parse_wire(ApproverDirectory, settings.directory_path.read_bytes())
    secret = read_secret(settings.approver_key_path)
    store = ControlStore(settings.control_database_path)
    with store.transaction() as connection:
        connection.execute("SELECT run_id FROM runs LIMIT 1").fetchone()

    def eligible(actor_id: str, role: str, workflow_id: str) -> bool:
        directory = parse_wire(ApproverDirectory, settings.directory_path.read_bytes())
        return directory.eligible(actor_id, role, workflow_id)

    app = create_approver_app(
        ApproverControl(store=store, eligible=eligible, clock=clock),
        ApproverCredentials(
            issuer=settings.approver_issuer,
            key=ApproverKey(settings.approver_key_id, secret),
            clock=clock,
        ),
    )
    return app, settings
