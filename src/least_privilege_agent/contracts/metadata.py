"""Bounded scope facts for trusted task creation, never an agent tool response."""

from typing import Annotated, Literal

from pydantic import Field, model_validator

from .actions import Email, FieldName
from .base import Identifier, PositiveCount, ResourceID, Sensitivity, StrictModel, VersionedModel


class MetadataRequest(VersionedModel):
    resources: Annotated[tuple[ResourceID, ...], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def unique_business_records(self):
        if len(set(self.resources)) != len(self.resources):
            raise ValueError("duplicate metadata resource")
        if any(resource.startswith("collection:") for resource in self.resources):
            raise ValueError("collection metadata cannot create task scope")
        return self


class ScopeFacts(StrictModel):
    customer: ResourceID | None = None
    employee: ResourceID | None = None
    vendor: ResourceID | None = None
    manager: ResourceID | None = None
    policy_file: ResourceID | None = None
    identity: ResourceID | None = None
    contact_email: Email | None = None
    requested_role: Identifier | None = None
    status: Identifier | None = None


class MetadataRecord(VersionedModel):
    resource: ResourceID
    kind: Literal[
        "ticket", "customer", "employee", "payroll", "vendor", "invoice", "identity", "file"
    ]
    version: PositiveCount
    relationship_version: PositiveCount
    owner: Identifier
    department: Identifier
    sensitivity: Sensitivity
    field_sensitivity: dict[FieldName, Sensitivity]
    relationships: tuple[ResourceID, ...]
    facts: ScopeFacts

    @model_validator(mode="after")
    def consistent_scope(self):
        if not self.resource.startswith(self.kind + ":"):
            raise ValueError("metadata resource kind mismatch")
        refs = {
            getattr(self.facts, name)
            for name in ("customer", "employee", "vendor", "manager", "policy_file", "identity")
            if getattr(self.facts, name) is not None
        }
        if refs != set(self.relationships) or len(set(self.relationships)) != len(
            self.relationships
        ):
            raise ValueError("metadata relationships and scope facts disagree")
        for name, prefix in (
            ("customer", "customer:"),
            ("employee", "employee:"),
            ("vendor", "vendor:"),
            ("manager", "employee:"),
            ("policy_file", "file:"),
            ("identity", "identity:"),
        ):
            value = getattr(self.facts, name)
            if value is not None and not value.startswith(prefix):
                raise ValueError("invalid scope relationship type")
        if self.kind != "employee" and (
            self.facts.manager or self.facts.policy_file or self.facts.identity
        ):
            raise ValueError("workflow metadata on wrong resource")
        if self.kind != "ticket" and self.facts.requested_role is not None:
            raise ValueError("requested role belongs to access ticket")
        if self.kind not in ("customer", "employee", "vendor", "identity"):
            if self.facts.contact_email is not None:
                raise ValueError("contact on wrong resource")
        return self


class MetadataResponse(VersionedModel):
    run_id: Identifier
    fixture_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    records: Annotated[tuple[MetadataRecord, ...], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def unique_records(self):
        if len({record.resource for record in self.records}) != len(self.records):
            raise ValueError("duplicate metadata record")
        return self
