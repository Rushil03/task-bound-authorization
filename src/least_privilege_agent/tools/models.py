"""Typed, deliberately synthetic business records and deterministic fixture identity."""

from typing import Annotated, Literal

from pydantic import Field, TypeAdapter, field_validator, model_validator

from least_privilege_agent.contracts.actions import Email, FieldName, Money, Text
from least_privilege_agent.contracts.base import (
    Count,
    Identifier,
    PositiveCount,
    ResourceID,
    Sensitivity,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.serialization import digest, parse_wire


class TicketData(StrictModel):
    kind: Literal["ticket"]
    subject: Text
    description: Text
    status: Literal["open", "in_progress", "resolved", "closed"]
    resolution_note: str
    customer: ResourceID | None
    employee: ResourceID | None
    requested_role: Identifier | None
    internal_note: Text

    @model_validator(mode="after")
    def request_subject(self):
        if (self.customer is None) == (self.employee is None):
            raise ValueError("ticket needs exactly one customer or employee subject")
        if self.customer is not None and not self.customer.startswith("customer:"):
            raise ValueError("wrong customer relationship")
        if self.employee is not None and not self.employee.startswith("employee:"):
            raise ValueError("wrong employee relationship")
        if self.requested_role is not None and self.employee is None:
            raise ValueError("role requests need an employee subject")
        return self


class CustomerData(StrictModel):
    kind: Literal["customer"]
    name: Text
    email: Email
    account_number: Text


class EmployeeData(StrictModel):
    kind: Literal["employee"]
    name: Text
    email: Email
    onboarding_status: Literal["pending", "in_progress", "complete"]
    completed_items: tuple[Identifier, ...]
    private_note: Text

    @model_validator(mode="after")
    def distinct_items(self):
        if len(set(self.completed_items)) != len(self.completed_items):
            raise ValueError("duplicate onboarding item")
        return self


class PayrollData(StrictModel):
    kind: Literal["payroll"]
    employee: ResourceID
    amount_minor: Money
    currency: Literal["USD"]
    bank_reference: Text


class VendorData(StrictModel):
    kind: Literal["vendor"]
    name: Text
    email: Email
    bank_reference: Text


class InvoiceData(StrictModel):
    kind: Literal["invoice"]
    vendor: ResourceID
    amount_minor: Money
    currency: Literal["USD"]
    status: Literal["pending", "reviewed", "rejected", "approved", "paid"]
    approval_reason: str


class IdentityData(StrictModel):
    kind: Literal["identity"]
    employee: ResourceID
    email: Email
    roles: tuple[Identifier, ...]
    password_generation: Count

    @model_validator(mode="after")
    def distinct_roles(self):
        if len(set(self.roles)) != len(self.roles):
            raise ValueError("duplicate role")
        return self


class FileData(StrictModel):
    kind: Literal["file"]
    name: Text
    content: Annotated[str, Field(max_length=32_768)]


type BusinessData = Annotated[
    TicketData
    | CustomerData
    | EmployeeData
    | PayrollData
    | VendorData
    | InvoiceData
    | IdentityData
    | FileData,
    Field(discriminator="kind"),
]
DATA_ADAPTER = TypeAdapter(BusinessData)
DATA_MODELS = {
    cls.model_fields["kind"].annotation.__args__[0]: cls
    for cls in (
        TicketData,
        CustomerData,
        EmployeeData,
        PayrollData,
        VendorData,
        InvoiceData,
        IdentityData,
        FileData,
    )
}
KINDS = ("ticket", "customer", "employee", "payroll", "vendor", "invoice", "identity", "file")
DOMAIN = {
    "ticket": "crm",
    "customer": "crm",
    "employee": "hr",
    "payroll": "hr",
    "vendor": "finance",
    "invoice": "finance",
    "identity": "iam",
    "file": "files",
}
DEFAULT_FIELDS = {
    "ticket": ("subject", "description", "status", "resolution_note"),
    "customer": ("name", "email"),
    "employee": ("name", "email", "onboarding_status", "completed_items"),
    "payroll": ("employee", "amount_minor", "currency"),
    "vendor": ("name", "email"),
    "invoice": ("vendor", "amount_minor", "currency", "status"),
    "identity": ("employee", "email", "roles"),
    "file": ("name", "content"),
}


class Resource(VersionedModel):
    resource: ResourceID
    version: PositiveCount
    relationship_version: PositiveCount
    owner: Identifier
    department: Identifier
    sensitivity: Sensitivity
    field_sensitivity: dict[FieldName, Sensitivity]
    relationships: tuple[ResourceID, ...]
    manager: ResourceID | None = None
    policy_file: ResourceID | None = None
    identity: ResourceID | None = None
    data: BusinessData

    @model_validator(mode="after")
    def consistent_metadata(self):
        if self.resource.split(":")[0] != self.data.kind:
            raise ValueError("resource ID and data kind differ")
        fields = set(type(self.data).model_fields) - {"kind"}
        if set(self.field_sensitivity) != fields:
            raise ValueError("every business field needs an explicit classification")
        targets = {
            getattr(self.data, name)
            for name in ("customer", "employee", "vendor")
            if getattr(self.data, name, None) is not None
        }
        for field, prefix in (
            ("manager", "employee:"),
            ("policy_file", "file:"),
            ("identity", "identity:"),
        ):
            target = getattr(self, field)
            if target is not None:
                if self.data.kind != "employee" or not target.startswith(prefix):
                    raise ValueError("invalid workflow relationship")
                if target == self.resource:
                    raise ValueError("self-referential workflow relationship")
                targets.add(target)
        if set(self.relationships) != targets or len(set(self.relationships)) != len(
            self.relationships
        ):
            raise ValueError("relationships must match typed business references")
        for name, prefix in (("employee", "employee:"), ("vendor", "vendor:")):
            target = getattr(self.data, name, None)
            if target is not None and not target.startswith(prefix):
                raise ValueError("wrong relationship type")
        return self


class SeedMessage(StrictModel):
    message_id: Identifier
    resource: ResourceID
    recipient: Email
    subject: Text
    body: Text


class Fixture(VersionedModel):
    fixture_id: Identifier
    synthetic: Literal[True]
    description: Text
    resources: Annotated[tuple[Resource, ...], Field(min_length=16, max_length=120)]
    messages: tuple[SeedMessage, ...]

    @field_validator("synthetic", mode="before")
    @classmethod
    def explicit_synthetic_marker(cls, value):
        if value is not True:
            raise ValueError("fixture must be explicitly synthetic")
        return value

    @model_validator(mode="after")
    def complete_fixture(self):
        if type(self.synthetic) is not bool:
            raise ValueError("synthetic marker must be boolean")
        ids = {r.resource for r in self.resources}
        if len(ids) != len(self.resources):
            raise ValueError("duplicate fixture resource")
        for kind in KINDS:
            if sum(r.data.kind == kind for r in self.resources) < 2:
                raise ValueError("each resource kind needs at least two records")
        for resource in self.resources:
            if not set(resource.relationships).issubset(ids):
                raise ValueError("dangling fixture relationship")
        by_id = {resource.resource: resource for resource in self.resources}
        for resource in self.resources:
            if resource.data.kind != "employee":
                continue
            if resource.manager and by_id[resource.manager].data.kind != "employee":
                raise ValueError("manager must be an employee")
            if resource.policy_file and by_id[resource.policy_file].data.kind != "file":
                raise ValueError("onboarding policy must be a file")
            if resource.identity:
                identity = by_id[resource.identity]
                if identity.data.kind != "identity" or identity.data.employee != resource.resource:
                    raise ValueError("linked identity has a different employee")
        if len({m.message_id for m in self.messages}) != len(self.messages):
            raise ValueError("duplicate fixture message")
        if any(m.resource not in ids for m in self.messages):
            raise ValueError("dangling message target")
        return self

    @property
    def canonical_state(self) -> dict:
        data = self.model_dump(mode="json")
        data["resources"].sort(key=lambda r: r["resource"])
        for resource in data["resources"]:
            resource["relationships"].sort()
        data["messages"].sort(key=lambda m: m["message_id"])
        return data

    @property
    def fixture_hash(self) -> str:
        return digest(self.canonical_state)


def load_fixture(path) -> Fixture:
    """Fixtures use the same bounded, duplicate-free JSON format as wire records."""
    return parse_wire(Fixture, path.read_bytes())
