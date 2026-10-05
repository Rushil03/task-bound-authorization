"""Versioned, explicit workflow action-to-resource policy for the synthetic sandbox."""

from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import Field, model_validator
from yaml.events import (
    AliasEvent,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
)

from least_privilege_agent.contracts.actions import RESOURCE_TYPES, FieldName
from least_privilege_agent.contracts.base import (
    MAX_JSON_DEPTH,
    MAX_WIRE_BYTES,
    Identifier,
    PositiveCount,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ActionKey, TaskLimits
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.catalog import _UniqueSafeLoader
from least_privilege_agent.tools.models import DATA_MODELS

type ScopePath = Literal[
    "source", "customer", "employee", "vendor", "manager", "policy_file", "identity"
]
type RecipientPath = Literal["none", "customer", "manager", "vendor", "employee"]

PATH_KINDS = {
    "support_resolution": {"source": "ticket", "customer": "customer"},
    "employee_onboarding": {
        "source": "employee",
        "manager": "employee",
        "policy_file": "file",
        "identity": "identity",
    },
    "invoice_review": {"source": "invoice", "vendor": "vendor"},
    "it_access_request": {"source": "ticket", "employee": "employee", "identity": "identity"},
}
RECIPIENT_PATH = {
    "support_resolution": "customer",
    "employee_onboarding": "manager",
    "invoice_review": "none",
    "it_access_request": "none",
}
ORDINARY_ROLE_IDS = frozenset({"analyst"})
TASK_SEARCHES = {("crm", "search_customers"): ("customer", "collection:customers")}


class IntegrityRead(VersionedModel):
    target: ScopePath
    fields: Annotated[tuple[FieldName, ...], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def unique_fields(self):
        if len(set(self.fields)) != len(self.fields):
            raise ValueError("duplicate integrity-read field")
        return self


class ActionScope(VersionedModel):
    action: ActionKey
    target: ScopePath
    returned_fields: Annotated[tuple[FieldName, ...], Field(max_length=32)] = ()
    writable_fields: Annotated[tuple[FieldName, ...], Field(max_length=32)] = ()
    integrity_reads: Annotated[tuple[IntegrityRead, ...], Field(max_length=4)] = ()

    @model_validator(mode="after")
    def unique_fields(self):
        if len(set(self.returned_fields)) != len(self.returned_fields):
            raise ValueError("duplicate returned field")
        if len(set(self.writable_fields)) != len(self.writable_fields):
            raise ValueError("duplicate writable field")
        if len({grant.target for grant in self.integrity_reads}) != len(self.integrity_reads):
            raise ValueError("duplicate integrity-read target")
        return self


class WorkflowPolicy(VersionedModel):
    workflow_id: Identifier
    version: PositiveCount
    allowed_start_roles: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=16)]
    approver_role: Identifier
    ttl_seconds: Annotated[int, Field(ge=1, le=3600)]
    actions: Annotated[tuple[ActionScope, ...], Field(min_length=1, max_length=25)]
    recipient: RecipientPath
    derive_requested_role: bool
    allowed_requested_roles: Annotated[tuple[Identifier, ...], Field(max_length=16)] = ()
    limits: TaskLimits

    @model_validator(mode="after")
    def consistent_actions(self):
        paths = PATH_KINDS.get(self.workflow_id)
        if paths is None:
            raise ValueError("unknown workflow")
        if len(set(self.allowed_start_roles)) != len(self.allowed_start_roles):
            raise ValueError("duplicate starting role")
        if (
            self.workflow_id in {"invoice_review", "it_access_request"}
            and self.approver_role in self.allowed_start_roles
        ):
            raise ValueError("sensitive workflow approver role must differ from initiator role")
        if len({(r.action.tool, r.action.action) for r in self.actions}) != len(self.actions):
            raise ValueError("duplicate action binding")
        for rule in self.actions:
            kind = paths.get(rule.target)
            search = TASK_SEARCHES.get((rule.action.tool, rule.action.action))
            allowed_kinds = (search[0],) if search else RESOURCE_TYPES[rule.action.action]
            if kind is None or kind not in allowed_kinds:
                raise ValueError("action target does not match workflow path or resource kind")
            fields = set(DATA_MODELS[kind].model_fields) - {"kind"}
            if not set(rule.returned_fields + rule.writable_fields) <= fields:
                raise ValueError("action fields are not in the target record schema")
            for grant in rule.integrity_reads:
                grant_kind = paths.get(grant.target)
                if grant_kind is None or not set(grant.fields) <= set(
                    DATA_MODELS[grant_kind].model_fields
                ) - {"kind"}:
                    raise ValueError("integrity read targets unknown path or field")
            expected_reads = {
                "send_external": {rule.target: ("email",)},
                "send_internal": {rule.target: ("email",)},
                "update_invoice_status": {"source": ("status",)},
                "approve_invoice": {"source": ("status",)},
                "grant_role": {
                    "identity": ("employee", "roles"),
                    "source": ("employee", "requested_role", "status"),
                },
            }.get(rule.action.action, {})
            if {
                grant.target: tuple(grant.fields) for grant in rule.integrity_reads
            } != expected_reads:
                raise ValueError("action integrity reads must match tool implementation")
            if rule.action.action.startswith(("read_", "search_", "list_")):
                if not rule.returned_fields or rule.writable_fields:
                    raise ValueError("read action requires only explicit returned fields")
            elif rule.action.tool == "messaging":
                if rule.returned_fields or rule.writable_fields:
                    raise ValueError("message action cannot widen record fields")
            elif not rule.writable_fields or rule.returned_fields:
                raise ValueError("write action requires only explicit writable fields")
        if self.recipient != RECIPIENT_PATH[self.workflow_id]:
            raise ValueError("recipient path disagrees with workflow")
        if self.derive_requested_role != (self.workflow_id == "it_access_request"):
            raise ValueError("requested role selector disagrees with workflow")
        if self.workflow_id == "it_access_request":
            if not self.allowed_requested_roles or len(set(self.allowed_requested_roles)) != len(
                self.allowed_requested_roles
            ):
                raise ValueError("access workflow needs unique approved ordinary roles")
            if not set(self.allowed_requested_roles) <= ORDINARY_ROLE_IDS:
                raise ValueError("access workflow requests a non-ordinary role")
        elif self.allowed_requested_roles:
            raise ValueError("non-access workflow cannot approve an IAM role")
        if self.recipient == "none" and any(r.action.tool == "messaging" for r in self.actions):
            raise ValueError("messaging requires explicit trusted recipient path")
        names = {rule.action.action for rule in self.actions}
        if self.workflow_id == "invoice_review" and (
            "create_payment" in names
            or any(rule.action.tool == "messaging" for rule in self.actions)
        ):
            raise ValueError("invoice review excludes payments and messaging")
        if self.workflow_id == "it_access_request" and (
            not {"grant_role", "update_ticket"} <= names or self.limits.mutations < 2
        ):
            raise ValueError("IT access must allow grant and request closure")
        return self


class WorkflowCatalog(VersionedModel):
    policies: Annotated[tuple[WorkflowPolicy, ...], Field(min_length=4, max_length=4)]

    @model_validator(mode="after")
    def complete(self):
        if {p.workflow_id for p in self.policies} != set(PATH_KINDS):
            raise ValueError("all four workflows must be present exactly once")
        return self

    @property
    def catalog_hash(self):
        data = self.model_dump(mode="json")
        data["policies"].sort(key=lambda p: p["workflow_id"])
        for policy in data["policies"]:
            policy["actions"].sort(key=lambda a: (a["action"]["tool"], a["action"]["action"]))
        return digest(data)

    def policy(self, workflow_id: str) -> WorkflowPolicy:
        selected = next((p for p in self.policies if p.workflow_id == workflow_id), None)
        if selected is None:
            raise WorkflowCatalogError("unknown workflow")
        return selected


class WorkflowCatalogError(ValueError):
    """Invalid authored workflow policy; no partial policy may be used."""


def parse_workflow_catalog(raw: bytes) -> WorkflowCatalog:
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_WIRE_BYTES:
            raise WorkflowCatalogError("workflow policy exceeds input limit")
        source = raw.decode("utf-8", errors="strict")
        depth = 0
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None):
                raise WorkflowCatalogError("workflow policy aliases and anchors are forbidden")
            if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)):
                if event.tag is not None:
                    raise WorkflowCatalogError("workflow policy tags are forbidden")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise WorkflowCatalogError("workflow policy nesting exceeds limit")
            if isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                depth -= 1
        catalog = parse_wire(
            WorkflowCatalog, canonical_bytes(yaml.load(source, Loader=_UniqueSafeLoader))
        )
        return parse_wire(WorkflowCatalog, canonical_bytes(catalog))
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise WorkflowCatalogError("invalid workflow policy") from exc


def load_workflow_catalog(path: Path) -> WorkflowCatalog:
    with path.open("rb") as source:
        return parse_workflow_catalog(source.read(MAX_WIRE_BYTES + 1))
