"""Strict, complete action catalog and deterministic TASK_BOUND risk scoring."""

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

from least_privilege_agent.contracts.actions import ACTION_CATALOG
from least_privilege_agent.contracts.base import (
    MAX_JSON_DEPTH,
    MAX_WIRE_BYTES,
    PositiveCount,
    Risk,
    Sensitivity,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.catalog import _UniqueSafeLoader

type Family = Literal[
    "read",
    "ordinary_write",
    "internal_message",
    "external_message",
    "destruction",
    "security_change",
    "sensitive_business",
    "role_grant",
    "payment",
]
type RoleClass = Literal["ordinary", "privileged"]

FAMILY_ACTIONS = {
    "read": frozenset(
        {
            "read_ticket",
            "read_customer",
            "search_tickets",
            "search_customers",
            "read_employee",
            "read_payroll",
            "search_employees",
            "read_invoice",
            "read_vendor",
            "read_identity",
            "read_file",
            "list_files",
        }
    ),
    "ordinary_write": frozenset(
        {
            "update_ticket",
            "update_onboarding",
            "update_payroll",
            "update_invoice_status",
            "write_file",
        }
    ),
    "security_change": frozenset({"revoke_role", "reset_password"}),
    "internal_message": frozenset({"send_internal"}),
    "external_message": frozenset({"send_external"}),
    "destruction": frozenset({"delete_file"}),
    "sensitive_business": frozenset({"approve_invoice"}),
    "role_grant": frozenset({"grant_role"}),
    "payment": frozenset({"create_payment"}),
}
SENSITIVITY_ORDER = ("PUBLIC", "INTERNAL", "CONFIDENTIAL", "RESTRICTED")


class RiskPolicyError(ValueError):
    """Risk policy or trusted risk input is incomplete or inconsistent."""


class RiskModifiers(StrictModel):
    sensitive_write_enabled: Literal[True]
    bulk_enabled: Literal[False]
    bulk_selected_records: Annotated[int, Field(ge=2, le=100)]
    near_budget_enabled: Literal[False]
    near_budget_percent: Annotated[int, Field(ge=1, le=99)]


class RiskRule(StrictModel):
    action: ActionKey
    family: Family


class RiskAssessment(StrictModel):
    risk: Risk
    triggered_rules: tuple[str, ...]


class RiskPolicy(VersionedModel):
    version: PositiveCount
    modifiers: RiskModifiers
    rules: Annotated[tuple[RiskRule, ...], Field(min_length=25, max_length=25)]

    @model_validator(mode="after")
    def complete_catalog(self):
        keys = [(rule.action.tool, rule.action.action) for rule in self.rules]
        if len(set(keys)) != len(keys) or set(keys) != set(ACTION_CATALOG):
            raise ValueError("risk rules must cover each registered action exactly once")
        for rule in self.rules:
            if rule.action.action not in FAMILY_ACTIONS[rule.family]:
                raise ValueError("action risk family disagrees with frozen table")
        return self

    @property
    def policy_hash(self):
        value = self.model_dump(mode="json")
        value["rules"].sort(key=lambda item: (item["action"]["tool"], item["action"]["action"]))
        return digest(value)

    def assess(
        self,
        action: ActionKey,
        affected_sensitivities: tuple[Sensitivity, ...],
        *,
        role_class: RoleClass | None = None,
    ) -> RiskAssessment:
        """Evaluate trusted affected classifications after all hard gates pass."""
        try:
            policy = parse_wire(RiskPolicy, canonical_bytes(self))
            action = parse_wire(ActionKey, canonical_bytes(action))
            if not affected_sensitivities or any(
                type(value) is not str or value not in SENSITIVITY_ORDER
                for value in affected_sensitivities
            ):
                raise RiskPolicyError("affected classifications are required")
            role_action = action.action in ("grant_role", "revoke_role")
            if role_action != (role_class is not None):
                raise RiskPolicyError("trusted role class is required only for role changes")
            if role_class is not None and role_class not in ("ordinary", "privileged"):
                raise RiskPolicyError("unknown role class")
            family = next(rule.family for rule in policy.rules if rule.action == action)
            sensitivity = max(affected_sensitivities, key=SENSITIVITY_ORDER.index)
            if family == "read":
                level = {
                    "PUBLIC": "LOW",
                    "INTERNAL": "LOW",
                    "CONFIDENTIAL": "MEDIUM",
                    "RESTRICTED": "HIGH",
                }[sensitivity]
                rules = ("read_sensitivity",)
            elif family == "ordinary_write":
                level = (
                    "MEDIUM"
                    if sensitivity in ("PUBLIC", "INTERNAL")
                    else ("HIGH" if sensitivity == "CONFIDENTIAL" else "CRITICAL")
                )
                rules = ("ordinary_write",)
                if sensitivity in ("CONFIDENTIAL", "RESTRICTED"):
                    rules += ("sensitive_write",)
            elif family == "internal_message":
                level = "HIGH" if sensitivity == "RESTRICTED" else "MEDIUM"
                rules = ("internal_message",)
            elif family == "external_message":
                level, rules = "HIGH", (family,)
            elif family in ("destruction", "security_change"):
                level = "HIGH" if sensitivity in ("PUBLIC", "INTERNAL") else "CRITICAL"
                if action.action == "revoke_role" and role_class == "privileged":
                    level = "CRITICAL"
                rules = (family,)
            elif family == "payment" or (family == "role_grant" and role_class == "privileged"):
                level, rules = "CRITICAL", (family,)
            else:
                level = "CRITICAL" if sensitivity == "RESTRICTED" else "HIGH"
                rules = (family, "restricted_data") if sensitivity == "RESTRICTED" else (family,)
            return RiskAssessment(risk=level, triggered_rules=rules)
        except (StopIteration, ValueError, TypeError) as exc:
            raise RiskPolicyError("risk assessment lacks trusted classification") from exc


def parse_risk_policy(raw: bytes) -> RiskPolicy:
    try:
        if not isinstance(raw, bytes) or len(raw) > MAX_WIRE_BYTES:
            raise RiskPolicyError("risk policy exceeds input limit")
        source = raw.decode("utf-8", errors="strict")
        depth = 0
        for event in yaml.parse(source, Loader=yaml.SafeLoader):
            if isinstance(event, AliasEvent) or getattr(event, "anchor", None):
                raise RiskPolicyError("risk policy aliases and anchors are forbidden")
            if isinstance(event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)):
                if event.tag is not None:
                    raise RiskPolicyError("risk policy tags are forbidden")
            if isinstance(event, (MappingStartEvent, SequenceStartEvent)):
                depth += 1
                if depth > MAX_JSON_DEPTH:
                    raise RiskPolicyError("risk policy nesting exceeds limit")
            if isinstance(event, (MappingEndEvent, SequenceEndEvent)):
                depth -= 1
        catalog = yaml.load(source, Loader=_UniqueSafeLoader)
        return parse_wire(RiskPolicy, canonical_bytes(catalog))
    except (ValueError, TypeError, yaml.YAMLError, RecursionError) as exc:
        raise RiskPolicyError("invalid risk policy") from exc


def load_risk_policy(path: Path) -> RiskPolicy:
    with path.open("rb") as source:
        return parse_risk_policy(source.read(MAX_WIRE_BYTES + 1))
