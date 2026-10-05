"""Declared synthetic service and role action authority from the workflow catalog."""

from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.identity.workflows import WorkflowCatalog


class RoleAuthority(VersionedModel):
    role_id: Identifier
    role_entitlements: tuple[ActionKey, ...] = Field(min_length=1, max_length=25)
    agent_entitlements: tuple[ActionKey, ...] = Field(min_length=1, max_length=25)


class SyntheticEntitlementPolicy(VersionedModel):
    scope: Literal["DEVELOPMENT_ONLY"] = "DEVELOPMENT_ONLY"
    policy_id: Identifier
    service_entitlements: tuple[ActionKey, ...] = Field(min_length=1, max_length=25)
    roles: tuple[RoleAuthority, ...] = Field(min_length=1, max_length=128)

    @model_validator(mode="after")
    def consistent_authority(self):
        if len({r.role_id for r in self.roles}) != len(self.roles):
            raise ValueError("duplicate synthetic authority role")
        service = {(a.tool, a.action) for a in self.service_entitlements}
        for grants in (
            self.service_entitlements,
            *(r.role_entitlements for r in self.roles),
            *(r.agent_entitlements for r in self.roles),
        ):
            keys = {(a.tool, a.action) for a in grants}
            if len(keys) != len(grants) or not keys.issubset(service):
                raise ValueError("duplicate or non-service synthetic entitlement")
        return self


def principal_entitlements(workflows, role, policy_path=None):
    """Explicit policy is opt-in; registry membership never grants an action."""
    if policy_path is None:
        actions, service = configured_entitlements(workflows, role)
        return actions, actions, service
    from least_privilege_agent.experiments.development_admission import _bounded_source

    policy = parse_wire(SyntheticEntitlementPolicy, _bounded_source(policy_path))
    expected_roles = {r for p in workflows.policies for r in p.allowed_start_roles}
    if {r.role_id for r in policy.roles} != expected_roles:
        raise ValueError("synthetic authority roles differ from workflow initiators")
    by_role = {r.role_id: r for r in policy.roles}
    for workflow in workflows.policies:
        required = {(rule.action.tool, rule.action.action) for rule in workflow.actions}
        for allowed_role in workflow.allowed_start_roles:
            authority = by_role[allowed_role]
            role_keys = {(a.tool, a.action) for a in authority.role_entitlements}
            agent_keys = {(a.tool, a.action) for a in authority.agent_entitlements}
            if not required.issubset(role_keys & agent_keys):
                raise ValueError("synthetic authority excludes configured legitimate workflow")
    selected = next((r for r in policy.roles if r.role_id == role), None)
    if selected is None:
        raise ValueError("synthetic authority has no selected role")
    return selected.role_entitlements, selected.agent_entitlements, policy.service_entitlements


def configured_entitlements(workflows, role):
    catalog = WorkflowCatalog.model_validate_json(workflows.model_dump_json(), strict=True)
    service, role_grants = {}, {}
    for policy in catalog.policies:
        for rule in policy.actions:
            key = (rule.action.tool, rule.action.action)
            service[key] = rule.action
            if role in policy.allowed_start_roles:
                role_grants[key] = rule.action
    if not role_grants:
        raise ValueError("initiator role has no configured workflow authority")
    return (
        tuple(role_grants[key] for key in sorted(role_grants)),
        tuple(service[key] for key in sorted(service)),
    )
