"""Declared synthetic service and role action authority from the workflow catalog."""

from least_privilege_agent.identity.workflows import WorkflowCatalog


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
