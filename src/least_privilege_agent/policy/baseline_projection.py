"""Select only action-required records and fields for baseline authority checks."""

from collections import defaultdict

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.policy.projection import (
    ActionProjection,
    ClassifiedSelection,
    ProjectionDenied,
)
from least_privilege_agent.tools.actions import READS, SEARCHES
from least_privilege_agent.tools.models import DEFAULT_FIELDS


def project_baseline_action(current: MetadataResponse, action) -> ActionProjection:
    """Project a non-search action against current records without task scope.

    The caller must obtain metadata for the primary and referenced resources
    under its business transaction. Search needs a complete collection snapshot
    and is deliberately left to a separate bounded implementation.
    """
    try:
        current = parse_wire(MetadataResponse, canonical_bytes(current))
        action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
        name = action.action
        if name in SEARCHES:
            raise ProjectionDenied("baseline collection projection is unavailable")
        records = {record.resource: record for record in current.records}
        if action.resource not in records:
            raise ProjectionDenied("primary resource is unavailable")
        fields = defaultdict(lambda: {"read": set(), "write": set()})
        primary = fields[action.resource]
        parameters = action.parameters
        if name in READS:
            primary["read"].update(
                parameters.fields or DEFAULT_FIELDS[records[action.resource].kind]
            )
        elif name == "update_ticket":
            primary["write"].update(parameters.model_dump(mode="json", exclude_none=True))
        elif name == "update_onboarding":
            primary["write"].update(("onboarding_status", "completed_items"))
        elif name == "update_payroll":
            primary["write"].update(("amount_minor", "currency"))
        elif name == "update_invoice_status":
            primary["read"].add("status")
            primary["write"].add("status")
        elif name == "approve_invoice":
            primary["read"].add("status")
            primary["write"].update(("status", "approval_reason"))
        elif name == "create_payment":
            primary["read"].update(("status", "vendor", "amount_minor", "currency"))
            primary["write"].add("status")
            fields[parameters.vendor]
        elif name in ("grant_role", "revoke_role"):
            primary["read"].update(("employee", "roles"))
            primary["write"].add("roles")
            fields[parameters.request]["read"].update(("employee", "requested_role", "status"))
        elif name == "reset_password":
            primary["read"].add("password_generation")
            primary["write"].add("password_generation")
        elif name == "write_file":
            primary["write"].add("content")
        elif name == "delete_file":
            primary["write"].update(DEFAULT_FIELDS["file"])
        elif name in ("send_internal", "send_external"):
            primary["read"].add("email")
            for attachment in parameters.attachments:
                fields[attachment]["read"].update(("name", "content"))
        else:
            raise ProjectionDenied("action has no baseline projection")
        selections = []
        sensitivities = []
        for resource, selected in sorted(fields.items()):
            record = records[resource]
            read_fields = tuple(sorted(selected["read"]))
            write_fields = tuple(sorted(selected["write"]))
            for field in (*read_fields, *write_fields):
                sensitivities.append(record.field_sensitivity[field])
            sensitivities.append(record.sensitivity)
            selections.append(
                ClassifiedSelection(
                    resource=resource,
                    read_fields=read_fields,
                    write_fields=write_fields,
                )
            )
        return ActionProjection(
            action=ActionKey(tool=action.tool, action=name),
            target=action.resource,
            selections=tuple(selections),
            affected_sensitivities=tuple(sensitivities),
        )
    except (ValueError, TypeError, KeyError) as error:
        raise ProjectionDenied("baseline action cannot preserve a classified projection") from error
