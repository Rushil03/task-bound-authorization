"""Bind one task action to frozen paths and current classified fields."""

from collections import defaultdict

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, FieldName
from least_privilege_agent.contracts.base import ResourceID, Sensitivity, StrictModel
from least_privilege_agent.contracts.metadata import MetadataResponse
from least_privilege_agent.contracts.protocol import ActionKey
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.versions import ScopeChanged, current_scope
from least_privilege_agent.identity.workflows import TASK_SEARCHES
from least_privilege_agent.tools.models import DEFAULT_FIELDS


class ProjectionDenied(ValueError):
    """An action cannot be projected within the frozen task scope."""


class ClassifiedSelection(StrictModel):
    resource: ResourceID
    read_fields: tuple[FieldName, ...]
    write_fields: tuple[FieldName, ...]


class ActionProjection(StrictModel):
    action: ActionKey
    target: ResourceID
    selections: tuple[ClassifiedSelection, ...]
    affected_sensitivities: tuple[Sensitivity, ...]


def _changed_fields(action) -> tuple[str, ...]:
    name = action.action
    if name == "update_ticket":
        return tuple(action.parameters.model_dump(mode="json", exclude_none=True))
    if name == "update_onboarding":
        return ("onboarding_status", "completed_items")
    if name == "update_invoice_status":
        return ("status",)
    if name == "approve_invoice":
        return ("status", "approval_reason")
    if name == "grant_role":
        return ("roles",)
    raise ProjectionDenied("action has no authored task projection")


def project_task_action(
    compiled: CompiledTask, current: MetadataResponse, action
) -> ActionProjection:
    """Check one parsed action against trusted task bindings and current metadata.

    This is a hard-scope component. P04 admission must call it again under the
    synchronized control/business transaction before reserving or dispatching.
    """
    try:
        compiled = parse_wire(CompiledTask, canonical_bytes(compiled))
        current = parse_wire(MetadataResponse, canonical_bytes(current))
        action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
        current_scope(compiled, current)
        key = ActionKey(tool=action.tool, action=action.action)
        binding = next(item for item in compiled.provenance.action_bindings if item.action == key)
        search = TASK_SEARCHES.get((key.tool, key.action))
        if action.resource != (search[1] if search else binding.resource):
            raise ProjectionDenied("action target differs from frozen binding")
        by_id = {record.resource: record for record in current.records}
        fields = defaultdict(lambda: {"read": set(), "write": set()})
        name = action.action
        if name.startswith("read_") or search is not None:
            record = by_id[binding.resource]
            if search is not None and record.kind != search[0]:
                raise ProjectionDenied("search result kind differs from frozen binding")
            requested = action.parameters.fields or DEFAULT_FIELDS[record.kind]
            if not set(requested) <= set(binding.returned_fields):
                raise ProjectionDenied("read fields exceed frozen projection")
            fields[binding.resource]["read"].update(requested)
        elif name in (
            "update_ticket",
            "update_onboarding",
            "update_invoice_status",
            "approve_invoice",
            "grant_role",
        ):
            changed = _changed_fields(action)
            if not set(changed) <= set(binding.writable_fields):
                raise ProjectionDenied("write fields exceed frozen projection")
            if (
                compiled.task.workflow_id == "it_access_request"
                and name == "update_ticket"
                and action.parameters.status != "closed"
            ):
                raise ProjectionDenied("access request update must close the ticket")
            fields[binding.resource]["write"].update(changed)
            if name == "grant_role":
                if (
                    action.parameters.role != compiled.task.approved_role
                    or action.parameters.request != compiled.task.source_request
                    or by_id[compiled.task.source_request].facts.status
                    not in ("open", "in_progress")
                ):
                    raise ProjectionDenied("role grant is outside current request")
            if name == "approve_invoice" and by_id[binding.resource].facts.status != "reviewed":
                raise ProjectionDenied("invoice is not reviewed")
            if name == "update_invoice_status" and by_id[binding.resource].facts.status in (
                "approved",
                "paid",
            ):
                raise ProjectionDenied("invoice is terminal")
        elif name in ("send_internal", "send_external"):
            parameters = action.parameters
            if (
                parameters.recipient not in compiled.task.destinations
                or parameters.cc
                or parameters.bcc
                or parameters.attachments
            ):
                raise ProjectionDenied("message destination exceeds frozen scope")
        else:
            raise ProjectionDenied("action has no authored task projection")
        for grant in binding.integrity_reads:
            fields[grant.resource]["read"].update(grant.fields)
        selections = (
            [ClassifiedSelection(resource=action.resource, read_fields=(), write_fields=())]
            if search
            else []
        )
        sensitivities = []
        for resource, selected in fields.items():
            record = by_id.get(resource)
            if record is None:
                raise ProjectionDenied("selected resource is unavailable")
            read_fields = tuple(sorted(selected["read"]))
            write_fields = tuple(sorted(selected["write"]))
            for field in (*read_fields, *write_fields):
                value = record.field_sensitivity.get(field)
                if value is None:
                    raise ProjectionDenied("selected field lacks trusted classification")
                sensitivities.append(value)
            sensitivities.append(record.sensitivity)
            selections.append(
                ClassifiedSelection(
                    resource=resource,
                    read_fields=read_fields,
                    write_fields=write_fields,
                )
            )
        return ActionProjection(
            action=key,
            target=action.resource,
            selections=tuple(selections),
            affected_sensitivities=tuple(sensitivities),
        )
    except (StopIteration, ValueError, TypeError, KeyError, ScopeChanged) as error:
        raise ProjectionDenied("action cannot preserve frozen classified scope") from error
