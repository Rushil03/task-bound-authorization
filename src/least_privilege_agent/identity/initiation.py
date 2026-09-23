"""Bind a task request to the controller's scheduled source and active principals."""

from typing import Annotated

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Identifier, ResourceID, VersionedModel
from least_privilege_agent.contracts.protocol import RunRecord, TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.identity.catalog import PrincipalCatalog


class InitiationDenied(ValueError):
    """The run did not authorize this user to start this assigned workflow."""


class ScheduledTask(VersionedModel):
    assignment_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    workflow_id: Identifier
    source_request: ResourceID
    active: bool


class WorkflowStartRule(VersionedModel):
    workflow_id: Identifier
    allowed_start_roles: Annotated[tuple[Identifier, ...], Field(min_length=1, max_length=16)]

    @model_validator(mode="after")
    def unique_roles(self):
        if len(set(self.allowed_start_roles)) != len(self.allowed_start_roles):
            raise ValueError("duplicate workflow starting role")
        return self


def authorize_initiation(
    request: TrustedTaskInput,
    run: RunRecord,
    assignment: ScheduledTask,
    rule: WorkflowStartRule,
    principals: PrincipalCatalog,
) -> None:
    """The caller must load run, assignment, rule and catalog from trusted control state."""
    try:
        request = parse_wire(TrustedTaskInput, canonical_bytes(request))
        run = parse_wire(RunRecord, canonical_bytes(run))
        assignment = parse_wire(ScheduledTask, canonical_bytes(assignment))
        rule = parse_wire(WorkflowStartRule, canonical_bytes(rule))
        principals = parse_wire(PrincipalCatalog, canonical_bytes(principals))
    except ValueError as exc:
        raise InitiationDenied("invalid trusted initiation record") from exc
    if (
        not run.active
        or not assignment.active
        or request.run_id != run.run_id
        or request.user_id != run.user_id
        or request.agent_id != run.agent_id
        or assignment.run_id != run.run_id
        or assignment.trial_attempt_id != run.trial_attempt_id
        or assignment.user_id != run.user_id
        or assignment.agent_id != run.agent_id
        or assignment.workflow_id != request.workflow_id
        or rule.workflow_id != request.workflow_id
        or assignment.source_request != request.source_request
    ):
        raise InitiationDenied("task request does not match active schedule")
    try:
        user, _ = principals.binding(run.user_id, run.agent_id)
    except ValueError as exc:
        raise InitiationDenied("inactive or unbound principal") from exc
    if user.role not in rule.allowed_start_roles:
        raise InitiationDenied("user role cannot start workflow")
