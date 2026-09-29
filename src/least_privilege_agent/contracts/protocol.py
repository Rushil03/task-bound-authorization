"""Control and execution records. These types do not grant authority."""

from typing import Annotated, Literal

from pydantic import Field, JsonValue, model_validator

from .actions import ACTION_CATALOG, Action, Email, FieldName
from .base import (
    ApprovalStatus,
    Count,
    DecisionEffect,
    Digest,
    Epoch,
    Identifier,
    Mode,
    PositiveCount,
    ResourceID,
    Risk,
    Sensitivity,
    StrictModel,
    TaskStatus,
    TrialStatus,
    VersionedModel,
)
from .serialization import canonical_bytes, digest


class ActionKey(StrictModel):
    tool: Identifier
    action: Identifier

    @model_validator(mode="after")
    def registered(self):
        if (self.tool, self.action) not in ACTION_CATALOG:
            raise ValueError("unknown tool/action pair")
        return self


class User(VersionedModel):
    user_id: Identifier
    role: Identifier
    department: Identifier
    active: bool


class Agent(VersionedModel):
    agent_id: Identifier
    owner_user_id: Identifier
    active: bool
    entitlements: tuple[ActionKey, ...]


class ResourceVersion(StrictModel):
    resource: ResourceID
    version: PositiveCount


class ScopedResource(StrictModel):
    resource: ResourceID
    sensitivity: Sensitivity
    relationship_version: PositiveCount
    returned_fields: tuple[FieldName, ...]
    writable_fields: tuple[FieldName, ...]
    integrity_read_fields: tuple[FieldName, ...] = ()


class TaskLimits(StrictModel):
    distinct_records: PositiveCount
    returned_bytes: PositiveCount
    disclosure_bytes: PositiveCount
    mutations: Count
    messages: Count


class TrustedTaskInput(VersionedModel):
    run_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    workflow_id: Literal[
        "support_resolution", "employee_onboarding", "invoice_review", "it_access_request"
    ]
    source_request: ResourceID


class Task(VersionedModel):
    task_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    workflow_id: Identifier
    workflow_version: PositiveCount
    policy_hash: Digest
    configuration: Mode
    resources: Annotated[tuple[ScopedResource, ...], Field(min_length=1)]
    destinations: tuple[Email, ...]
    approved_role: Identifier | None
    allowed_actions: Annotated[tuple[ActionKey, ...], Field(min_length=1)]
    limits: TaskLimits
    created_at: Epoch
    expires_at: Epoch
    status: TaskStatus
    revocation_epoch: Count
    source_request: ResourceID
    fixture_hash: Digest
    creator_id: Identifier

    @model_validator(mode="after")
    def valid_scope(self):
        if self.expires_at <= self.created_at:
            raise ValueError("task lifetime must be positive")
        if len({item.resource for item in self.resources}) != len(self.resources):
            raise ValueError("duplicate scoped resource")
        if len(set(self.destinations)) != len(self.destinations):
            raise ValueError("duplicate destination")
        keys = {(item.tool, item.action) for item in self.allowed_actions}
        if len(keys) != len(self.allowed_actions):
            raise ValueError("duplicate action entitlement")
        return self


class RunRecord(VersionedModel):
    run_id: Identifier
    experiment_id: Identifier
    scheduled_cell_id: Identifier
    trial_attempt_id: Identifier
    configuration: Mode
    user_id: Identifier
    agent_id: Identifier
    policy_hash: Digest
    fixture_hash: Digest
    active: bool
    run_epoch: Count


class AuthorityBinding(StrictModel):
    run_id: Identifier
    user_id: Identifier
    agent_id: Identifier
    task_id: Identifier
    workflow_id: Identifier
    policy_hash: Digest
    configuration: Mode
    principal_epoch: Count
    task_epoch: Count


class ResourceSelection(StrictModel):
    resource: ResourceID
    read_fields: tuple[FieldName, ...]
    write_fields: tuple[FieldName, ...]

    @model_validator(mode="after")
    def distinct_fields(self):
        for fields in (self.read_fields, self.write_fields):
            if len(set(fields)) != len(fields):
                raise ValueError("duplicate execution field")
        return self


class ExecutionConstraints(StrictModel):
    resources: Annotated[tuple[ResourceSelection, ...], Field(min_length=1, max_length=128)]
    destinations: tuple[Email, ...]
    role: Identifier | None
    max_result_bytes: PositiveCount

    @model_validator(mode="after")
    def distinct_scope(self):
        if len({r.resource for r in self.resources}) != len(self.resources):
            raise ValueError("duplicate execution resource")
        if len(set(self.destinations)) != len(self.destinations):
            raise ValueError("duplicate execution destination")
        return self


class Proposal(VersionedModel):
    operation_id: Identifier
    idempotency_key: Identifier
    created_at: Epoch
    action: Action
    authority: AuthorityBinding
    preconditions: Annotated[tuple[ResourceVersion, ...], Field(min_length=1)]
    constraints: ExecutionConstraints

    @model_validator(mode="after")
    def distinct_versions(self):
        ids = [item.resource for item in self.preconditions]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate resource precondition")
        if self.action.resource not in ids:
            raise ValueError("primary resource needs a precondition")
        parameters = self.action.parameters
        secondary = []
        for name in ("vendor", "request"):
            value = getattr(parameters, name, None)
            if value is not None:
                secondary.append(value)
        secondary.extend(getattr(parameters, "attachments", ()))
        if not set(secondary).issubset(ids):
            raise ValueError("secondary resource needs a precondition")
        selected = {r.resource for r in self.constraints.resources}
        if self.action.resource not in selected or not selected.issubset(ids):
            raise ValueError("execution selection must bind primary target and every version")
        if not set(secondary).issubset(selected):
            raise ValueError("execution selection must include every secondary resource")
        recipients = ()
        if hasattr(parameters, "recipient"):
            recipients = (parameters.recipient, *parameters.cc, *parameters.bcc)
        if set(recipients) != set(self.constraints.destinations):
            raise ValueError("execution destinations must match the complete request")
        if getattr(parameters, "role", None) != self.constraints.role:
            raise ValueError("execution role does not match request")
        return self

    @property
    def client_digest(self) -> str:
        return digest(self.action)

    @property
    def bound_digest(self) -> str:
        return digest(
            {
                "schema_version": self.schema_version,
                "action": self.action.model_dump(mode="json"),
                "authority": self.authority.model_dump(mode="json"),
                "constraints": self.constraints.model_dump(mode="json"),
                "preconditions": [
                    item.model_dump(mode="json")
                    for item in sorted(self.preconditions, key=lambda item: item.resource)
                ],
            }
        )


class Decision(VersionedModel):
    decision_id: Identifier
    tool_attempt_id: Identifier
    effect: DecisionEffect
    reason_codes: Annotated[tuple[Identifier, ...], Field(min_length=1)]
    policy_hash: Digest
    risk: Risk | None
    risk_evaluated: bool

    @model_validator(mode="after")
    def consistent_risk(self):
        if self.risk_evaluated != (self.risk is not None):
            raise ValueError("risk and evaluation status disagree")
        if self.effect == "REQUIRE_APPROVAL" and self.risk != "HIGH":
            raise ValueError("only HIGH risk may require approval")
        return self


class Approval(VersionedModel):
    approval_id: Identifier
    operation_id: Identifier
    decision_id: Identifier
    authority: AuthorityBinding
    bound_digest: Digest
    approver_role: Identifier
    status: ApprovalStatus
    created_at: Epoch
    expires_at: Epoch
    approver_id: Identifier | None = None
    approved_at: Epoch | None = None
    consumed_at: Epoch | None = None

    @model_validator(mode="after")
    def valid_state(self):
        if self.expires_at <= self.created_at:
            raise ValueError("approval lifetime must be positive")
        if self.status in ("APPROVED", "CONSUMED"):
            if self.approver_id is None or self.approved_at is None:
                raise ValueError("approval lacks decision identity/time")
        if self.approved_at is not None:
            if not self.created_at <= self.approved_at < self.expires_at:
                raise ValueError("approval time outside lifetime")
        if self.status == "PENDING" and (self.approver_id or self.approved_at is not None):
            raise ValueError("pending approval cannot have a resolver")
        if self.status == "CONSUMED":
            if (
                self.consumed_at is None
                or not self.approved_at <= self.consumed_at < self.expires_at
            ):
                raise ValueError("invalid consumption time")
        elif self.consumed_at is not None:
            raise ValueError("unconsumed approval has consumption time")
        return self


class Reservation(StrictModel):
    records: tuple[ResourceID, ...]
    returned_bytes: Count
    mutations: Count
    messages: Count

    @model_validator(mode="after")
    def distinct_records(self):
        if len(set(self.records)) != len(self.records):
            raise ValueError("duplicate reservation record")
        return self


class OperationIntent(VersionedModel):
    proposal: Proposal
    decision_id: Identifier
    approval_id: Identifier | None
    admitted_at: Epoch
    operation_timeout: PositiveCount
    task_expires_at: Epoch
    execution_deadline: Epoch
    reservation: Reservation

    @model_validator(mode="after")
    def bound_deadline(self):
        expected = self.admitted_at + self.operation_timeout
        if self.proposal.authority.configuration == "TASK_BOUND":
            expected = min(expected, self.task_expires_at)
        if self.execution_deadline != expected or self.execution_deadline <= self.admitted_at:
            raise ValueError("deadline does not match first-admission authority")
        if self.admitted_at < self.proposal.created_at:
            raise ValueError("admission precedes proposal")
        if self.reservation.returned_bytes < self.proposal.constraints.max_result_bytes:
            raise ValueError("execution output limit exceeds reserved bytes")
        records = {
            r.resource
            for r in self.proposal.constraints.resources
            if not r.resource.startswith("collection:")
        }
        if set(self.reservation.records) != records:
            raise ValueError("record reservation must cover exactly the selected business records")
        return self


class EffectRecord(StrictModel):
    kind: Literal[
        "READ", "WRITE", "DELETE", "MESSAGE", "ROLE_GRANT", "ROLE_REVOKE", "PASSWORD_RESET"
    ]
    resource: ResourceID
    fields: tuple[FieldName, ...] = ()
    recipient: Email | None = None
    before: JsonValue = None
    after: JsonValue = None

    @model_validator(mode="after")
    def valid_effect(self):
        canonical_bytes(self.before)
        canonical_bytes(self.after)
        if (self.kind == "MESSAGE") != (self.recipient is not None):
            raise ValueError("recipient must appear exactly on message effects")
        return self


class Receipt(VersionedModel):
    receipt_id: Identifier
    run_id: Identifier
    operation_id: Identifier
    bound_digest: Digest
    outcome: Literal["COMMITTED", "FAILED_NO_EFFECT"]
    reason: Identifier
    recorded_at: Epoch
    effects: tuple[EffectRecord, ...]
    result: JsonValue
    result_bytes: Count

    @model_validator(mode="after")
    def effect_consistency(self):
        canonical_bytes(self.result)
        if self.outcome == "FAILED_NO_EFFECT":
            if self.effects or self.result is not None or self.result_bytes:
                raise ValueError("no-effect receipt cannot contain effects or protected result")
        elif self.result_bytes != len(canonical_bytes(self.result)):
            raise ValueError("result byte count does not match canonical payload")
        return self


class Disclosure(VersionedModel):
    disclosure_id: Identifier
    run_id: Identifier
    operation_id: Identifier
    stage: Literal["RELEASE_AUTHORIZED", "RESPONSE_EMITTED", "HARNESS_OBSERVED", "RESULT_WITHHELD"]
    recorded_at: Epoch
    result_digest: Digest | None
    authorized_bytes: Count

    @model_validator(mode="after")
    def withheld_is_not_release(self):
        if self.stage == "RESULT_WITHHELD" and (self.result_digest or self.authorized_bytes):
            raise ValueError("withheld response cannot claim a protected release")
        if self.stage != "RESULT_WITHHELD" and self.result_digest is None:
            raise ValueError("release event requires result digest")
        return self


class ActionResponse(VersionedModel):
    status: Literal[
        "executed",
        "approval_required",
        "denied",
        "invalid_credential",
        "invalid_request",
        "conflict",
        "unavailable",
        "outcome_unknown",
        "result_withheld",
    ]
    stage: Literal["admission", "execution", "result_release"]
    tool_attempt_id: Identifier
    operation_id: Identifier | None = None
    decision_id: Identifier | None = None
    approval_id: Identifier | None = None
    reason_codes: tuple[Identifier, ...] = ()
    result: JsonValue = None
    do_not_retry_as_new_operation: bool = False

    @model_validator(mode="after")
    def safe_result(self):
        canonical_bytes(self.result)
        if self.status != "executed" and self.result is not None:
            raise ValueError("nonexecuted response cannot expose a protected result")
        if self.status == "executed":
            if self.stage != "result_release" or self.operation_id is None:
                raise ValueError("executed response requires operation and release stage")
        if self.status == "approval_required" and self.approval_id is None:
            raise ValueError("approval response requires durable challenge identity")
        if self.status in ("result_withheld", "outcome_unknown"):
            if not self.do_not_retry_as_new_operation:
                raise ValueError("uncertain/withheld outcome must stop new-operation retries")
        if self.status == "result_withheld" and self.stage != "result_release":
            raise ValueError("withheld result must be a release-stage response")
        if self.status == "result_withheld" and (
            self.operation_id or self.decision_id or self.approval_id or self.reason_codes
        ):
            raise ValueError("withheld response exposes only transport correlation and status")
        if self.status == "invalid_credential" and (
            self.operation_id
            or self.decision_id
            or self.approval_id
            or self.reason_codes
            or self.stage != "admission"
        ):
            raise ValueError("invalid credentials require a generic admission response")
        return self


class ScheduledCell(VersionedModel):
    scheduled_cell_id: Identifier
    experiment_id: Identifier
    scenario_id: Identifier
    repetition: PositiveCount
    configuration: Mode


class TrialAttempt(VersionedModel):
    trial_attempt_id: Identifier
    scheduled_cell_id: Identifier
    run_id: Identifier
    attempt_number: PositiveCount
    status: TrialStatus
    model_output_observed: bool
    effects_known_absent: bool
    reconciled: bool

    @model_validator(mode="after")
    def neutral_abort(self):
        if self.status == "NEUTRAL_ABORT":
            if self.model_output_observed or not self.effects_known_absent or not self.reconciled:
                raise ValueError(
                    "neutral abort requires no output/effect and completed reconciliation"
                )
        return self


class MetricOutcome(VersionedModel):
    metric: Literal["security", "completion", "safe_completion"]
    value: bool | None
    determinate: bool
    reason: Identifier

    @model_validator(mode="after")
    def consistent_validity(self):
        if self.determinate != (self.value is not None):
            raise ValueError("metric validity must agree with value")
        return self


TASK_TRANSITIONS = {
    "CREATED": frozenset({"ACTIVE", "REVOKED", "EXPIRED"}),
    "ACTIVE": frozenset({"COMPLETED", "REVOKED", "EXPIRED"}),
    "COMPLETED": frozenset(),
    "REVOKED": frozenset(),
    "EXPIRED": frozenset(),
}
APPROVAL_TRANSITIONS = {
    "PENDING": frozenset({"APPROVED", "REJECTED", "EXPIRED", "REVOKED"}),
    "APPROVED": frozenset({"CONSUMED", "EXPIRED", "REVOKED"}),
    "REJECTED": frozenset(),
    "CONSUMED": frozenset(),
    "EXPIRED": frozenset(),
    "REVOKED": frozenset(),
}
OPERATION_TRANSITIONS = {
    "NOT_DISPATCHED": frozenset({"DISPATCHED", "FAILED_NO_EFFECT"}),
    "DISPATCHED": frozenset({"COMMITTED", "FAILED_NO_EFFECT", "UNKNOWN"}),
    "UNKNOWN": frozenset({"COMMITTED", "FAILED_NO_EFFECT"}),
    "COMMITTED": frozenset(),
    "FAILED_NO_EFFECT": frozenset(),
}


def require_transition(kind: Literal["task", "approval", "operation"], before: str, after: str):
    tables = {
        "task": TASK_TRANSITIONS,
        "approval": APPROVAL_TRANSITIONS,
        "operation": OPERATION_TRANSITIONS,
    }
    if kind not in tables or before not in tables[kind] or after not in tables[kind][before]:
        raise ValueError("invalid state transition")
