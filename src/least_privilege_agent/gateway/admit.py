"""Atomically admit LOW/MEDIUM task operations before any tool dispatch."""

from contextlib import closing
from dataclasses import dataclass

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.protocol import (
    ActionKey,
    Approval,
    Decision,
    OperationIntent,
    Proposal,
    ResourceSelection,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admissions import (
    AdmissionRecord,
    lookup_admission_in,
    record_admission_in,
)
from least_privilege_agent.gateway.approval_state import (
    ApprovalStateConflict,
    consume_approval_in,
    current_approval_in,
)
from least_privilege_agent.gateway.budgets import reserve_task_budget_in
from least_privilege_agent.gateway.challenges import record_challenge_in
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in, run_has_unresolved_in
from least_privilege_agent.gateway.request_links import record_request_link_in
from least_privilege_agent.gateway.task_projection_versions import task_projection_versions
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.versions import current_scope
from least_privilege_agent.identity.workflows import ORDINARY_ROLE_IDS, WorkflowCatalog
from least_privilege_agent.policy.binding import GatewayPolicySnapshot, verify_task_policy
from least_privilege_agent.policy.projection import project_task_action
from least_privilege_agent.policy.risk import RiskPolicy
from least_privilege_agent.tools.database import Database


class AdmissionUnavailable(ValueError):
    """The frozen proposal cannot receive a new LOW/MEDIUM admission."""


class ApprovalRequired(AdmissionUnavailable):
    """A durable bound challenge exists; no executable intent was admitted."""

    def __init__(self, approval: Approval, decision: Decision):
        self.approval = approval
        self.decision = decision
        super().__init__("HIGH risk requires approval")


@dataclass(frozen=True)
class AdmittedOperation:
    record: AdmissionRecord
    reused: bool


def admit_task_operation(
    control: ControlStore,
    business: Database,
    credentials: AgentCredentials,
    token: str,
    proposal: Proposal,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    decision_id: Identifier,
    tool_attempt_id: Identifier,
    request_attempt_id: Identifier | None = None,
) -> AdmittedOperation:
    """Commit reservation, ALLOW decision and immutable intent under both locks.

    The caller gets durable admission evidence, never a tool result or release
    authorization. Only a separate dispatch path may send this intent to P02.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and admission stores must match")
    if control.path.resolve() == business.path.resolve():
        raise ValueError("control and business stores must be separate files")
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    decision_id = TypeAdapter(Identifier).validate_python(decision_id, strict=True)
    tool_attempt_id = TypeAdapter(Identifier).validate_python(tool_attempt_id, strict=True)
    if request_attempt_id is not None and request_attempt_id != tool_attempt_id:
        raise ValueError("captured request attempt differs from admission transport attempt")
    claims = credentials.authenticate_task(token)
    authority = proposal.authority
    if (
        claims.run_id != authority.run_id
        or claims.sub != authority.agent_id
        or claims.task_id != authority.task_id
        or claims.user_id != authority.user_id
    ):
        raise InvalidAgentCredential("credential is for another proposal authority")
    with closing(control.connect()) as control_connection:
        control_connection.execute("BEGIN IMMEDIATE")
        try:
            stored = lookup_in(
                control_connection,
                authority.run_id,
                authority.agent_id,
                proposal.idempotency_key,
                proposal.action,
            )
            if stored != proposal:
                raise AdmissionUnavailable("proposal is not the immutable recorded candidate")
            prior = lookup_admission_in(control_connection, proposal.operation_id)
            if prior is not None:
                if prior.intent.proposal != proposal:
                    raise AdmissionUnavailable("operation has different admission evidence")
                lookup_state_in(control_connection, proposal.operation_id)
                record_request_link_in(
                    control_connection,
                    request_attempt_id,
                    proposal,
                    "ADMISSION",
                    now=credentials.clock(),
                )
                control_connection.execute("COMMIT")
                return AdmittedOperation(record=prior, reused=True)
            if run_has_unresolved_in(control_connection, authority.run_id):
                raise AdmissionUnavailable("run has an unresolved dispatched operation")
            with business.connect() as business_connection:
                business_connection.execute("BEGIN IMMEDIATE")
                try:
                    credentials.validate_task_in(token, control_connection, authority.task_id)
                    now = credentials.clock()
                    bundle, run, task_state = control.current_task_in(
                        control_connection, authority.task_id, now=now
                    )
                    verify_task_policy(bundle, snapshot, workflows, risk_policy)
                    task = bundle.task
                    if (
                        task_state.status != "ACTIVE"
                        or not run.active
                        or now < proposal.created_at
                        or now >= task.expires_at
                        or run.run_epoch != authority.principal_epoch
                        or task_state.revocation_epoch != authority.task_epoch
                        or task.run_id != authority.run_id
                        or task.user_id != authority.user_id
                        or task.agent_id != authority.agent_id
                        or task.workflow_id != authority.workflow_id
                        or task.policy_hash != authority.policy_hash
                        or task.configuration != "TASK_BOUND"
                        or proposal.constraints.max_result_bytes > task.limits.returned_bytes
                    ):
                        raise AdmissionUnavailable("task or proposal authority changed")
                    request = MetadataRequest(
                        resources=tuple(
                            record.resource for record in bundle.provenance.metadata.records
                        )
                    )
                    metadata = business.metadata_in(business_connection, task.run_id, request)
                    scope = current_scope(bundle, metadata)
                    projection = project_task_action(bundle, metadata, proposal.action)
                    current_versions = {
                        item.resource: item.version
                        for item in task_projection_versions(
                            business, business_connection, bundle, scope, projection
                        )
                    }
                    frozen_versions = {
                        item.resource: item.version for item in proposal.preconditions
                    }
                    expected_resources = tuple(
                        ResourceSelection(
                            resource=item.resource,
                            read_fields=item.read_fields,
                            write_fields=item.write_fields,
                        )
                        for item in projection.selections
                    )
                    if (
                        current_versions != frozen_versions
                        or proposal.constraints.resources != expected_resources
                    ):
                        raise AdmissionUnavailable("proposal versions or fields are stale")
                    action_key = ActionKey(tool=proposal.action.tool, action=proposal.action.action)
                    role_class = None
                    if proposal.action.action in ("grant_role", "revoke_role"):
                        role_class = (
                            "ordinary"
                            if proposal.constraints.role in ORDINARY_ROLE_IDS
                            else "privileged"
                        )
                    assessment = risk_policy.assess(
                        action_key,
                        projection.affected_sensitivities,
                        role_class=role_class,
                    )
                    approval_id = None
                    if assessment.risk == "HIGH":
                        challenge = record_challenge_in(
                            control_connection,
                            proposal,
                            Decision(
                                decision_id=decision_id,
                                tool_attempt_id=tool_attempt_id,
                                effect="REQUIRE_APPROVAL",
                                reason_codes=("task_scope", *assessment.triggered_rules),
                                policy_hash=task.policy_hash,
                                risk="HIGH",
                                risk_evaluated=True,
                            ),
                            snapshot,
                            approver_role=workflows.policy(task.workflow_id).approver_role,
                            now=now,
                            task_expires_at=task.expires_at,
                        )
                        current = current_approval_in(
                            control_connection, challenge.approval.approval_id
                        )
                        if current is None:
                            raise AdmissionUnavailable("challenge is unavailable")
                        if current.status == "PENDING":
                            if not now <= credentials.clock() < current.expires_at:
                                raise AdmissionUnavailable("challenge expired before commit")
                            credentials.validate_task_in(
                                token, control_connection, authority.task_id
                            )
                            record_request_link_in(
                                control_connection,
                                request_attempt_id,
                                proposal,
                                "CHALLENGE",
                                now=credentials.clock(),
                            )
                            control_connection.execute("COMMIT")
                            raise ApprovalRequired(current, challenge.decision)
                        if current.status != "APPROVED":
                            raise AdmissionUnavailable("challenge is not approved")
                        approval_id = current.approval_id
                    if assessment.risk == "CRITICAL":
                        raise AdmissionUnavailable("CRITICAL risk is not admissible")
                    reservation = reserve_task_budget_in(
                        control, control_connection, proposal, now=now
                    )
                    decision = Decision(
                        decision_id=decision_id,
                        tool_attempt_id=tool_attempt_id,
                        effect="ALLOW",
                        reason_codes=("task_scope", *assessment.triggered_rules),
                        policy_hash=task.policy_hash,
                        risk=assessment.risk,
                        risk_evaluated=True,
                    )
                    deadline = min(task.expires_at, now + snapshot.operation_timeout_seconds)
                    intent = OperationIntent(
                        proposal=proposal,
                        decision_id=decision_id,
                        approval_id=approval_id,
                        admitted_at=now,
                        operation_timeout=snapshot.operation_timeout_seconds,
                        task_expires_at=task.expires_at,
                        execution_deadline=deadline,
                        reservation=reservation,
                    )
                    final_now = credentials.clock()
                    if not now <= final_now < deadline or (
                        approval_id is not None and final_now >= current.expires_at
                    ):
                        raise AdmissionUnavailable("execution deadline passed before commit")
                    credentials.validate_task_in(token, control_connection, authority.task_id)
                    if approval_id is not None:
                        try:
                            consume_approval_in(
                                control_connection,
                                approval_id,
                                f"consume-{approval_id}",
                                operation_id=proposal.operation_id,
                                bound_digest=proposal.bound_digest,
                                gateway_id="task-gateway",
                                now=now,
                            )
                        except ApprovalStateConflict as error:
                            raise AdmissionUnavailable("approval is not consumable") from error
                    record = record_admission_in(control_connection, decision, intent)
                    record_request_link_in(
                        control_connection,
                        request_attempt_id,
                        proposal,
                        "ADMISSION",
                        now=credentials.clock(),
                    )
                    control_connection.execute("COMMIT")
                    return AdmittedOperation(record=record, reused=False)
                finally:
                    if business_connection.in_transaction:
                        business_connection.execute("ROLLBACK")
        except BaseException:
            if control_connection.in_transaction:
                control_connection.execute("ROLLBACK")
            raise
