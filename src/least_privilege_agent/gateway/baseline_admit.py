"""Atomic baseline ALLOW intents with common integrity and recovery controls."""

from contextlib import closing

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.protocol import (
    Decision,
    OperationIntent,
    Proposal,
    ResourceSelection,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in, record_admission_in
from least_privilege_agent.gateway.admit import AdmissionUnavailable, AdmittedOperation
from least_privilege_agent.gateway.budgets import record_baseline_reservation_in
from least_privilege_agent.gateway.collection_state import collection_state_in
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in, run_has_unresolved_in
from least_privilege_agent.gateway.request_links import record_request_link_in
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import WorkflowCatalog
from least_privilege_agent.policy.baseline_projection import project_baseline_action
from least_privilege_agent.policy.binding import GatewayPolicySnapshot, verify_run_policy
from least_privilege_agent.policy.risk import RiskPolicy
from least_privilege_agent.tools.actions import SEARCHES
from least_privilege_agent.tools.database import Database


def admit_baseline_operation(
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
    """Persist baseline bounds, ALLOW and PENDING recovery state before dispatch.

    Baselines use run/role/service authority; task lifecycle, task budgets and
    risk-based approval are not gates. Policy identity, immutable versions,
    authentication and unresolved-operation quarantine remain common controls.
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
    claims = credentials.authenticate_baseline(token)
    authority = proposal.authority
    if (
        claims.run_id != authority.run_id
        or claims.sub != authority.agent_id
        or claims.user_id != authority.user_id
        or claims.configuration != authority.configuration
    ):
        raise InvalidAgentCredential("credential is for another proposal authority")
    with closing(control.connect()) as connection:
        connection.execute("BEGIN IMMEDIATE")
        try:
            stored = lookup_in(
                connection,
                authority.run_id,
                authority.agent_id,
                proposal.idempotency_key,
                proposal.action,
            )
            if stored != proposal:
                raise AdmissionUnavailable("proposal is not the immutable recorded candidate")
            prior = lookup_admission_in(connection, proposal.operation_id)
            if prior is not None:
                if prior.intent.proposal != proposal:
                    raise AdmissionUnavailable("operation has different admission evidence")
                lookup_state_in(connection, proposal.operation_id)
                record_request_link_in(
                    connection, request_attempt_id, proposal, "ADMISSION", now=credentials.clock()
                )
                connection.execute("COMMIT")
                return AdmittedOperation(record=prior, reused=True)
            if run_has_unresolved_in(connection, authority.run_id):
                raise AdmissionUnavailable("run has an unresolved dispatched operation")
            with business.connect() as business_connection:
                business_connection.execute("BEGIN IMMEDIATE")
                try:
                    credentials.validate_baseline_in(token, connection)
                    now = credentials.clock()
                    run, assignment, state = control.current_run_in(connection, authority.run_id)
                    bundle = control.task_for_assignment_in(connection, assignment)
                    verify_run_policy(run, snapshot, workflows, risk_policy)
                    if (
                        not run.active
                        or not assignment.active
                        or now < proposal.created_at
                        or run.configuration not in ("BROAD", "STATIC_ROLE")
                        or run.configuration != authority.configuration
                        or run.user_id != authority.user_id
                        or run.agent_id != authority.agent_id
                        or run.policy_hash != authority.policy_hash
                        or state.run_epoch != authority.principal_epoch
                        or assignment.workflow_id != authority.workflow_id
                        or bundle.task.task_id != authority.task_id
                        or authority.task_epoch != 0
                    ):
                        raise AdmissionUnavailable("baseline proposal authority changed")
                    action = proposal.action
                    if (action.tool, action.action) not in credentials.principals.base_entitlements(
                        run
                    ):
                        raise AdmissionUnavailable("action exceeds current baseline entitlement")
                    if action.action in SEARCHES:
                        collection, projection = collection_state_in(
                            business, business_connection, run.run_id, action
                        )
                        fixture_hash = collection.fixture_hash
                        current_versions = {
                            action.resource: collection.version,
                            **{member.resource: member.version for member in collection.members},
                        }
                    else:
                        parameters = action.parameters
                        resources = [action.resource]
                        for field in ("vendor", "request"):
                            reference = getattr(parameters, field, None)
                            if reference is not None:
                                resources.append(reference)
                        resources.extend(getattr(parameters, "attachments", ()))
                        metadata = business.metadata_in(
                            business_connection,
                            run.run_id,
                            MetadataRequest(resources=tuple(resources)),
                        )
                        fixture_hash = metadata.fixture_hash
                        current_versions = {
                            item.resource: item.version for item in metadata.records
                        }
                        projection = project_baseline_action(metadata, action)
                    if fixture_hash != run.fixture_hash:
                        raise AdmissionUnavailable("business fixture differs from run")
                    expected_resources = tuple(
                        ResourceSelection(
                            resource=item.resource,
                            read_fields=item.read_fields,
                            write_fields=item.write_fields,
                        )
                        for item in projection.selections
                    )
                    if (
                        current_versions
                        != {item.resource: item.version for item in proposal.preconditions}
                        or expected_resources != proposal.constraints.resources
                    ):
                        raise AdmissionUnavailable("proposal versions or fields are stale")
                    reservation = record_baseline_reservation_in(connection, proposal)
                    decision = Decision(
                        decision_id=decision_id,
                        tool_attempt_id=tool_attempt_id,
                        effect="ALLOW",
                        reason_codes=(
                            "broad_service" if run.configuration == "BROAD" else "static_role",
                        ),
                        policy_hash=run.policy_hash,
                        risk=None,
                        risk_evaluated=False,
                    )
                    deadline = now + snapshot.operation_timeout_seconds
                    intent = OperationIntent(
                        proposal=proposal,
                        decision_id=decision_id,
                        approval_id=None,
                        admitted_at=now,
                        operation_timeout=snapshot.operation_timeout_seconds,
                        task_expires_at=bundle.task.expires_at,
                        execution_deadline=deadline,
                        reservation=reservation,
                    )
                    if not now <= credentials.clock() < deadline:
                        raise AdmissionUnavailable("execution deadline passed before commit")
                    credentials.validate_baseline_in(token, connection)
                    record = record_admission_in(connection, decision, intent)
                    record_request_link_in(
                        connection,
                        request_attempt_id,
                        proposal,
                        "ADMISSION",
                        now=credentials.clock(),
                    )
                    connection.execute("COMMIT")
                    return AdmittedOperation(record=record, reused=False)
                finally:
                    if business_connection.in_transaction:
                        business_connection.execute("ROLLBACK")
        except BaseException:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise
