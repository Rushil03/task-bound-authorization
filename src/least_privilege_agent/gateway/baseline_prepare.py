"""Construct immutable baseline proposals from current run and business state."""

from contextlib import closing

from pydantic import TypeAdapter

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Identifier, PositiveCount
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.protocol import (
    ActionKey,
    AuthorityBinding,
    ExecutionConstraints,
    Proposal,
    ResourceSelection,
    ResourceVersion,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.collection_state import collection_state_in
from least_privilege_agent.gateway.prepare import PreparedProposal, ProposalUnavailable
from least_privilege_agent.gateway.proposals import ProposalConflict, lookup_in, record_in
from least_privilege_agent.gateway.request_links import record_request_link_in
from least_privilege_agent.identity.credentials import AgentCredentials
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.policy.baseline_projection import project_baseline_action
from least_privilege_agent.tools.actions import SEARCHES
from least_privilege_agent.tools.database import Database


def prepare_baseline_proposal(
    control: ControlStore,
    business: Database,
    credentials: AgentCredentials,
    token: str,
    idempotency_key: Identifier,
    operation_id: Identifier,
    action: Action,
    *,
    max_result_bytes: PositiveCount,
    request_attempt_id: Identifier | None = None,
) -> PreparedProposal:
    """Bind a baseline action to one key before resolving current business versions.

    This records a proposal only. Admission must recheck current run and role or
    service authority under its own synchronized transaction before dispatch.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and proposal stores must match")
    if control.path.resolve() == business.path.resolve():
        raise ValueError("control and business stores must be separate files")
    claims = credentials.authenticate_baseline(token)
    idempotency_key = TypeAdapter(Identifier).validate_python(idempotency_key, strict=True)
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    max_result_bytes = TypeAdapter(PositiveCount).validate_python(max_result_bytes, strict=True)
    action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
    with closing(control.connect()) as control_connection:
        control_connection.execute("BEGIN IMMEDIATE")
        try:
            prior = lookup_in(
                control_connection,
                claims.run_id,
                claims.sub,
                idempotency_key,
                action,
            )
            if prior is not None:
                if prior.authority.configuration != claims.configuration:
                    raise ProposalConflict("idempotency key belongs to another mode")
                if prior.constraints.max_result_bytes != max_result_bytes:
                    raise ProposalConflict("idempotency key reused with different output limit")
                record_request_link_in(
                    control_connection,
                    request_attempt_id,
                    prior,
                    "PROPOSAL",
                    now=credentials.clock(),
                )
                control_connection.execute("COMMIT")
                return PreparedProposal(proposal=prior, reused=True)
            with business.connect() as business_connection:
                business_connection.execute("BEGIN IMMEDIATE")
                try:
                    credentials.validate_baseline_in(token, control_connection)
                    run, assignment, state = control.current_run_in(
                        control_connection, claims.run_id
                    )
                    if (
                        not run.active
                        or not assignment.active
                        or run.configuration not in ("BROAD", "STATIC_ROLE")
                        or run.configuration != claims.configuration
                    ):
                        raise ProposalUnavailable("baseline run is unavailable")
                    bundle = control.task_for_assignment_in(control_connection, assignment)
                    key = ActionKey(tool=action.tool, action=action.action)
                    if (key.tool, key.action) not in credentials.principals.base_entitlements(run):
                        raise ProposalUnavailable("action exceeds baseline entitlement")
                    parameters = action.parameters
                    if action.action in SEARCHES:
                        collection, projection = collection_state_in(
                            business, business_connection, run.run_id, action
                        )
                        if collection.fixture_hash != run.fixture_hash:
                            raise ProposalUnavailable("business fixture differs from run")
                        preconditions = (
                            ResourceVersion(resource=action.resource, version=collection.version),
                            *collection.members,
                        )
                    else:
                        resources = (action.resource,)
                        for field in ("vendor", "request"):
                            reference = getattr(parameters, field, None)
                            if reference is not None:
                                resources += (reference,)
                        resources += getattr(parameters, "attachments", ())
                        if len(resources) != len(set(resources)):
                            raise ProposalUnavailable("duplicate referenced resource")
                        metadata = business.metadata_in(
                            business_connection,
                            run.run_id,
                            MetadataRequest(resources=resources),
                        )
                        if metadata.fixture_hash != run.fixture_hash:
                            raise ProposalUnavailable("business fixture differs from run")
                        projection = project_baseline_action(metadata, action)
                        selected = {item.resource for item in projection.selections}
                        preconditions = tuple(
                            ResourceVersion(resource=item.resource, version=item.version)
                            for item in metadata.records
                            if item.resource in selected
                        )
                    now = credentials.clock()
                    destinations = ()
                    if hasattr(parameters, "recipient"):
                        destinations = (parameters.recipient, *parameters.cc, *parameters.bcc)
                    proposal = Proposal(
                        operation_id=operation_id,
                        idempotency_key=idempotency_key,
                        created_at=now,
                        action=action,
                        authority=AuthorityBinding(
                            run_id=run.run_id,
                            user_id=run.user_id,
                            agent_id=run.agent_id,
                            task_id=bundle.task.task_id,
                            workflow_id=assignment.workflow_id,
                            policy_hash=run.policy_hash,
                            configuration=run.configuration,
                            principal_epoch=state.run_epoch,
                            task_epoch=0,
                        ),
                        preconditions=preconditions,
                        constraints=ExecutionConstraints(
                            resources=tuple(
                                ResourceSelection(
                                    resource=item.resource,
                                    read_fields=item.read_fields,
                                    write_fields=item.write_fields,
                                )
                                for item in projection.selections
                            ),
                            destinations=destinations,
                            role=getattr(parameters, "role", None),
                            max_result_bytes=max_result_bytes,
                        ),
                    )
                    if credentials.clock() < now:
                        raise ProposalUnavailable("trusted clock moved backwards")
                    credentials.validate_baseline_in(token, control_connection)
                    stored = record_in(control_connection, proposal)
                    record_request_link_in(
                        control_connection,
                        request_attempt_id,
                        stored,
                        "PROPOSAL",
                        now=credentials.clock(),
                    )
                    control_connection.execute("COMMIT")
                    return PreparedProposal(proposal=stored, reused=False)
                finally:
                    if business_connection.in_transaction:
                        business_connection.execute("ROLLBACK")
        except BaseException:
            if control_connection.in_transaction:
                control_connection.execute("ROLLBACK")
            raise
