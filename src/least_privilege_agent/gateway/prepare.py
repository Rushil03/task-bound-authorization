"""Construct new task-bound proposals only after current locked checks."""

from contextlib import closing
from dataclasses import dataclass

from pydantic import TypeAdapter

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Identifier, PositiveCount
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.protocol import (
    AuthorityBinding,
    ExecutionConstraints,
    Proposal,
    ResourceSelection,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.proposals import ProposalConflict, lookup_in, record_in
from least_privilege_agent.gateway.request_links import record_request_link_in
from least_privilege_agent.gateway.task_projection_versions import task_projection_versions
from least_privilege_agent.identity.credentials import AgentCredentials
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.versions import current_scope
from least_privilege_agent.policy.projection import project_task_action
from least_privilege_agent.tools.database import Database


class ProposalUnavailable(ValueError):
    """A new proposal cannot be constructed within current task limits."""


@dataclass(frozen=True)
class PreparedProposal:
    proposal: Proposal
    reused: bool


def prepare_task_proposal(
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
    """Look up a signed caller's key before fetching current business metadata.

    This records a proposal, never an ALLOW or tool-dispatch grant. A replay
    returns the original immutable proposal for later recovery/release checks.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and proposal stores must match")
    if control.path.resolve() == business.path.resolve():
        raise ValueError("control and business stores must be separate files")
    claims = credentials.authenticate_task(token)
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
                if prior.authority.task_id != claims.task_id:
                    raise ProposalConflict("idempotency key belongs to another task")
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
                    current_claims = credentials.validate_task_in(
                        token, control_connection, claims.task_id
                    )
                    now = credentials.clock()
                    bundle, run, state = control.current_task_in(
                        control_connection, claims.task_id, now=now
                    )
                    if (
                        current_claims.run_id != bundle.task.run_id
                        or max_result_bytes > bundle.task.limits.returned_bytes
                    ):
                        raise ProposalUnavailable("proposal exceeds current task authority")
                    request = MetadataRequest(
                        resources=tuple(
                            record.resource for record in bundle.provenance.metadata.records
                        )
                    )
                    metadata = business.metadata_in(
                        business_connection, bundle.task.run_id, request
                    )
                    scope = current_scope(bundle, metadata)
                    projection = project_task_action(bundle, metadata, action)
                    versions = task_projection_versions(
                        business, business_connection, bundle, scope, projection
                    )
                    parameters = action.parameters
                    destinations = ()
                    if hasattr(parameters, "recipient"):
                        destinations = (
                            parameters.recipient,
                            *parameters.cc,
                            *parameters.bcc,
                        )
                    proposal = Proposal(
                        operation_id=operation_id,
                        idempotency_key=idempotency_key,
                        created_at=now,
                        action=action,
                        authority=AuthorityBinding(
                            run_id=bundle.task.run_id,
                            user_id=bundle.task.user_id,
                            agent_id=bundle.task.agent_id,
                            task_id=bundle.task.task_id,
                            workflow_id=bundle.task.workflow_id,
                            policy_hash=bundle.task.policy_hash,
                            configuration=bundle.task.configuration,
                            principal_epoch=run.run_epoch,
                            task_epoch=state.revocation_epoch,
                        ),
                        preconditions=versions,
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
                    credentials.validate_task_in(token, control_connection, claims.task_id)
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
