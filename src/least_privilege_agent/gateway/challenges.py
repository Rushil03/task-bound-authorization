"""Immutable pending HIGH-risk challenges; resolution and consumption belong to P05."""

import sqlite3
from dataclasses import dataclass
from uuid import uuid4

from least_privilege_agent.contracts.protocol import Approval, Decision, Proposal
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.policy.binding import GatewayPolicySnapshot


class ChallengeCorrupt(RuntimeError):
    """Stored challenge cannot be trusted."""


class ChallengeUnavailable(ValueError):
    """A new challenge would exceed frozen authority or pending bounds."""


@dataclass(frozen=True)
class ChallengeRecord:
    approval: Approval
    decision: Decision


def _stored(connection: sqlite3.Connection, row: sqlite3.Row) -> ChallengeRecord:
    try:
        approval = parse_wire(Approval, row["approval_payload"])
        decision = parse_wire(Decision, row["decision_payload"])
        proposal_row = connection.execute(
            "SELECT run_id,principal_id,idempotency_key,payload "
            "FROM proposals WHERE operation_id=?",
            (approval.operation_id,),
        ).fetchone()
        if proposal_row is None:
            raise ChallengeCorrupt("challenge lacks immutable proposal")
        candidate = parse_wire(Proposal, proposal_row["payload"])
        proposal = lookup_in(
            connection,
            proposal_row["run_id"],
            proposal_row["principal_id"],
            proposal_row["idempotency_key"],
            candidate.action,
        )
        if (
            digest(approval) != row["approval_digest"]
            or digest(decision) != row["decision_digest"]
            or approval.approval_id != row["approval_id"]
            or approval.operation_id != row["operation_id"]
            or approval.decision_id != row["decision_id"]
            or approval.authority.task_id != row["task_id"]
            or approval.status != "PENDING"
            or proposal is None
            or approval.authority != proposal.authority
            or approval.bound_digest != proposal.bound_digest
            or decision.decision_id != approval.decision_id
            or decision.effect != "REQUIRE_APPROVAL"
            or decision.risk != "HIGH"
            or not decision.risk_evaluated
            or decision.policy_hash != approval.authority.policy_hash
        ):
            raise ChallengeCorrupt("challenge digest or authority differs")
        return ChallengeRecord(approval, decision)
    except ValueError as error:
        raise ChallengeCorrupt("stored challenge is invalid") from error


def lookup_challenge_in(
    connection: sqlite3.Connection, operation_id: str
) -> ChallengeRecord | None:
    if not connection.in_transaction:
        raise ValueError("challenge lookup requires a control transaction")
    row = connection.execute(
        "SELECT * FROM approval_challenges WHERE operation_id=?", (operation_id,)
    ).fetchone()
    return _stored(connection, row) if row is not None else None


def lookup_challenge_by_id_in(
    connection: sqlite3.Connection, approval_id: str
) -> ChallengeRecord | None:
    if not connection.in_transaction:
        raise ValueError("challenge lookup requires a control transaction")
    row = connection.execute(
        "SELECT * FROM approval_challenges WHERE approval_id=?", (approval_id,)
    ).fetchone()
    return _stored(connection, row) if row is not None else None


def record_challenge_in(
    connection: sqlite3.Connection,
    proposal: Proposal,
    decision: Decision,
    snapshot: GatewayPolicySnapshot,
    *,
    approver_role: str,
    now: int,
    task_expires_at: int,
) -> ChallengeRecord:
    """Persist one bounded PENDING challenge; retries reuse its original decision."""
    if not connection.in_transaction:
        raise ValueError("challenge creation requires a control transaction")
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    decision = parse_wire(Decision, canonical_bytes(decision))
    snapshot = parse_wire(GatewayPolicySnapshot, canonical_bytes(snapshot))
    authority = proposal.authority
    if (
        authority.configuration != "TASK_BOUND"
        or decision.effect != "REQUIRE_APPROVAL"
        or decision.risk != "HIGH"
        or decision.policy_hash != authority.policy_hash
        or lookup_in(
            connection,
            authority.run_id,
            authority.agent_id,
            proposal.idempotency_key,
            proposal.action,
        )
        != proposal
    ):
        raise ChallengeUnavailable("challenge lacks current task proposal authority")
    prior = lookup_challenge_in(connection, proposal.operation_id)
    if prior is not None:
        if now >= prior.approval.expires_at:
            raise ChallengeUnavailable("frozen challenge expired; use a new operation")
        return prior
    pending = 0
    for row in connection.execute(
        "SELECT * FROM approval_challenges WHERE task_id=?", (authority.task_id,)
    ):
        existing = _stored(connection, row)
        pending += existing.approval.expires_at > now
    if pending >= snapshot.max_pending_challenges:
        raise ChallengeUnavailable("task has too many pending challenges")
    expires_at = min(task_expires_at, now + snapshot.approval_timeout_seconds)
    approval = Approval(
        approval_id=str(uuid4()),
        operation_id=proposal.operation_id,
        decision_id=decision.decision_id,
        authority=authority,
        bound_digest=proposal.bound_digest,
        approver_role=approver_role,
        status="PENDING",
        created_at=now,
        expires_at=expires_at,
    )
    try:
        connection.execute(
            "INSERT INTO approval_challenges VALUES(?,?,?,?,?,?,?,?)",
            (
                approval.approval_id,
                approval.operation_id,
                authority.task_id,
                decision.decision_id,
                canonical_bytes(approval),
                digest(approval),
                canonical_bytes(decision),
                digest(decision),
            ),
        )
    except sqlite3.IntegrityError as error:
        raise ChallengeUnavailable("challenge identity already exists") from error
    return ChallengeRecord(approval, decision)
