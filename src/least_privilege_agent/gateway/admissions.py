"""Immutable ALLOW decision and intent evidence in the control store."""

import sqlite3
from dataclasses import dataclass

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.protocol import Decision, OperationIntent, Reservation
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.approval_state import current_approval_in
from least_privilege_agent.gateway.budgets import reservation_for
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.gateway.recovery_state import initialize_pending_in


class AdmissionConflict(ValueError):
    """An operation, decision or attempt ID already has different evidence."""


class AdmissionCorrupt(RuntimeError):
    """Durable admission evidence cannot be trusted."""


@dataclass(frozen=True)
class AdmissionRecord:
    decision: Decision
    intent: OperationIntent


def _mode_risk_matches(decision: Decision, intent: OperationIntent) -> bool:
    if intent.proposal.authority.configuration == "TASK_BOUND":
        if intent.approval_id is None:
            return decision.risk in ("LOW", "MEDIUM") and decision.risk_evaluated
        return decision.risk == "HIGH" and decision.risk_evaluated
    return intent.approval_id is None and decision.risk is None and not decision.risk_evaluated


def _stored(connection: sqlite3.Connection, row: sqlite3.Row) -> AdmissionRecord:
    try:
        decision = parse_wire(Decision, row["decision_payload"])
        intent = parse_wire(OperationIntent, row["intent_payload"])
        proposal = intent.proposal
        if (
            digest(decision) != row["decision_digest"]
            or digest(intent) != row["intent_digest"]
            or proposal.operation_id != row["operation_id"]
            or proposal.authority.run_id != row["run_id"]
            or proposal.authority.task_id != row["task_id"]
            or decision.decision_id != row["decision_id"]
            or decision.tool_attempt_id != row["tool_attempt_id"]
            or decision.decision_id != intent.decision_id
            or decision.policy_hash != proposal.authority.policy_hash
            or decision.effect != "ALLOW"
            or not _mode_risk_matches(decision, intent)
        ):
            raise AdmissionCorrupt("admission digest or association mismatch")
        if intent.approval_id is not None:
            approval = current_approval_in(connection, intent.approval_id)
            if (
                approval is None
                or approval.status != "CONSUMED"
                or approval.operation_id != proposal.operation_id
                or approval.authority != proposal.authority
                or approval.bound_digest != proposal.bound_digest
                or approval.consumed_at != intent.admitted_at
            ):
                raise AdmissionCorrupt("HIGH admission lacks its consumed approval")
        recorded = lookup_in(
            connection,
            proposal.authority.run_id,
            proposal.authority.agent_id,
            proposal.idempotency_key,
            proposal.action,
        )
        if recorded != proposal:
            raise AdmissionCorrupt("admission differs from immutable proposal")
        budget = connection.execute(
            "SELECT * FROM budget_reservations WHERE operation_id=?",
            (proposal.operation_id,),
        ).fetchone()
        if budget is None:
            raise AdmissionCorrupt("admission lacks durable reservation")
        reservation = parse_wire(Reservation, budget["payload"])
        if (
            digest(reservation) != budget["payload_digest"]
            or budget["run_id"] != proposal.authority.run_id
            or budget["task_id"] != proposal.authority.task_id
            or budget["bound_digest"] != proposal.bound_digest
            or reservation != intent.reservation
            or reservation != reservation_for(proposal)
        ):
            raise AdmissionCorrupt("admission reservation differs from intent")
        return AdmissionRecord(decision=decision, intent=intent)
    except ValueError as error:
        raise AdmissionCorrupt("stored admission is invalid") from error


def lookup_admission_in(
    connection: sqlite3.Connection, operation_id: Identifier
) -> AdmissionRecord | None:
    """Return verified durable evidence; this is not a result-release check."""
    if not connection.in_transaction:
        raise ValueError("admission lookup requires a caller-held control transaction")
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    row = connection.execute(
        "SELECT * FROM admissions WHERE operation_id=?", (operation_id,)
    ).fetchone()
    return _stored(connection, row) if row is not None else None


def record_admission_in(
    connection: sqlite3.Connection, decision: Decision, intent: OperationIntent
) -> AdmissionRecord:
    """Store a checked ALLOW and its intent after same-transaction reservation."""
    if not connection.in_transaction:
        raise ValueError("admission requires a caller-held control transaction")
    decision = parse_wire(Decision, canonical_bytes(decision))
    intent = parse_wire(OperationIntent, canonical_bytes(intent))
    proposal = intent.proposal
    if (
        decision.effect != "ALLOW"
        or not _mode_risk_matches(decision, intent)
        or decision.decision_id != intent.decision_id
        or decision.policy_hash != proposal.authority.policy_hash
    ):
        raise AdmissionConflict("decision and unapproved intent do not agree")
    prior = lookup_admission_in(connection, proposal.operation_id)
    if prior is not None:
        if prior.decision != decision or prior.intent != intent:
            raise AdmissionConflict("operation already has different admission evidence")
        return prior
    try:
        connection.execute(
            "INSERT INTO admissions VALUES(?,?,?,?,?,?,?,?,?)",
            (
                proposal.operation_id,
                proposal.authority.run_id,
                proposal.authority.task_id,
                decision.decision_id,
                decision.tool_attempt_id,
                canonical_bytes(decision),
                digest(decision),
                canonical_bytes(intent),
                digest(intent),
            ),
        )
    except sqlite3.IntegrityError as error:
        if error.sqlite_errorcode not in (
            sqlite3.SQLITE_CONSTRAINT_PRIMARYKEY,
            sqlite3.SQLITE_CONSTRAINT_UNIQUE,
        ):
            raise
        raise AdmissionConflict("operation, decision or attempt already recorded") from error
    initialize_pending_in(connection, intent)
    return lookup_admission_in(connection, proposal.operation_id)
