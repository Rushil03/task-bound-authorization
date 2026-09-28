"""Durable operation progress and conservative UNKNOWN admission barrier."""

import sqlite3
from typing import Literal

from pydantic import TypeAdapter, model_validator

from least_privilege_agent.contracts.base import Count, Epoch, Identifier, StrictModel
from least_privilege_agent.contracts.protocol import OperationIntent, Receipt
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire


class RecoveryConflict(ValueError):
    """An operation transition conflicts with durable progress."""


class RecoveryCorrupt(RuntimeError):
    """Operation state or its append-only transition history is invalid."""


class OperationState(StrictModel):
    operation_id: Identifier
    run_id: Identifier
    status: Literal["PENDING", "IN_FLIGHT", "UNKNOWN", "TERMINAL"]
    revision: Count
    updated_at: Epoch
    receipt: Receipt | None

    @model_validator(mode="after")
    def terminal_evidence(self):
        if (self.status == "TERMINAL") != (self.receipt is not None):
            raise ValueError("terminal state requires exactly one receipt")
        if self.receipt is not None and (
            self.receipt.run_id != self.run_id or self.receipt.operation_id != self.operation_id
        ):
            raise ValueError("receipt belongs to another operation")
        return self


def _intent_in(connection: sqlite3.Connection, operation_id: Identifier) -> OperationIntent:
    row = connection.execute(
        "SELECT intent_payload,intent_digest FROM admissions WHERE operation_id=?",
        (operation_id,),
    ).fetchone()
    if row is None:
        raise RecoveryCorrupt("operation has no durable admission")
    try:
        intent = parse_wire(OperationIntent, row["intent_payload"])
        if digest(intent) != row["intent_digest"] or intent.proposal.operation_id != operation_id:
            raise RecoveryCorrupt("admission intent digest or operation differs")
        return intent
    except ValueError as error:
        raise RecoveryCorrupt("admission intent is invalid") from error


def _assert_bound(state: OperationState, intent: OperationIntent) -> None:
    proposal = intent.proposal
    if state.operation_id != proposal.operation_id or state.run_id != proposal.authority.run_id:
        raise RecoveryCorrupt("operation state association mismatch")
    if state.receipt is not None and state.receipt.bound_digest != proposal.bound_digest:
        raise RecoveryCorrupt("terminal receipt has another request binding")


def initialize_pending_in(
    connection: sqlite3.Connection, intent: OperationIntent
) -> OperationState:
    """Insert PENDING with the ALLOW intent in its admission transaction."""
    if not connection.in_transaction:
        raise ValueError("operation state requires a caller-held control transaction")
    intent = parse_wire(OperationIntent, canonical_bytes(intent))
    proposal = intent.proposal
    state = OperationState(
        operation_id=proposal.operation_id,
        run_id=proposal.authority.run_id,
        status="PENDING",
        revision=0,
        updated_at=intent.admitted_at,
        receipt=None,
    )
    connection.execute(
        "INSERT INTO operation_states VALUES(?,?,?,?)",
        (state.operation_id, state.run_id, canonical_bytes(state), digest(state)),
    )
    connection.execute(
        "INSERT INTO operation_state_events VALUES(?,?,?,?,?)",
        (state.operation_id, 0, canonical_bytes(state), digest(state), None),
    )
    return state


def lookup_state_in(connection: sqlite3.Connection, operation_id: Identifier) -> OperationState:
    """Verify the latest state and every event in its contiguous digest chain."""
    if not connection.in_transaction:
        raise ValueError("operation lookup requires a caller-held control transaction")
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    row = connection.execute(
        "SELECT * FROM operation_states WHERE operation_id=?", (operation_id,)
    ).fetchone()
    if row is None:
        raise RecoveryCorrupt("operation state is missing")
    intent = _intent_in(connection, operation_id)
    try:
        current = parse_wire(OperationState, row["payload"])
        if digest(current) != row["payload_digest"] or current.run_id != row["run_id"]:
            raise RecoveryCorrupt("operation state digest or row association mismatch")
        previous_digest = None
        latest = None
        for expected_revision, event in enumerate(
            connection.execute(
                "SELECT * FROM operation_state_events WHERE operation_id=? ORDER BY revision",
                (operation_id,),
            )
        ):
            state = parse_wire(OperationState, event["payload"])
            if (
                event["operation_id"] != operation_id
                or event["revision"] != expected_revision
                or state.revision != expected_revision
                or event["previous_digest"] != previous_digest
                or event["payload_digest"] != digest(state)
            ):
                raise RecoveryCorrupt("operation event chain is invalid")
            _assert_bound(state, intent)
            previous_digest = event["payload_digest"]
            latest = state
        if latest is None or latest != current:
            raise RecoveryCorrupt("latest event differs from operation state")
        _assert_bound(current, intent)
        return current
    except ValueError as error:
        raise RecoveryCorrupt("stored operation state is invalid") from error


def _advance_in(
    connection: sqlite3.Connection,
    previous: OperationState,
    target: Literal["IN_FLIGHT", "UNKNOWN", "TERMINAL"],
    *,
    now: Epoch,
    receipt: Receipt | None = None,
) -> OperationState:
    now = TypeAdapter(Epoch).validate_python(now, strict=True)
    if now < previous.updated_at:
        raise RecoveryConflict("operation clock moved backwards")
    current = OperationState(
        operation_id=previous.operation_id,
        run_id=previous.run_id,
        status=target,
        revision=previous.revision + 1,
        updated_at=now,
        receipt=receipt,
    )
    _assert_bound(current, _intent_in(connection, previous.operation_id))
    connection.execute(
        "UPDATE operation_states SET payload=?,payload_digest=? WHERE operation_id=?",
        (canonical_bytes(current), digest(current), current.operation_id),
    )
    connection.execute(
        "INSERT INTO operation_state_events VALUES(?,?,?,?,?)",
        (
            current.operation_id,
            current.revision,
            canonical_bytes(current),
            digest(current),
            digest(previous),
        ),
    )
    return current


def start_dispatch_in(
    connection: sqlite3.Connection, operation_id: Identifier, *, now: Epoch
) -> OperationState:
    """Durably mark an admitted intent before any tool request is sent."""
    state = lookup_state_in(connection, operation_id)
    intent = _intent_in(connection, operation_id)
    if state.status != "PENDING" or not intent.admitted_at <= now < intent.execution_deadline:
        raise RecoveryConflict("operation is not dispatchable")
    if run_has_unresolved_in(connection, state.run_id):
        raise RecoveryConflict("another operation in this run is unresolved")
    return _advance_in(connection, state, "IN_FLIGHT", now=now)


def start_expired_seal_in(
    connection: sqlite3.Connection, operation_id: Identifier, *, now: Epoch
) -> OperationState:
    """Mark an expired pending intent in flight for sealing, never for execution."""
    state = lookup_state_in(connection, operation_id)
    intent = _intent_in(connection, operation_id)
    if state.status != "PENDING" or now < intent.execution_deadline:
        raise RecoveryConflict("operation is not pending and expired")
    if run_has_unresolved_in(connection, state.run_id):
        raise RecoveryConflict("another operation in this run is unresolved")
    return _advance_in(connection, state, "IN_FLIGHT", now=now)


def mark_unknown_in(
    connection: sqlite3.Connection, operation_id: Identifier, *, now: Epoch
) -> OperationState:
    """Keep possible effects unresolved until a matching terminal receipt exists."""
    state = lookup_state_in(connection, operation_id)
    if state.status == "UNKNOWN":
        return state
    if state.status != "IN_FLIGHT":
        raise RecoveryConflict("only an in-flight operation can become unknown")
    return _advance_in(connection, state, "UNKNOWN", now=now)


def record_terminal_in(
    connection: sqlite3.Connection, operation_id: Identifier, receipt: Receipt, *, now: Epoch
) -> OperationState:
    """Settle only with a typed receipt for the original operation binding."""
    state = lookup_state_in(connection, operation_id)
    receipt = parse_wire(Receipt, canonical_bytes(receipt))
    if state.status == "TERMINAL":
        if state.receipt != receipt:
            raise RecoveryConflict("terminal operation has a different receipt")
        return state
    if state.status not in ("IN_FLIGHT", "UNKNOWN"):
        raise RecoveryConflict("operation was not dispatched")
    if (
        receipt.operation_id != state.operation_id
        or receipt.run_id != state.run_id
        or receipt.bound_digest != _intent_in(connection, operation_id).proposal.bound_digest
    ):
        raise RecoveryConflict("receipt differs from admitted operation")
    return _advance_in(connection, state, "TERMINAL", now=now, receipt=receipt)


def run_has_unresolved_in(connection: sqlite3.Connection, run_id: Identifier) -> bool:
    """Fail closed if any admitted operation is in flight, UNKNOWN or missing state."""
    if not connection.in_transaction:
        raise ValueError("run recovery check requires a caller-held control transaction")
    run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
    rows = connection.execute(
        "SELECT a.operation_id,s.operation_id AS state_id FROM admissions a "
        "LEFT JOIN operation_states s ON s.operation_id=a.operation_id WHERE a.run_id=?",
        (run_id,),
    )
    for row in rows:
        if row["state_id"] is None:
            raise RecoveryCorrupt("admitted operation lacks recovery state")
        if lookup_state_in(connection, row["operation_id"]).status in ("IN_FLIGHT", "UNKNOWN"):
            return True
    return False
