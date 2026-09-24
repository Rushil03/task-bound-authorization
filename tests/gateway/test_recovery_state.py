"""Durable progress blocks new admissions while tool effects are uncertain."""

import sqlite3

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.recovery_state import (
    RecoveryConflict,
    RecoveryCorrupt,
    lookup_state_in,
    mark_unknown_in,
    record_terminal_in,
    run_has_unresolved_in,
    start_dispatch_in,
)
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-RECOVERY-STATE")


def test_admission_creates_pending_state_and_first_event_atomically(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admitted = admit(authority, token, candidate)
    with control.transaction() as connection:
        state = lookup_state_in(connection, candidate.operation_id)
        assert (state.status, state.revision, state.receipt) == ("PENDING", 0, None)
        assert connection.execute("SELECT COUNT(*) FROM operation_state_events").fetchone()[0] == 1
    assert admitted.record.intent.proposal == candidate


def test_unknown_operation_blocks_new_admission_but_same_retry_is_stable(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    original = admit(authority, token, first).record
    with control.transaction() as connection:
        assert start_dispatch_in(connection, first.operation_id, now=102).status == "IN_FLIGHT"
        assert run_has_unresolved_in(connection, bundle.task.run_id)
        assert mark_unknown_in(connection, first.operation_id, now=103).status == "UNKNOWN"
    with pytest.raises(AdmissionUnavailable, match="unresolved"):
        admit(authority, token, second, decision="decision-2", attempt="attempt-2")
    assert admit(authority, token, first).record == original
    with control.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT COUNT(*) FROM budget_reservations").fetchone()[0] == 1


def test_real_tool_receipt_settles_unknown_and_reopens_admission(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    admitted = admit(authority, token, first)
    with control.transaction() as connection:
        start_dispatch_in(connection, first.operation_id, now=102)
    engine = Engine(
        business,
        cursor_key=b"synthetic-test-only-cursor-key-32-bytes",
        clock=lambda: 102,
    )
    receipt = engine.execute(admitted.record.intent)
    assert receipt.outcome == "COMMITTED"
    with control.transaction() as connection:
        mark_unknown_in(connection, first.operation_id, now=103)
        terminal = record_terminal_in(connection, first.operation_id, receipt, now=104)
        assert terminal.status == "TERMINAL"
        assert terminal.receipt == receipt
        assert not run_has_unresolved_in(connection, bundle.task.run_id)
        assert record_terminal_in(connection, first.operation_id, receipt, now=105) == terminal
    assert not admit(authority, token, second, decision="decision-2", attempt="attempt-2").reused


def test_wrong_receipt_does_not_clear_unknown_barrier(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admitted = admit(authority, token, candidate)
    with control.transaction() as connection:
        start_dispatch_in(connection, candidate.operation_id, now=102)
        mark_unknown_in(connection, candidate.operation_id, now=103)
    receipt = Engine(
        business,
        cursor_key=b"synthetic-test-only-cursor-key-32-bytes",
        clock=lambda: 103,
    ).execute(admitted.record.intent)
    wrong = receipt.model_copy(update={"bound_digest": "0" * 64})
    with control.transaction() as connection:
        with pytest.raises(RecoveryConflict):
            record_terminal_in(connection, candidate.operation_id, wrong, now=104)
        assert run_has_unresolved_in(connection, bundle.task.run_id)


def test_dispatch_after_first_deadline_is_rejected(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admitted = admit(authority, token, candidate)
    with control.transaction() as connection, pytest.raises(RecoveryConflict):
        start_dispatch_in(
            connection, candidate.operation_id, now=admitted.record.intent.execution_deadline
        )


def test_second_pending_operation_waits_for_first_in_flight(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    admit(authority, token, first)
    admit(authority, token, second, decision="decision-2", attempt="attempt-2")
    with control.transaction() as connection:
        start_dispatch_in(connection, first.operation_id, now=102)
        with pytest.raises(RecoveryConflict, match="another operation"):
            start_dispatch_in(connection, second.operation_id, now=102)
        assert lookup_state_in(connection, second.operation_id).status == "PENDING"


def test_tampered_event_fails_closed(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admit(authority, token, candidate)
    with control.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM operation_state_events")
        connection.execute("DROP TRIGGER operation_state_events_no_update")
        connection.execute("UPDATE operation_state_events SET payload_digest=?", ("0" * 64,))
    with control.transaction() as connection, pytest.raises(RecoveryCorrupt):
        lookup_state_in(connection, candidate.operation_id)


def test_missing_state_blocks_new_admissions(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    admit(authority, token, first)
    with control.connect() as connection:
        connection.execute(
            "DELETE FROM operation_states WHERE operation_id=?", (first.operation_id,)
        )
    with control.transaction() as connection, pytest.raises(RecoveryCorrupt):
        run_has_unresolved_in(connection, bundle.task.run_id)
    with pytest.raises(RecoveryCorrupt):
        admit(authority, token, second, decision="decision-2", attempt="attempt-2")
