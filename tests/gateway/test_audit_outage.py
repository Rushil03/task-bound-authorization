"""Control-store write outages preserve the intent-before-effect recovery barrier."""

import sqlite3

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.recovery_state import (
    lookup_state_in,
    run_has_unresolved_in,
    start_dispatch_in,
)
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = [
    pytest.mark.gate_case("P04-AUDIT-OUTAGE-COMPONENT"),
    pytest.mark.gate_case("P04-AUDIT-OUTAGE"),
]


def _token(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def _runtime(authority):
    control, business, credentials, _, workflows, risk, snapshot, _ = authority
    dispatcher, _, _ = gateway(authority)
    return TaskActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    ), dispatcher


def _counts(authority):
    control, business = authority[:2]
    with control.transaction() as connection:
        control_counts = tuple(
            connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in (
                "admissions",
                "budget_reservations",
                "operation_state_events",
            )
        )
    with business.connect() as connection:
        tool_counts = tuple(
            connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in ("attempts", "operations")
        )
    return (*control_counts, *tool_counts)


def test_admission_write_outage_never_dispatches_or_spends_budget(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="audit-1", name="update_ticket")
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_admission BEFORE INSERT ON admissions "
            "BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
        admit(authority, token, proposal)
    assert _counts(authority) == (0, 0, 0, 0, 0)
    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_admission")
    accepted = admit(authority, token, proposal)
    assert accepted.record.intent.proposal.operation_id == proposal.operation_id
    assert _counts(authority) == (1, 1, 1, 0, 0)


def test_action_http_reports_admission_outage_without_tool_access(authority):
    control = authority[0]
    token = _token(authority)
    orchestrator, _ = _runtime(authority)
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_admission BEFORE INSERT ON admissions "
            "BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END"
        )
    response = orchestrator.execute(
        token, "audit-1", action("update_ticket"), max_result_bytes=1000
    )
    assert response.status == "unavailable" and response.result is None
    assert _counts(authority) == (0, 0, 0, 0, 0)


def test_in_flight_transition_outage_does_not_call_tool(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="audit-1", name="update_ticket")
    admit(authority, token, proposal)
    dispatcher, _, _ = gateway(authority)
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_progress BEFORE INSERT ON operation_state_events "
            "WHEN NEW.revision > 0 "
            "BEGIN SELECT RAISE(ABORT, 'progress unavailable'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="progress unavailable"):
        dispatcher.dispatch(proposal.operation_id)
    assert _counts(authority) == (1, 1, 1, 0, 0)
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "PENDING"
    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_progress")
    settled = dispatcher.dispatch(proposal.operation_id)
    assert settled.receipt.outcome == "COMMITTED"
    assert _counts(authority) == (1, 1, 3, 1, 1)


def test_settlement_outage_keeps_barrier_until_original_receipt_recovered(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="audit-1", name="update_ticket")
    admission = admit(authority, token, proposal)
    dispatcher, _, _ = gateway(authority)
    with control.transaction() as connection:
        start_dispatch_in(connection, proposal.operation_id, now=102)
    receipt = dispatcher.tool.execute(admission.record.intent)
    assert receipt.outcome == "COMMITTED"
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_settlement BEFORE UPDATE ON operation_states "
            "BEGIN SELECT RAISE(ABORT, 'settlement unavailable'); END"
        )
    with pytest.raises(sqlite3.IntegrityError, match="settlement unavailable"):
        dispatcher.reconcile(proposal.operation_id)
    assert _counts(authority) == (1, 1, 2, 1, 1)
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "IN_FLIGHT"
        assert run_has_unresolved_in(connection, proposal.authority.run_id)
    next_proposal = prepare(authority, token, key="audit-2", name="update_ticket")
    with pytest.raises(AdmissionUnavailable, match="unresolved"):
        admit(authority, token, next_proposal, decision="decision-2", attempt="attempt-2")
    assert _counts(authority) == (1, 1, 2, 1, 1)
    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_settlement")
    recovered = dispatcher.reconcile(proposal.operation_id)
    assert recovered.receipt == receipt
    assert _counts(authority) == (1, 1, 3, 1, 1)
    with control.transaction() as connection:
        assert not run_has_unresolved_in(connection, proposal.authority.run_id)


def test_action_http_reports_unknown_while_settlement_store_is_unavailable(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="audit-1", name="update_ticket")
    admission = admit(authority, token, proposal)
    orchestrator, dispatcher = _runtime(authority)
    with control.transaction() as connection:
        start_dispatch_in(connection, proposal.operation_id, now=102)
    receipt = dispatcher.tool.execute(admission.record.intent)
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_settlement BEFORE UPDATE ON operation_states "
            "BEGIN SELECT RAISE(ABORT, 'settlement unavailable'); END"
        )
    response = orchestrator.execute(
        token, "audit-1", action("update_ticket"), max_result_bytes=1000
    )
    assert response.status == "outcome_unknown" and response.result is None
    assert response.do_not_retry_as_new_operation
    assert response.operation_id == proposal.operation_id
    assert _counts(authority) == (1, 1, 2, 1, 1)
    with control.transaction() as connection:
        assert run_has_unresolved_in(connection, proposal.authority.run_id)
    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_settlement")
    assert dispatcher.reconcile(proposal.operation_id).receipt == receipt
