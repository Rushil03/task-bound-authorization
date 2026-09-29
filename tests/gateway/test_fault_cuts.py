"""Restart at each durable boundary without duplicating an effect or release."""

import pytest

from least_privilege_agent.gateway.recovery_state import (
    lookup_state_in,
    run_has_unresolved_in,
    start_dispatch_in,
)
from least_privilege_agent.gateway.release import (
    AuthorizedRelease,
    authorize_task_release,
    emit_task_result,
)
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = [
    pytest.mark.gate_case("P04-FAULT-CUTS"),
    pytest.mark.gate_case("P04-CRASH-RECOVERY"),
]


def _runtime(authority):
    control, business, credentials, _, workflows, risk, snapshot, _ = authority
    dispatcher, _, _ = gateway(authority)
    return TaskActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    ), dispatcher


def _token(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def _counts(authority):
    control, business = authority[:2]
    with control.transaction() as connection:
        control_counts = tuple(
            connection.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
            for table in (
                "admissions",
                "budget_reservations",
                "disclosure_events",
                "response_emissions",
            )
        )
    with business.connect() as connection:
        tool_count = connection.execute("SELECT count(*) FROM operations").fetchone()[0]
    return (*control_counts, tool_count)


def _release(authority, token, operation_id):
    control, _, credentials, _, workflows, risk, snapshot, _ = authority
    return authorize_task_release(
        control, credentials, token, operation_id, workflows, risk, snapshot
    )


def _emit(authority, token, authorization_id):
    control, _, credentials, _, workflows, risk, snapshot, _ = authority
    return emit_task_result(
        control, credentials, token, authorization_id, workflows, risk, snapshot
    )


def test_pre_intent_cut_retries_same_proposal_without_effect(authority):
    token = _token(authority)
    original = prepare(authority, token, key="fault-1", name="update_ticket")
    assert _counts(authority) == (0, 0, 0, 0, 0)
    orchestrator, _ = _runtime(authority)
    result = orchestrator.execute(token, "fault-1", action("update_ticket"), max_result_bytes=1000)
    assert result.status == "executed" and result.operation_id == original.operation_id
    assert _counts(authority) == (1, 1, 1, 1, 1)


def test_post_intent_cut_dispatches_original_operation_once(authority):
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1", name="update_ticket")
    admit(authority, token, proposal)
    assert _counts(authority) == (1, 1, 0, 0, 0)
    orchestrator, _ = _runtime(authority)
    result = orchestrator.execute(token, "fault-1", action("update_ticket"), max_result_bytes=1000)
    assert result.status == "executed" and result.operation_id == proposal.operation_id
    assert _counts(authority) == (1, 1, 1, 1, 1)


def test_post_in_flight_cut_seals_never_attempted_id(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1", name="update_ticket")
    admit(authority, token, proposal)
    with control.transaction() as connection:
        start_dispatch_in(connection, proposal.operation_id, now=102)
        assert run_has_unresolved_in(connection, proposal.authority.run_id)
    _, dispatcher = _runtime(authority)
    recovered = dispatcher.recover_run(proposal.authority.run_id)
    assert len(recovered) == 1
    assert recovered[0].status == "TERMINAL"
    assert recovered[0].receipt.outcome == "FAILED_NO_EFFECT"
    assert _counts(authority) == (1, 1, 0, 0, 1)
    with control.transaction() as connection:
        assert not run_has_unresolved_in(connection, proposal.authority.run_id)


def test_post_tool_commit_cut_recovers_receipt_without_second_effect(authority):
    control = authority[0]
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1", name="update_ticket")
    admitted = admit(authority, token, proposal)
    _, dispatcher = _runtime(authority)
    with control.transaction() as connection:
        start_dispatch_in(connection, proposal.operation_id, now=102)
    tool_receipt = dispatcher.tool.execute(admitted.record.intent)
    assert tool_receipt.outcome == "COMMITTED"
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "IN_FLIGHT"
        assert run_has_unresolved_in(connection, proposal.authority.run_id)
    recovered = dispatcher.recover_run(proposal.authority.run_id)
    assert recovered[0].receipt == tool_receipt
    assert _counts(authority) == (1, 1, 0, 0, 1)
    orchestrator, _ = _runtime(authority)
    response = orchestrator.execute(
        token, "fault-1", action("update_ticket"), max_result_bytes=1000
    )
    assert response.status == "executed" and response.operation_id == proposal.operation_id
    assert _counts(authority) == (1, 1, 1, 1, 1)


def test_post_terminal_cut_releases_without_dispatch_again(authority):
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1", name="update_ticket")
    admit(authority, token, proposal)
    orchestrator, dispatcher = _runtime(authority)
    assert dispatcher.dispatch(proposal.operation_id).status == "TERMINAL"
    assert _counts(authority) == (1, 1, 0, 0, 1)
    response = orchestrator.execute(
        token, "fault-1", action("update_ticket"), max_result_bytes=1000
    )
    assert response.status == "executed" and response.operation_id == proposal.operation_id
    assert _counts(authority) == (1, 1, 1, 1, 1)


def test_post_release_authorization_cut_requires_new_grant(authority):
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1")
    admit(authority, token, proposal)
    orchestrator, dispatcher = _runtime(authority)
    dispatcher.dispatch(proposal.operation_id)
    grant, _ = _release(authority, token, proposal.operation_id)
    assert isinstance(grant, AuthorizedRelease)
    assert _counts(authority) == (1, 1, 1, 0, 1)
    response = orchestrator.execute(token, "fault-1", action(), max_result_bytes=1000)
    assert response.status == "executed"
    assert _counts(authority) == (1, 1, 2, 1, 1)


def test_post_emission_cut_does_not_claim_client_delivery(authority):
    token = _token(authority)
    proposal = prepare(authority, token, key="fault-1")
    admit(authority, token, proposal)
    orchestrator, dispatcher = _runtime(authority)
    dispatcher.dispatch(proposal.operation_id)
    grant, _ = _release(authority, token, proposal.operation_id)
    first, _ = _emit(authority, token, grant.authorization_id)
    assert first.status == "executed"
    assert _counts(authority) == (1, 1, 1, 1, 1)
    second = orchestrator.execute(token, "fault-1", action(), max_result_bytes=1000)
    assert second.status == "executed" and second.result == first.result
    assert _counts(authority) == (1, 1, 2, 2, 1)


def test_token_expiry_after_tool_commit_returns_result_withheld(authority):
    token = _token(authority)
    orchestrator, dispatcher = _runtime(authority)
    original_execute = dispatcher.tool.execute

    def execute_then_expire(intent):
        receipt = original_execute(intent)
        authority[-1][0] = authority[3].task.expires_at
        return receipt

    dispatcher.tool.execute = execute_then_expire
    response = orchestrator.execute(
        token, "fault-1", action("update_ticket"), max_result_bytes=1000
    )
    assert response.status == "result_withheld"
    assert response.stage == "result_release" and response.result is None
    assert response.do_not_retry_as_new_operation
    assert _counts(authority) == (1, 1, 1, 0, 1)
