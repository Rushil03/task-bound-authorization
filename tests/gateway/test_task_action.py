"""Composed TASK_BOUND path uses real admission, tool service, and release gates."""

import pytest

from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-TASK-ACTION")


def runtime(authority):
    control, business, credentials, _, workflows, risk, snapshot, _ = authority
    dispatcher, _, _ = gateway(authority)
    return TaskActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    )


def token_for(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def test_composed_read_releases_only_after_terminal_and_emission(authority):
    control, business = authority[:2]
    result = runtime(authority).execute(
        token_for(authority), "read-1", action(), max_result_bytes=1000
    )
    assert result.status == "executed" and result.result is not None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_completed_write_retry_reuses_operation_after_version_change(authority):
    control, business = authority[:2]
    orchestrator = runtime(authority)
    token = token_for(authority)
    before = business.versions(authority[3].task.run_id)["ticket:support-001"]
    first = orchestrator.execute(token, "write-1", action("update_ticket"), max_result_bytes=1000)
    second = orchestrator.execute(token, "write-1", action("update_ticket"), max_result_bytes=1000)
    assert first.status == second.status == "executed"
    assert first.operation_id == second.operation_id and first.result == second.result
    assert business.versions(authority[3].task.run_id)["ticket:support-001"] == before + 1
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2


def test_changed_body_same_key_conflicts_without_second_effect(authority):
    control, business = authority[:2]
    orchestrator = runtime(authority)
    token = token_for(authority)
    first = orchestrator.execute(token, "key-1", action(), max_result_bytes=1000)
    changed = orchestrator.execute(token, "key-1", action("update_ticket"), max_result_bytes=1000)
    assert first.status == "executed" and changed.status == "conflict"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_revoked_task_retry_withholds_committed_result(authority):
    control, business, _, bundle, *_, clock = authority
    orchestrator = runtime(authority)
    token = token_for(authority)
    first = orchestrator.execute(token, "key-1", action(), max_result_bytes=1000)
    assert first.status == "executed"
    clock[0] = 104
    control.transition(
        TaskTransition(
            command_id="revoke-after-response",
            task_id=bundle.task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=104,
    )
    retry = orchestrator.execute(token, "key-1", action(), max_result_bytes=1000)
    assert retry.status == "result_withheld" and retry.result is None
    assert retry.do_not_retry_as_new_operation
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_unresolved_durable_attempt_stays_unknown_on_same_key_retry(authority):
    control, business, credentials, bundle, *_ = authority
    token = token_for(authority)
    candidate = prepare(authority, token, key="key-1")
    admitted = admit(authority, token, candidate)
    Engine(
        business, cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(admitted.record.intent)
    orchestrator = runtime(authority)
    first = orchestrator.execute(token, "key-1", action(), max_result_bytes=1000)
    second = orchestrator.execute(token, "key-1", action(), max_result_bytes=1000)
    assert first.status == second.status == "outcome_unknown"
    assert first.operation_id == second.operation_id == candidate.operation_id
    assert first.do_not_retry_as_new_operation and second.do_not_retry_as_new_operation
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 0


def test_invalid_credential_does_not_create_proposal(authority):
    control = authority[0]
    result = runtime(authority).execute("invalid", "key-1", action(), max_result_bytes=1000)
    assert result.status == "invalid_credential" and result.operation_id is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0
