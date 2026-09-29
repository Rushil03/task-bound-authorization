"""New HTTP gateway instances reconcile durable work without replacement effects."""

import pytest

from least_privilege_agent.gateway.recovery_state import lookup_state_in, start_dispatch_in
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-CRASH-RECOVERY")


def _token(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def test_http_restart_recovers_committed_tool_receipt_without_second_effect(authority):
    control, business = authority[:2]
    token = _token(authority)
    proposal = prepare(authority, token, key="committed-cut", name="update_ticket")
    admitted = admit(authority, token, proposal)
    dispatcher, _, _ = gateway(authority)
    with control.transaction() as connection:
        start_dispatch_in(connection, proposal.operation_id, now=102)
    receipt = dispatcher.tool.execute(admitted.record.intent)
    assert receipt.outcome == "COMMITTED"
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "IN_FLIGHT"

    recovered = post(client(authority), token, key="committed-cut", body=action("update_ticket"))
    replay = post(client(authority), token, key="committed-cut", body=action("update_ticket"))
    assert recovered.status_code == replay.status_code == 200
    assert recovered.json()["operation_id"] == replay.json()["operation_id"]
    assert recovered.json()["result"] == replay.json()["result"]
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "TERMINAL"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_http_restart_keeps_unresolved_attempt_and_admission_barrier(authority):
    control, business = authority[:2]
    token = _token(authority)
    proposal = prepare(authority, token, key="unknown-cut")
    admitted = admit(authority, token, proposal)
    Engine(
        business, cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(admitted.record.intent)

    first = post(client(authority), token, key="unknown-cut")
    restarted = post(client(authority), token, key="unknown-cut")
    assert first.status_code == restarted.status_code == 503
    assert first.json()["status"] == restarted.json()["status"] == "outcome_unknown"
    assert first.json()["operation_id"] == restarted.json()["operation_id"] == proposal.operation_id
    assert first.json()["result"] is None and restarted.json()["result"] is None
    assert first.json()["do_not_retry_as_new_operation"]
    blocked = post(client(authority), token, key="replacement-key")
    assert blocked.status_code == 403 and blocked.json()["result"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 1


def test_http_restart_after_emission_reauthorizes_same_operation(authority):
    control, business = authority[:2]
    token = _token(authority)
    first = post(client(authority), token, key="emitted-cut")
    restarted = post(client(authority), token, key="emitted-cut")
    assert first.status_code == restarted.status_code == 200
    assert first.json()["operation_id"] == restarted.json()["operation_id"]
    assert first.json()["result"] == restarted.json()["result"]
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
