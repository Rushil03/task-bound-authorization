"""Authenticated HTTP actions fail closed across control-store write outages."""

import pytest

from least_privilege_agent.gateway.recovery_state import lookup_state_in, start_dispatch_in
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-AUDIT-OUTAGE")


def _token(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def test_admission_store_outage_returns_503_then_original_key_can_execute(authority):
    control, business = authority[:2]
    token = _token(authority)
    with control.connect() as connection:
        connection.execute(
            "CREATE TRIGGER outage_admission BEFORE INSERT ON admissions "
            "BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END"
        )
    unavailable = post(
        client(authority), token, key="audit-admission", body=action("update_ticket")
    )
    assert unavailable.status_code == 503 and unavailable.json()["status"] == "unavailable"
    assert unavailable.json()["result"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM attempts").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0

    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_admission")
    recovered = post(client(authority), token, key="audit-admission", body=action("update_ticket"))
    assert recovered.status_code == 200 and recovered.json()["result"] is not None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_settlement_store_outage_withholds_then_reconciles_original_effect(authority):
    control, business = authority[:2]
    token = _token(authority)
    proposal = prepare(authority, token, key="audit-settlement", name="update_ticket")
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
    unavailable = post(
        client(authority), token, key="audit-settlement", body=action("update_ticket")
    )
    blocked = post(client(authority), token, key="replacement-after-outage")
    assert unavailable.status_code == 503 and unavailable.json()["status"] == "outcome_unknown"
    assert unavailable.json()["operation_id"] == proposal.operation_id
    assert unavailable.json()["result"] is None
    assert unavailable.json()["do_not_retry_as_new_operation"]
    assert blocked.status_code == 403 and blocked.json()["result"] is None
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "IN_FLIGHT"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1

    with control.connect() as connection:
        connection.execute("DROP TRIGGER outage_settlement")
    recovered = post(client(authority), token, key="audit-settlement", body=action("update_ticket"))
    assert (
        recovered.status_code == 200 and recovered.json()["operation_id"] == proposal.operation_id
    )
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "TERMINAL"
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
