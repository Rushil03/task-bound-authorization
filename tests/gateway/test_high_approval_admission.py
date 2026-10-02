"""HIGH admission consumes exactly its bound approval with reservation and intent."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admit import AdmissionUnavailable, ApprovalRequired
from least_privilege_agent.gateway.approval_state import current_approval_in
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import action, admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_transitions import _resolve
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-HIGH-ADMISSION")


def pending(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    proposal = prepare(authority, agent, name="send_external")
    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, agent, proposal)
    return raised.value.approval, proposal, agent


def approved(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-1", "APPROVED")
    authority[7][0] = 103
    return approval, proposal, agent


def test_high_admission_consumes_approval_and_replay_reuses_original_intent(authority):
    approval, proposal, agent = approved(authority)
    first = admit(authority, agent, proposal, decision="allow-high", attempt="attempt-high")
    replay = admit(authority, agent, proposal, decision="another-id", attempt="another-attempt")
    assert not first.reused and replay.reused
    assert first.record == replay.record
    assert first.record.decision.risk == "HIGH"
    assert first.record.decision.effect == "ALLOW"
    assert first.record.intent.approval_id == approval.approval_id
    assert first.record.intent.execution_deadline == 123
    with authority[0].transaction() as connection:
        current = current_approval_in(connection, approval.approval_id)
        assert current.status == "CONSUMED" and current.consumed_at == 103
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_rejected_approval_cannot_admit_or_reserve(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "reject-1", "REJECTED")
    authority[7][0] = 103
    with pytest.raises(AdmissionUnavailable):
        admit(authority, agent, proposal)
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "REJECTED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0


@pytest.mark.gate_case("P05-VERSION-CHANGE")
def test_stale_version_after_approval_does_not_consume_or_reserve(authority):
    approval, proposal, agent = approved(authority)
    with authority[1].transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "customer:001"),
        )
    with pytest.raises(AdmissionUnavailable):
        admit(authority, agent, proposal)
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "APPROVED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0


def test_admission_insert_failure_rolls_back_consumption_and_reservation(authority):
    approval, proposal, agent = approved(authority)
    with authority[0].transaction() as connection:
        connection.execute(
            "CREATE TRIGGER abort_high_admission BEFORE INSERT ON admissions "
            "BEGIN SELECT RAISE(ABORT, 'synthetic admission fault'); END"
        )
    with pytest.raises(sqlite3.IntegrityError):
        admit(authority, agent, proposal)
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "APPROVED"
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        connection.execute("DROP TRIGGER abort_high_admission")
    assert admit(authority, agent, proposal).record.intent.approval_id == approval.approval_id


@pytest.mark.gate_case("P05-ONE-USE")
def test_concurrent_duplicate_admissions_consume_one_approval(authority):
    approval, proposal, agent = approved(authority)

    def attempt(name):
        return admit(
            authority, agent, proposal, decision=f"decision-{name}", attempt=f"attempt-{name}"
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ("a", "b")))
    assert sum(not item.reused for item in results) == 1
    assert results[0].record == results[1].record
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "CONSUMED"
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1


@pytest.mark.gate_case("P05-VALID-HIGH")
def test_http_high_action_has_no_effect_until_approval_then_executes_once(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    first = post(http, agent, body=action("send_external"))
    assert first.status_code == 202 and first.json()["status"] == "approval_required"
    approval_id = first.json()["approval_id"]
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
    _resolve(authority, approval_id, "approve-http", "APPROVED")
    authority[7][0] = 102
    second = post(http, agent, body=action("send_external"))
    third = post(http, agent, body=action("send_external"))
    assert second.status_code == third.status_code == 200, (
        second.json()["status"],
        second.json()["stage"],
        second.json()["reason_codes"],
    )
    assert second.json()["status"] == third.json()["status"] == "executed"
    assert second.json()["operation_id"] == third.json()["operation_id"]
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval_id).status == "CONSUMED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_changed_content_cannot_use_an_approved_operation(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    first = post(http, agent, body=action("send_external"))
    assert first.status_code == 202
    approval_id = first.json()["approval_id"]
    _resolve(authority, approval_id, "approve-http", "APPROVED")
    authority[7][0] = 102
    changed = action("send_external").model_dump(mode="json")
    changed["parameters"]["body"] = "Changed after approval"
    conflict = post(http, agent, body=parse_wire(ACTION_ADAPTER, canonical_bytes(changed)))
    assert conflict.status_code == 409 and conflict.json()["status"] == "conflict"
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval_id).status == "APPROVED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
    original = post(http, agent, body=action("send_external"))
    assert original.status_code == 200 and original.json()["status"] == "executed"


@pytest.mark.gate_case("P05-TAMPER")
def test_corrupt_approval_event_withholds_admission_and_effect(authority):
    agent = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    first = post(http, agent, body=action("send_external"))
    assert first.status_code == 202
    approval_id = first.json()["approval_id"]
    _resolve(authority, approval_id, "approve-http", "APPROVED")
    authority[7][0] = 102
    with authority[0].transaction() as connection:
        connection.execute("DROP TRIGGER approval_events_no_update")
        connection.execute(
            "UPDATE approval_events SET event_digest=? WHERE approval_id=?",
            ("0" * 64, approval_id),
        )
    denied = post(http, agent, body=action("send_external"))
    assert denied.status_code == 503 and denied.json()["status"] == "outcome_unknown"
    assert denied.json()["do_not_retry_as_new_operation"]
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
