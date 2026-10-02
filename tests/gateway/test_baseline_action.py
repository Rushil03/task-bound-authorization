"""Baseline HTTP actions use real admission, recovery, and current-authority release."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.baseline_action import BaselineActionOrchestrator
from least_privilege_agent.gateway.service import create_app
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from least_privilege_agent.tools.engine import Engine
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_baseline_admit import admit, prepare, token_for
from tests.gateway.test_baseline_admit import baseline as baseline
from tests.gateway.test_task_action import runtime as task_runtime
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-BASELINE-ACTION")


def runtime(baseline):
    control, business, credentials, _, workflows, risk, snapshot, _ = baseline
    dispatcher, _, _ = gateway(baseline, clock=credentials.clock)
    return BaselineActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    )


def client(baseline):
    return TestClient(create_app(runtime(baseline), per_operation_result_bytes=1000))


def wrong_target():
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "crm",
                "action": "read_ticket",
                "resource": "ticket:access-002",
                "parameters": {"fields": ["subject"]},
            }
        ),
    )


def test_http_read_and_version_changing_write_replay(baseline):
    control, business = baseline[:2]
    http, token = client(baseline), token_for(baseline)
    assert post(http, token, key="read-1").status_code == 200
    first = post(http, token, key="write-1", body=action("update_ticket"))
    second = post(http, token, key="write-1", body=action("update_ticket"))
    assert first.status_code == second.status_code == 200
    assert first.json()["operation_id"] == second.json()["operation_id"]
    assert first.json()["result"] == second.json()["result"]
    assert first.json()["tool_attempt_id"] != second.json()["tool_attempt_id"]
    assert first.json()["decision_id"] == second.json()["decision_id"]
    assert second.headers["Cache-Control"] == "no-store"
    assert business.versions("run-1")["ticket:support-001"] == 2
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 3
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2


def test_role_authorized_wrong_target_executes_in_baselines(baseline):
    result = post(client(baseline), token_for(baseline), body=wrong_target())
    assert result.status_code == 200 and result.json()["result"] is not None


def test_same_wrong_target_denied_by_task_bound(authority):
    token = authority[2].issue_task(authority[3].task.task_id)
    http = TestClient(create_app(task_runtime(authority), per_operation_result_bytes=1000))
    result = post(http, token, body=wrong_target())
    assert result.status_code == 403 and result.json()["result"] is None
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_task_closure_preserves_baseline_new_actions_and_cached_output(baseline):
    http, token = client(baseline), token_for(baseline)
    first = post(http, token)
    assert first.status_code == 200
    baseline[0].transition(
        TaskTransition(
            command_id="close-1",
            task_id=baseline[3].task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    baseline[-1][0] = baseline[3].task.expires_at + 1
    token = token_for(baseline)
    replay = post(http, token)
    assert replay.status_code == 200 and replay.json()["result"] == first.json()["result"]
    assert post(http, token, key="new-after-closure").status_code == 200


def test_run_stop_withholds_cached_result_and_blocks_new_action(baseline):
    http, token = client(baseline), token_for(baseline)
    assert post(http, token).status_code == 200
    baseline[0].stop_run(
        RunStop(command_id="stop-1", run_id="run-1", expected_revision=0, expected_epoch=0),
        actor="controller-1",
        now=103,
    )
    baseline[-1][0] = 103
    cached = post(http, token)
    assert cached.status_code == 403 and cached.json()["status"] == "result_withheld"
    assert cached.json()["result"] is None and cached.json()["do_not_retry_as_new_operation"]
    assert post(http, token, key="new-after-stop").status_code == 401
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_changed_key_content_conflicts_without_second_effect(baseline):
    http, token = client(baseline), token_for(baseline)
    assert post(http, token).status_code == 200
    changed = post(http, token, body=action("update_ticket"))
    assert changed.status_code == 409 and changed.json()["result"] is None
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_unresolved_attempt_stays_unknown_and_blocks_new_admission(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    admitted = admit(baseline, token, proposal)
    Engine(
        baseline[1], cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(admitted.record.intent)
    http = client(baseline)
    for _ in range(2):
        result = post(http, token)
        assert result.status_code == 503 and result.json()["status"] == "outcome_unknown"
        assert result.json()["operation_id"] == proposal.operation_id
        assert result.json()["result"] is None and result.json()["do_not_retry_as_new_operation"]
    assert post(http, token, key="replacement").status_code == 403
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0


def test_entitlement_loss_withholds_cached_output_and_denies_new_action(baseline):
    http, token = client(baseline), token_for(baseline)
    assert post(http, token).status_code == 200
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={
            "broad_entitlements": (),
            "roles": tuple(r.model_copy(update={"entitlements": ()}) for r in catalog.roles),
        }
    )
    cached = post(http, token)
    assert cached.status_code == 403 and cached.json()["status"] == "result_withheld"
    assert cached.json()["result"] is None
    assert post(http, token, key="new-after-role-change").status_code == 403


def test_invalid_credential_precedes_oversized_input(baseline):
    result = client(baseline).post(
        "/v1/actions/execute", content=b"x" * 70000, headers={"Authorization": "Bearer invalid"}
    )
    assert result.status_code == 401
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_duplicate_headers_and_json_rejected_without_proposal(baseline):
    http, token = client(baseline), token_for(baseline)
    headers = [
        ("Authorization", f"Bearer {token}"),
        ("Idempotency-Key", "key-1"),
        ("Content-Type", "application/json"),
    ]
    for extra, status in (
        (("Authorization", f"Bearer {token}"), 401),
        (("Idempotency-Key", "key-2"), 422),
    ):
        result = http.post(
            "/v1/actions/execute", content=canonical_bytes(action()), headers=[*headers, extra]
        )
        assert result.status_code == status
    result = http.post(
        "/v1/actions/execute", content=b'{"tool":"crm","tool":"crm"}', headers=headers
    )
    assert result.status_code == 422
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 0


def test_action_cannot_choose_mode_or_bypass_collection_boundary(baseline):
    http, token = client(baseline), token_for(baseline)
    forged = action().model_dump(mode="json") | {"configuration": "BROAD"}
    assert post(http, token, body=forged).status_code == 422
    search = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "tool": "crm",
                "action": "search_tickets",
                "resource": "collection:tickets",
                "parameters": {"query": "support", "fields": ["subject"], "limit": 1},
            }
        ),
    )
    result = post(http, token, body=search)
    assert result.status_code == 403 and result.json()["result"] is None


def test_task_runtime_rejects_baseline_credential(baseline):
    http = TestClient(create_app(task_runtime(baseline), per_operation_result_bytes=1000))
    assert post(http, token_for(baseline)).status_code == 401


def test_baseline_runtime_rejects_task_credential(authority):
    token = authority[2].issue_task(authority[3].task.task_id)
    assert post(client(authority), token).status_code == 401


def test_baseline_external_send_executes_without_task_risk_approval(baseline):
    result = post(client(baseline), token_for(baseline), body=action("send_external"))
    assert result.status_code == 200 and result.json()["status"] == "executed"
    with baseline[0].transaction() as connection:
        from least_privilege_agent.gateway.admissions import lookup_admission_in

        record = lookup_admission_in(connection, result.json()["operation_id"])
        assert record.decision.risk is None and not record.decision.risk_evaluated
        assert record.intent.approval_id is None


def test_expired_pending_intent_returns_no_effect_without_release(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    admit(baseline, token, proposal)
    baseline[-1][0] = 122
    result = post(client(baseline), token)
    assert result.status_code == 403 and result.json()["status"] == "denied"
    assert result.json()["stage"] == "execution"
    assert result.json()["reason_codes"] == ["failed_no_effect"]
    assert result.json()["do_not_retry_as_new_operation"]
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0


def test_expired_pending_tool_attempt_remains_unknown(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    intent = admit(baseline, token, proposal).record.intent
    Engine(
        baseline[1], cursor_key=b"synthetic-test-only-cursor-key-32-bytes", clock=lambda: 102
    )._reserve(intent)
    baseline[-1][0] = 122
    http = client(baseline)
    for _ in range(2):
        result = post(http, token)
        assert result.status_code == 503 and result.json()["status"] == "outcome_unknown"
        assert result.json()["result"] is None
    with baseline[0].transaction() as connection:
        from least_privilege_agent.gateway.recovery_state import lookup_state_in

        assert lookup_state_in(connection, proposal.operation_id).status == "UNKNOWN"
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_task_bound_expired_pending_intent_is_sealed(authority):
    from tests.gateway.test_admit import admit as task_admit
    from tests.gateway.test_admit import prepare as task_prepare

    token = authority[2].issue_task(authority[3].task.task_id)
    proposal = task_prepare(authority, token, key="key-1")
    intent = task_admit(authority, token, proposal).record.intent
    authority[-1][0] = intent.execution_deadline
    dispatcher, _, _ = gateway(authority, clock=authority[2].clock)
    state = dispatcher.dispatch(proposal.operation_id)
    assert state.status == "TERMINAL" and state.receipt.outcome == "FAILED_NO_EFFECT"
    assert state.receipt.reason == "sealed_before_execution"
