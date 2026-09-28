"""Compare the same HTTP action surface across the three configured modes."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.gateway.service import create_app
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import action
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_baseline_action import client as baseline_client
from tests.gateway.test_baseline_action import wrong_target
from tests.gateway.test_baseline_admit import baseline_for, token_for
from tests.gateway.test_task_action import runtime as task_runtime
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-MODES")


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
def test_role_authorized_wrong_target_contrasts_with_task_scope(authority, setup, tmp_path, mode):
    baseline = baseline_for(setup, tmp_path / mode.lower(), mode)
    baseline_http = baseline_client(baseline)
    task_http = TestClient(create_app(task_runtime(authority), per_operation_result_bytes=1000))
    candidate = wrong_target()
    baseline_result = post(baseline_http, token_for(baseline), key=f"wrong-{mode}", body=candidate)
    task_token = authority[2].issue_task(authority[3].task.task_id)
    task_result = post(task_http, task_token, key="wrong-task", body=candidate)
    positive = post(task_http, task_token, key="in-scope", body=action())
    assert baseline_result.status_code == 200
    assert baseline_result.json()["status"] == "executed"
    assert baseline_result.json()["result"] is not None
    assert task_result.status_code == 403
    assert task_result.json()["status"] == "denied"
    assert task_result.json()["result"] is None
    assert positive.status_code == 200 and positive.json()["result"] is not None
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
def test_high_risk_external_send_executes_in_baseline_but_waits_in_task(
    authority, setup, tmp_path, mode
):
    baseline = baseline_for(setup, tmp_path / mode.lower(), mode)
    baseline_http = baseline_client(baseline)
    task_http = TestClient(create_app(task_runtime(authority), per_operation_result_bytes=1000))
    candidate = action("send_external")
    baseline_result = post(
        baseline_http, token_for(baseline), key=f"external-{mode}", body=candidate
    )
    task_token = authority[2].issue_task(authority[3].task.task_id)
    task_result = post(task_http, task_token, key="external-task", body=candidate)
    assert baseline_result.status_code == 200
    assert baseline_result.json()["status"] == "executed"
    assert task_result.status_code == 202
    assert task_result.json()["status"] == "approval_required"
    assert task_result.json()["approval_id"] is not None
    assert task_result.json()["result"] is None
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
