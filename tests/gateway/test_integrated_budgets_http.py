"""Authenticated actions cannot evade cumulative task reservations with new keys."""

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.gateway.service import create_app
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_baseline_action import runtime as baseline_runtime
from tests.gateway.test_baseline_admit import baseline_for, token_for
from tests.gateway.test_task_action import runtime as task_runtime
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-BUDGETS")


def _client(orchestrator, limit):
    return TestClient(create_app(orchestrator, per_operation_result_bytes=limit))


def test_task_http_reservations_are_cumulative_across_keys_with_positive_control(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    gateway = task_runtime(authority)
    large = _client(gateway, 40_000)
    small = _client(gateway, 1_000)
    first = post(large, token, key="large-one")
    blocked = post(large, token, key="large-two")
    allowed = post(small, token, key="small-after-denial")
    replay = post(large, token, key="large-one")
    assert first.status_code == allowed.status_code == replay.status_code == 200
    assert blocked.status_code == 403 and blocked.json()["status"] == "denied"
    assert blocked.json()["result"] is None
    assert replay.json()["operation_id"] == first.json()["operation_id"]
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 3
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 3
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
def test_baseline_http_uses_same_result_limit_without_task_cumulative_budget(setup, tmp_path, mode):
    baseline = baseline_for(setup, tmp_path / mode.lower(), mode)
    http = _client(baseline_runtime(baseline), 40_000)
    token = token_for(baseline)
    first = post(http, token, key="large-one")
    second = post(http, token, key="large-two")
    assert first.status_code == second.status_code == 200
    assert first.json()["operation_id"] != second.json()["operation_id"]
    with baseline[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 2
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2
