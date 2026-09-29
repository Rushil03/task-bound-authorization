"""Concurrent HTTP requests cannot turn distinct keys into excess task authority."""

from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from least_privilege_agent.gateway.service import create_app
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_admit import prepare
from tests.gateway.test_task_action import runtime
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-ADMISSION-RACES")


def _post(authority, token, key, limit):
    http = TestClient(create_app(runtime(authority), per_operation_result_bytes=limit))
    return post(http, token, key=key)


def test_distinct_concurrent_http_keys_have_one_large_budget_winner(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    keys = ("race-http-one", "race-http-two")
    for key in keys:
        prepare(authority, token, key=key, limit=40_000)

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(_post, authority, token, key, 40_000) for key in keys]
        responses = [future.result(timeout=10) for future in futures]
    assert sorted(response.status_code for response in responses) == [200, 403]
    winner = next(response for response in responses if response.status_code == 200)
    loser = next(response for response in responses if response.status_code == 403)
    assert winner.json()["status"] == "executed" and winner.json()["result"] is not None
    assert loser.json()["status"] == "denied" and loser.json()["result"] is None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 1
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1

    small = _post(authority, token, "race-small-control", 1_000)
    assert small.status_code == 200 and small.json()["result"] is not None
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 2
