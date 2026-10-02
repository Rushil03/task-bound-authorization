"""Initial collection failures are exercised against real SQLite and gateway handlers."""

import sqlite3

import pytest

from least_privilege_agent.gateway.request_capture import load_initial_in
from tests.gateway.test_action_http import client, post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_task_action import token_for
from tests.identity.test_compile import setup as setup


@pytest.mark.gate_case("P07-INITIAL-REQUESTS")
def test_initial_observation_is_immutable_and_failed_capture_blocks_dispatch(authority):
    control, business = authority[:2]
    http, token = client(authority), token_for(authority)
    first = post(http, token, key="captured")
    assert first.status_code == 200
    before = business.snapshot_hash("run-1")
    with control.transaction() as connection:
        row = connection.execute("SELECT * FROM logical_requests").fetchone()
        record = load_initial_in(connection, row)
        assert record.prior_operations_complete and not record.prior_operations
        with pytest.raises(sqlite3.IntegrityError, match="immutable logical request"):
            connection.execute("UPDATE logical_requests SET payload_digest='changed'")
        connection.execute("DROP TABLE logical_request_attempts")
    blocked = post(http, token, key="capture-store-failed")
    assert blocked.status_code == 503 and blocked.json()["status"] == "unavailable"
    assert blocked.json()["operation_id"] is None and blocked.json()["result"] is None
    assert business.snapshot_hash("run-1") == before
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM proposals").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM logical_requests").fetchone()[0] == 1
        assert (
            load_initial_in(
                connection, connection.execute("SELECT * FROM logical_requests").fetchone()
            )
            == record
        )
