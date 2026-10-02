"""Initial collection failures are exercised against real SQLite and gateway handlers."""

import sqlite3

import pytest

from least_privilege_agent.contracts.protocol import Proposal
from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.gateway.admit import admit_task_operation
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
        connection.execute("DROP TABLE logical_request_links")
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


@pytest.mark.gate_case("P07-REQUEST-LINKS")
def test_failed_admission_link_rolls_back_admission_and_blocks_dispatch(authority):
    control, business = authority[:2]
    http, token = client(authority), token_for(authority)
    before = business.snapshot_hash("run-1")
    with control.transaction() as connection:
        connection.execute(
            "CREATE TRIGGER fail_admission_link BEFORE INSERT ON logical_request_links "
            "WHEN NEW.stage='ADMISSION' BEGIN SELECT RAISE(ABORT,'collector unavailable'); END"
        )
    blocked = post(http, token, key="link-failure")
    assert blocked.status_code == 503 and blocked.json()["status"] == "unavailable"
    assert blocked.json()["result"] is None
    assert business.snapshot_hash("run-1") == before
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM operation_states").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0
        assert (
            connection.execute("SELECT stage FROM logical_request_links").fetchone()[0]
            == "PROPOSAL"
        )
        with pytest.raises(sqlite3.IntegrityError, match="immutable request correlation"):
            connection.execute("DELETE FROM logical_request_links")
        connection.execute("DROP TRIGGER fail_admission_link")
    resumed = post(http, token, key="link-failure")
    assert resumed.status_code == 200
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM logical_request_links").fetchone()[0] == 3
    with control.transaction() as connection:
        proposal = parse_wire(
            Proposal, connection.execute("SELECT payload FROM proposals").fetchone()[0]
        )
    with pytest.raises(ValueError, match="captured request attempt differs"):
        admit_task_operation(
            *authority[:3],
            token,
            proposal,
            *authority[4:7],
            decision_id="mismatched-transport-decision",
            tool_attempt_id="different-transport",
            request_attempt_id=resumed.json()["tool_attempt_id"],
        )
