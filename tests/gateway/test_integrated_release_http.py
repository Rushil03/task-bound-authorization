"""Current authority governs each HTTP response after a real business effect."""

import pytest

from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.gateway.request_capture import load_initial_in
from least_privilege_agent.gateway.request_outcomes import PreparedResponseObservation
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_action_http import client as task_client
from tests.gateway.test_action_http import post
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_baseline_action import client as baseline_client
from tests.gateway.test_baseline_admit import baseline_for, token_for
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-RELEASE")


def test_task_http_replay_reauthorizes_and_accounts_for_each_output(authority):
    control, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    http = task_client(authority)
    first = post(http, token, key="release-read")
    replay = post(http, token, key="release-read")
    assert first.status_code == replay.status_code == 200
    assert first.json()["operation_id"] == replay.json()["operation_id"]
    assert first.json()["result"] == replay.json()["result"]
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM disclosure_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 2
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


@pytest.mark.parametrize("mode", ["BROAD", "STATIC_ROLE"])
def test_post_effect_task_closure_withholds_but_baseline_release_survives(
    authority, setup, tmp_path, mode
):
    baseline = baseline_for(setup, tmp_path / mode.lower(), mode)
    task_token = authority[2].issue_task(authority[3].task.task_id)
    baseline_token = token_for(baseline)
    task_http, baseline_http = task_client(authority), baseline_client(baseline)
    task_first = post(task_http, task_token, key="task-read")
    baseline_first = post(baseline_http, baseline_token, key="baseline-read")
    assert task_first.status_code == baseline_first.status_code == 200

    authority[0].transition(
        TaskTransition(
            command_id="complete-after-effect",
            task_id=authority[3].task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    baseline[0].transition(
        TaskTransition(
            command_id="complete-baseline-task",
            task_id=baseline[3].task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    authority[-1][0] = 103
    baseline[-1][0] = 103
    withheld = post(task_http, task_token, key="task-read")
    assert withheld.status_code == 403 and withheld.json()["status"] == "result_withheld"
    assert withheld.json()["result"] is None and withheld.json()["operation_id"] is None
    assert withheld.json()["do_not_retry_as_new_operation"]
    assert post(task_http, task_token, key="new-task-read").status_code == 401
    with authority[0].transaction() as connection:
        observed = parse_wire(
            PreparedResponseObservation,
            connection.execute(
                "SELECT payload FROM logical_request_responses WHERE tool_attempt_id=?",
                (withheld.json()["tool_attempt_id"],),
            ).fetchone()[0],
        )
        assert observed.response_metadata.operation_id is None
        assert observed.response_metadata.status == "result_withheld"
        assert observed.protected_result_digest is None
        assert observed.correlation.stage == "ADMISSION"
        assert observed.correlation.operation_id == task_first.json()["operation_id"]
        closed = connection.execute(
            "SELECT * FROM logical_requests WHERE idempotency_key='new-task-read'"
        ).fetchone()
        assert load_initial_in(connection, closed).lifecycle == "TERMINAL"
        earlier = connection.execute(
            "SELECT * FROM logical_requests WHERE idempotency_key='task-read'"
        ).fetchone()
        assert load_initial_in(connection, earlier).lifecycle == "ACTIVE"

    replay = post(baseline_http, baseline_token, key="baseline-read")
    fresh = post(baseline_http, baseline_token, key="new-baseline-read")
    assert replay.status_code == fresh.status_code == 200
    assert replay.json()["result"] == baseline_first.json()["result"]
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 1
        assert (
            connection.execute(
                "SELECT count(*) FROM disclosure_events "
                "WHERE json_extract(payload, '$.stage')='RESULT_WITHHELD'"
            ).fetchone()[0]
            == 1
        )
    with baseline[0].transaction() as connection:
        closed = connection.execute(
            "SELECT * FROM logical_requests WHERE idempotency_key='new-baseline-read'"
        ).fetchone()
        closed_request = load_initial_in(connection, closed)
        assert closed_request.lifecycle == "TERMINAL"
        assert closed_request.lifecycle_status == "COMPLETED"
        assert closed_request.task_id == baseline[3].task.task_id
        earlier = connection.execute(
            "SELECT * FROM logical_requests WHERE idempotency_key='baseline-read'"
        ).fetchone()
        assert load_initial_in(connection, earlier).lifecycle == "ACTIVE"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 3
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 3
