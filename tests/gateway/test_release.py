"""Fresh and cached protected results require a current task release grant."""

import sqlite3

import pytest

from least_privilege_agent.gateway.release import (
    AuthorizedRelease,
    DisclosureCorrupt,
    authorize_task_release,
)
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import admitted, gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-TASK-RELEASE")


def completed(authority):
    control, _, credentials, bundle, *_, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    intent = admitted(authority)
    dispatcher, _, _ = gateway(authority)
    state = dispatcher.dispatch(intent.proposal.operation_id)
    assert state.receipt.outcome == "COMMITTED"
    clock[0] = 103
    return control, credentials, bundle, token, intent, state


def release(authority, token, operation_id, *, snapshot=None):
    control, _, credentials, _, workflows, risk, original, _ = authority
    return authorize_task_release(
        control, credentials, token, operation_id, workflows, risk, snapshot or original
    )


def test_fresh_and_cached_release_each_charge_disclosure_bytes(authority):
    control, credentials, bundle, token, intent, state = completed(authority)
    first, first_event = release(authority, token, intent.proposal.operation_id)
    second, second_event = release(authority, token, intent.proposal.operation_id)
    assert isinstance(first, AuthorizedRelease) and isinstance(second, AuthorizedRelease)
    assert first.authorization_id != second.authorization_id
    assert not hasattr(first, "result") and not hasattr(second, "result")
    assert first_event.disclosure_id != second_event.disclosure_id
    assert first_event.stage == second_event.stage == "RELEASE_AUTHORIZED"
    with control.transaction() as connection:
        rows = connection.execute(
            "SELECT payload FROM disclosure_events WHERE task_id=?", (bundle.task.task_id,)
        ).fetchall()
        assert len(rows) == 2
        assert (
            first_event.authorized_bytes + second_event.authorized_bytes
            == 2 * state.receipt.result_bytes
        )


def test_revocation_after_commit_withholds_result_without_claiming_no_effect(authority):
    control, credentials, bundle, token, intent, _ = completed(authority)
    control.transition(
        TaskTransition(
            command_id="revoke-after-effect",
            task_id=bundle.task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    response, event = release(authority, token, intent.proposal.operation_id)
    assert response.status == "result_withheld"
    assert response.result is None and response.operation_id is None
    assert response.do_not_retry_as_new_operation
    assert event.stage == "RESULT_WITHHELD" and event.authorized_bytes == 0


def test_invalid_credential_cannot_obtain_operation_status_or_result(authority):
    control, credentials, bundle, _, intent, _ = completed(authority)
    with pytest.raises(InvalidAgentCredential):
        release(authority, "invalid", intent.proposal.operation_id)
    with control.transaction() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM disclosure_events WHERE task_id=?", (bundle.task.task_id,)
            ).fetchone()[0]
            == 0
        )


def test_tampered_prior_release_fails_closed(authority):
    control, credentials, _, token, intent, _ = completed(authority)
    release(authority, token, intent.proposal.operation_id)
    with control.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM disclosure_events")
        connection.execute("DROP TRIGGER disclosure_events_no_update")
        connection.execute("UPDATE disclosure_events SET payload_digest=?", ("0" * 64,))
    with pytest.raises(DisclosureCorrupt):
        release(authority, token, intent.proposal.operation_id)


def test_policy_drift_after_execution_withholds_result(authority):
    control, _, _, token, intent, _ = completed(authority)
    original = authority[6]
    changed = original.model_copy(
        update={"operation_timeout_seconds": original.operation_timeout_seconds + 1}
    )
    response, event = release(authority, token, intent.proposal.operation_id, snapshot=changed)
    assert response.status == "result_withheld" and response.result is None
    assert event.stage == "RESULT_WITHHELD"
    with control.transaction() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM disclosure_events WHERE task_id=?",
                (authority[3].task.task_id,),
            ).fetchone()[0]
            == 1
        )
