"""Protected output is emitted only through a single-use, current-authority grant."""

import sqlite3

import pytest

from least_privilege_agent.gateway.release import (
    AuthorizedRelease,
    DisclosureCorrupt,
    ReleaseUnavailable,
    emit_task_result,
)
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_release import completed, release
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-RESPONSE-EMISSION")


def emit(authority, token, authorization_id, *, snapshot=None):
    control, _, credentials, _, workflows, risk, original, _ = authority
    return emit_task_result(
        control, credentials, token, authorization_id, workflows, risk, snapshot or original
    )


def test_single_use_grant_records_attempt_before_protected_response(authority):
    control, _, bundle, token, intent, state = completed(authority)
    grant, authorized = release(authority, token, intent.proposal.operation_id)
    assert isinstance(grant, AuthorizedRelease) and not hasattr(grant, "result")
    response, emission = emit(authority, token, grant.authorization_id)
    assert response.status == "executed" and response.result == state.receipt.result
    assert emission.stage == "RESPONSE_EMITTED"
    assert emission.result_digest == authorized.result_digest
    assert emission.authorized_bytes == authorized.authorized_bytes
    with control.transaction() as connection:
        assert (
            connection.execute(
                "SELECT count(*) FROM response_emissions WHERE task_id=?", (bundle.task.task_id,)
            ).fetchone()[0]
            == 1
        )
    with pytest.raises(ReleaseUnavailable, match="already used"):
        emit(authority, token, grant.authorization_id)
    second, _ = release(authority, token, intent.proposal.operation_id)
    assert emit(authority, token, second.authorization_id)[0].result == response.result


def test_revocation_between_authorization_and_emission_withholds_payload(authority):
    control, _, bundle, token, intent, _ = completed(authority)
    grant, _ = release(authority, token, intent.proposal.operation_id)
    control.transition(
        TaskTransition(
            command_id="revoke-before-emission",
            task_id=bundle.task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    response, event = emit(authority, token, grant.authorization_id)
    assert response.status == "result_withheld" and response.result is None
    assert event.stage == "RESULT_WITHHELD"
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 1
        assert (
            connection.execute(
                "SELECT count(*) FROM disclosure_events WHERE task_id=?", (bundle.task.task_id,)
            ).fetchone()[0]
            == 2
        )
    with pytest.raises(ReleaseUnavailable, match="already used"):
        emit(authority, token, grant.authorization_id)


def test_invalid_credential_cannot_consume_release_grant(authority):
    control, _, _, token, intent, _ = completed(authority)
    grant, _ = release(authority, token, intent.proposal.operation_id)
    with pytest.raises(InvalidAgentCredential):
        emit(authority, "invalid", grant.authorization_id)
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0


def test_tampered_emission_blocks_later_protected_output(authority):
    control, _, _, token, intent, _ = completed(authority)
    first, _ = release(authority, token, intent.proposal.operation_id)
    emit(authority, token, first.authorization_id)
    second, _ = release(authority, token, intent.proposal.operation_id)
    with control.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM response_emissions")
        connection.execute("DROP TRIGGER response_emissions_no_update")
        connection.execute("UPDATE response_emissions SET payload_digest=?", ("0" * 64,))
    with pytest.raises(DisclosureCorrupt):
        emit(authority, token, second.authorization_id)


def test_policy_drift_between_authorization_and_emission_withholds(authority):
    _, _, _, token, intent, _ = completed(authority)
    grant, _ = release(authority, token, intent.proposal.operation_id)
    original = authority[6]
    changed = original.model_copy(
        update={"operation_timeout_seconds": original.operation_timeout_seconds + 1}
    )
    response, event = emit(authority, token, grant.authorization_id, snapshot=changed)
    assert response.status == "result_withheld" and response.result is None
    assert event.stage == "RESULT_WITHHELD"
