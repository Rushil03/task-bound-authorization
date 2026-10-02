"""Approved challenges cannot reopen expired or revoked task authority."""

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.approval_state import (
    ApprovalStateConflict,
    current_approval_in,
)
from least_privilege_agent.gateway.release import authorize_task_release
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from tests.gateway.test_admit import admit
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_transitions import _resolve
from tests.gateway.test_high_approval_admission import pending
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-INVALIDATION-BOUNDARIES")


def _revoke(authority, *, now, command):
    authority[0].transition(
        TaskTransition(
            command_id=command,
            task_id=authority[3].task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=now,
    )


def _no_admission_or_effect(authority, approval_id):
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval_id).status in {"PENDING", "APPROVED"}
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_approved_challenge_expired_before_admission_has_no_effect(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-expiring", "APPROVED")
    authority[7][0] = approval.expires_at
    with pytest.raises((AdmissionUnavailable, InvalidAgentCredential)):
        admit(authority, agent, proposal)
    _no_admission_or_effect(authority, approval.approval_id)


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_revocation_before_approval_resolution_cannot_resurrect_task(authority):
    approval, _, _ = pending(authority)
    _revoke(authority, now=102, command="revoke-pending")
    with pytest.raises(ApprovalStateConflict):
        _resolve(authority, approval.approval_id, "approve-after-revoke", "APPROVED")
    _no_admission_or_effect(authority, approval.approval_id)


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_revocation_after_approval_before_admission_cannot_consume(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-before-revoke", "APPROVED")
    _revoke(authority, now=103, command="revoke-approved")
    authority[7][0] = 103
    with pytest.raises((AdmissionUnavailable, InvalidAgentCredential)):
        admit(authority, agent, proposal)
    _no_admission_or_effect(authority, approval.approval_id)


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_revocation_after_admission_does_not_undo_effect_but_withholds_result(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-before-admission", "APPROVED")
    authority[7][0] = 103
    admit(authority, agent, proposal)
    _revoke(authority, now=104, command="revoke-admitted")
    authority[7][0] = 104
    dispatcher, _, _ = gateway(authority, clock=lambda: 104)
    state = dispatcher.dispatch(proposal.operation_id)
    assert state.status == "TERMINAL" and state.receipt.outcome == "COMMITTED"
    response, event = authorize_task_release(
        authority[0],
        authority[2],
        agent,
        proposal.operation_id,
        authority[4],
        authority[5],
        authority[6],
    )
    assert response.status == "result_withheld" and response.result is None
    assert response.do_not_retry_as_new_operation
    assert event.stage == "RESULT_WITHHELD"
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approval.approval_id).status == "CONSUMED"
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM response_emissions").fetchone()[0] == 0
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1
