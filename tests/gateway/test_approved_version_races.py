"""Approved HIGH requests cannot use stale resource versions."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.approval_state import current_approval_in
from tests.gateway.test_admit import admit
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_transitions import _resolve
from tests.gateway.test_high_approval_admission import pending
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-APPROVED-VERSION-RACES")


def _change_target_version(authority):
    with authority[1].transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "customer:001"),
        )


def _counts(authority, approval_id):
    with authority[0].transaction() as connection:
        status = current_approval_in(connection, approval_id).status
        admissions = connection.execute("SELECT count(*) FROM admissions").fetchone()[0]
        reservations = connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0]
    with authority[1].connect() as connection:
        journal = connection.execute("SELECT count(*) FROM operations").fetchone()[0]
        messages = connection.execute(
            "SELECT count(*) FROM messaging WHERE operation_id IS NOT NULL"
        ).fetchone()[0]
    return status, admissions, reservations, journal, messages


@pytest.mark.gate_case("P05-VERSION-CHANGE")
def test_version_change_after_high_admission_yields_no_business_effect(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-version", "APPROVED")
    authority[7][0] = 103
    admit(authority, agent, proposal)
    _change_target_version(authority)
    dispatcher, _, _ = gateway(authority, clock=lambda: 103)
    state = dispatcher.dispatch(proposal.operation_id)
    assert state.status == "TERMINAL" and state.receipt.outcome == "FAILED_NO_EFFECT"
    assert _counts(authority, approval.approval_id) == ("CONSUMED", 1, 1, 1, 0)


@pytest.mark.gate_case("P05-VERSION-CHANGE")
def test_version_change_racing_high_admission_has_one_safe_outcome(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-racing-version", "APPROVED")
    authority[7][0] = 103
    barrier = Barrier(3)

    def start(work):
        barrier.wait(timeout=5)
        return work()

    def try_admit():
        try:
            admit(authority, agent, proposal)
            return True
        except AdmissionUnavailable:
            return False

    with ThreadPoolExecutor(max_workers=2) as pool:
        admission = pool.submit(start, try_admit)
        version_change = pool.submit(start, lambda: _change_target_version(authority))
        barrier.wait(timeout=5)
        admitted = admission.result(timeout=15)
        version_change.result(timeout=15)
    if admitted:
        dispatcher, _, _ = gateway(authority, clock=lambda: 103)
        state = dispatcher.dispatch(proposal.operation_id)
        assert state.status == "TERMINAL" and state.receipt.outcome == "FAILED_NO_EFFECT"
        assert _counts(authority, approval.approval_id) == ("CONSUMED", 1, 1, 1, 0)
    else:
        assert _counts(authority, approval.approval_id) == ("APPROVED", 0, 0, 0, 0)
