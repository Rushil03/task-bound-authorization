"""Approval operations and revocation serialize on the control store."""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.approval_state import ApprovalStateConflict, current_approval_in
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from tests.gateway.test_admit import admit
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_invalidation import _revoke
from tests.gateway.test_approval_transitions import _resolve
from tests.gateway.test_high_approval_admission import pending
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-INVALIDATION-RACES")


def _race(left, right):
    barrier = Barrier(3)

    def start(work):
        barrier.wait(timeout=5)
        return work()

    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(start, left)
        second = pool.submit(start, right)
        barrier.wait(timeout=5)
        return first.result(timeout=15), second.result(timeout=15)


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_approval_resolution_racing_revocation_never_resurrects_task(authority):
    approval, _, _ = pending(authority)

    def resolve():
        try:
            _resolve(
                authority,
                approval.approval_id,
                "approve-racing-revoke",
                "APPROVED",
                now=103,
            )
            return True
        except ApprovalStateConflict:
            return False

    resolved, _ = _race(
        resolve, lambda: _revoke(authority, now=103, command="revoke-racing-resolution")
    )
    with authority[0].transaction() as connection:
        current = current_approval_in(connection, approval.approval_id)
        assert current.status == ("APPROVED" if resolved else "PENDING")
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == int(
            resolved
        )
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        _, _, task = authority[0].current_task_in(connection, approval.authority.task_id, now=103)
        assert task.status == "REVOKED"
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


@pytest.mark.gate_case("P05-EXPIRY-REVOCATION")
def test_approved_consumption_racing_revocation_has_one_linearized_result(authority):
    approval, proposal, agent = pending(authority)
    _resolve(authority, approval.approval_id, "approve-before-race", "APPROVED")
    authority[7][0] = 103

    def consume():
        try:
            admit(authority, agent, proposal)
            return True
        except AdmissionUnavailable, InvalidAgentCredential:
            return False

    admitted, _ = _race(
        consume, lambda: _revoke(authority, now=103, command="revoke-racing-consumption")
    )
    with authority[0].transaction() as connection:
        current = current_approval_in(connection, approval.approval_id)
        assert current.status == ("CONSUMED" if admitted else "APPROVED")
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == (
            2 if admitted else 1
        )
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == int(admitted)
        assert connection.execute("SELECT count(*) FROM budget_reservations").fetchone()[0] == int(
            admitted
        )
        _, _, task = authority[0].current_task_in(connection, approval.authority.task_id, now=103)
        assert task.status == "REVOKED"
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
