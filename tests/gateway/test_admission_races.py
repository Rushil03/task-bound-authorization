"""Distinct concurrent admissions respect one locked budget and current state."""

from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from least_privilege_agent.gateway.admit import AdmissionUnavailable, ApprovalRequired
from least_privilege_agent.gateway.budgets import BudgetExceeded
from least_privilege_agent.gateway.challenges import ChallengeUnavailable
from tests.gateway.test_admit import admit, counts, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = [
    pytest.mark.gate_case("P04-ADMISSION-RACES-COMPONENT"),
    pytest.mark.gate_case("P04-ADMISSION-RACES"),
]


def _token(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def test_distinct_concurrent_admissions_have_one_budget_winner(authority):
    token = _token(authority)
    proposals = tuple(
        prepare(authority, token, key=f"race-{index}", limit=40000) for index in range(2)
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                admit,
                authority,
                token,
                proposal,
                decision=f"decision-{index}",
                attempt=f"attempt-{index}",
            )
            for index, proposal in enumerate(proposals)
        ]
        outcomes = []
        for future in futures:
            try:
                outcomes.append(future.result(timeout=5))
            except BudgetExceeded:
                outcomes.append("budget_exceeded")
    assert sum(outcome == "budget_exceeded" for outcome in outcomes) == 1
    assert counts(authority) == (2, 1, 1)
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_version_change_while_waiting_for_business_lock_denies_admission(authority):
    _, business = authority[:2]
    token = _token(authority)
    proposal = prepare(authority, token, key="race-1", name="update_ticket")
    entered = Event()

    def attempt():
        entered.set()
        return admit(authority, token, proposal)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with business.transaction() as connection:
            future = pool.submit(attempt)
            assert entered.wait(1)
            assert not future.done()
            connection.execute(
                "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
                (proposal.authority.run_id, "ticket:support-001"),
            )
        with pytest.raises(AdmissionUnavailable, match="stale"):
            future.result(timeout=5)
    assert counts(authority) == (1, 0, 0)


def test_concurrent_distinct_high_requests_respect_pending_capacity(authority):
    token = _token(authority)
    proposals = tuple(
        prepare(authority, token, key=f"high-race-{index}", name="send_external")
        for index in range(10)
    )
    with ThreadPoolExecutor(max_workers=10) as pool:
        futures = [
            pool.submit(
                admit,
                authority,
                token,
                proposal,
                decision=f"decision-{index}",
                attempt=f"attempt-{index}",
            )
            for index, proposal in enumerate(proposals)
        ]
        challenge_ids = []
        unavailable = 0
        for future in futures:
            try:
                future.result(timeout=10)
            except ApprovalRequired as approval:
                challenge_ids.append(approval.approval.approval_id)
            except ChallengeUnavailable:
                unavailable += 1
    assert len(challenge_ids) == 8 and len(set(challenge_ids)) == 8
    assert unavailable == 2
    assert counts(authority) == (10, 0, 0)
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 8
