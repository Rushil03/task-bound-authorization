"""HIGH task risk creates one durable bounded challenge and no executable intent."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.gateway.admit import ApprovalRequired
from least_privilege_agent.gateway.challenges import (
    ChallengeCorrupt,
    ChallengeUnavailable,
    lookup_challenge_in,
)
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.identity.credentials import InvalidAgentCredential
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.policy.binding import snapshot_policy
from tests.gateway.test_admit import action, admit, counts, prepare
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-HIGH-CHALLENGE")


def token_for(authority):
    return authority[2].issue_task(authority[3].task.task_id)


def challenge(authority, token, proposal, *, decision="decision-1", attempt="attempt-1"):
    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, token, proposal, decision=decision, attempt=attempt)
    return raised.value


def test_high_challenge_binds_original_proposal_and_has_no_effect(authority):
    token = token_for(authority)
    proposal = prepare(authority, token, name="send_external")
    result = challenge(authority, token, proposal)
    approval, decision = result.approval, result.decision
    assert approval.status == "PENDING" and approval.operation_id == proposal.operation_id
    assert approval.authority == proposal.authority
    assert approval.bound_digest == proposal.bound_digest
    assert approval.expires_at == min(authority[3].task.expires_at, 101 + 300)
    assert decision.effect == "REQUIRE_APPROVAL" and decision.risk == "HIGH"
    assert decision.decision_id == approval.decision_id
    assert counts(authority) == (1, 0, 0)
    with authority[0].transaction() as connection:
        assert lookup_challenge_in(connection, proposal.operation_id).approval == approval
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1
    with authority[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_same_key_retry_preserves_approval_and_decision_identity(authority):
    token = token_for(authority)
    proposal = prepare(authority, token, name="send_external")
    first = challenge(authority, token, proposal)
    second = challenge(
        authority, token, proposal, decision="ignored-decision", attempt="ignored-attempt"
    )
    assert second.approval == first.approval and second.decision == first.decision
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1


def test_http_returns_durable_approval_identity_without_tool_call(authority):
    control, business, credentials, _, workflows, risk, snapshot, _ = authority
    dispatcher, _, _ = gateway(authority)
    orchestrator = TaskActionOrchestrator(
        control, business, credentials, workflows, risk, snapshot, dispatcher
    )
    token = token_for(authority)
    first = orchestrator.execute(token, "high-1", action("send_external"), max_result_bytes=1000)
    second = orchestrator.execute(token, "high-1", action("send_external"), max_result_bytes=1000)
    assert first.status == second.status == "approval_required"
    assert first.approval_id == second.approval_id
    assert first.tool_attempt_id != second.tool_attempt_id
    assert first.decision_id == second.decision_id
    assert first.operation_id == second.operation_id
    assert first.result is None and first.do_not_retry_as_new_operation
    with control.transaction() as connection:
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_pending_capacity_blocks_ninth_distinct_challenge(authority):
    token = token_for(authority)
    assert authority[6].max_pending_challenges == 8
    for index in range(8):
        proposal = prepare(authority, token, key=f"high-{index}", name="send_external")
        challenge(
            authority, token, proposal, decision=f"decision-{index}", attempt=f"attempt-{index}"
        )
    ninth = prepare(authority, token, key="high-8", name="send_external")
    with pytest.raises(ChallengeUnavailable, match="too many"):
        admit(authority, token, ninth, decision="decision-8", attempt="attempt-8")
    assert counts(authority) == (9, 0, 0)
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 8


def test_expired_challenge_cannot_extend_on_same_key(authority):
    token = token_for(authority)
    proposal = prepare(authority, token, name="send_external")
    original = challenge(authority, token, proposal)
    authority[-1][0] = original.approval.expires_at
    fresh_token = token_for(authority)
    with pytest.raises(ChallengeUnavailable, match="expired"):
        admit(authority, fresh_token, proposal, decision="new-decision", attempt="new-attempt")
    with authority[0].transaction() as connection:
        assert lookup_challenge_in(connection, proposal.operation_id).approval == original.approval


def test_revoked_task_and_invalid_token_cannot_create_challenge(authority):
    token = token_for(authority)
    proposal = prepare(authority, token, name="send_external")
    with pytest.raises(InvalidAgentCredential):
        admit(authority, "invalid", proposal)
    bundle = authority[3]
    authority[0].transition(
        TaskTransition(
            command_id="revoke-high",
            task_id=bundle.task.task_id,
            target="REVOKED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    with pytest.raises(InvalidAgentCredential):
        admit(authority, token, proposal)
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 0


def test_corrupt_challenge_blocks_retry_and_new_pending_capacity_check(authority):
    token = token_for(authority)
    first = prepare(authority, token, key="high-1", name="send_external")
    challenge(authority, token, first)
    with authority[0].connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM approval_challenges")
        connection.execute("DROP TRIGGER approval_challenges_no_update")
        connection.execute("UPDATE approval_challenges SET approval_digest=?", ("0" * 64,))
    with authority[0].transaction() as connection, pytest.raises(ChallengeCorrupt):
        lookup_challenge_in(connection, first.operation_id)
    second = prepare(authority, token, key="high-2", name="send_external")
    with pytest.raises(ChallengeCorrupt):
        admit(authority, token, second, decision="decision-2", attempt="attempt-2")


def test_concurrent_same_operation_records_one_challenge(authority):
    token = token_for(authority)
    proposal = prepare(authority, token, name="send_external")
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(
                challenge,
                authority,
                token,
                proposal,
                decision=f"decision-{i}",
                attempt=f"attempt-{i}",
            )
            for i in range(2)
        ]
        results = [future.result(timeout=5) for future in futures]
    assert results[0].approval == results[1].approval
    with authority[0].transaction() as connection:
        assert connection.execute("SELECT count(*) FROM approval_challenges").fetchone()[0] == 1


def test_approval_policy_parameters_change_run_policy_hash(authority):
    _, _, _, _, workflows, risk, original, _ = authority
    timeout = snapshot_policy(
        workflows, risk, operation_timeout_seconds=20, approval_timeout_seconds=301
    )
    capacity = snapshot_policy(
        workflows, risk, operation_timeout_seconds=20, max_pending_challenges=7
    )
    assert original.policy_hash != timeout.policy_hash
    assert original.policy_hash != capacity.policy_hash
