"""Approval resolutions are durable, serialized, and bound to the pending challenge."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.gateway.admit import ApprovalRequired
from least_privilege_agent.gateway.approval_state import (
    ApprovalStateConflict,
    ApprovalStateCorrupt,
    current_approval_in,
    record_resolution_in,
)
from tests.gateway.test_action_http import client
from tests.gateway.test_admit import admit, prepare
from tests.gateway.test_admit import authority as authority
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-APPROVAL-TRANSITIONS")


def _pending(authority):
    token = authority[2].issue_task(authority[3].task.task_id)
    proposal = prepare(authority, token, name="send_external")
    with pytest.raises(ApprovalRequired) as raised:
        admit(authority, token, proposal)
    return raised.value.approval


def _resolve(authority, approval_id, command, decision, *, actor="reviewer-1", role=None, now=102):
    control = authority[0]
    role = role or authority[4].policy("support_resolution").approver_role
    with control.transaction() as connection:
        return record_resolution_in(
            control,
            connection,
            approval_id,
            command,
            actor_id=actor,
            actor_role=role,
            decision=decision,
            now=now,
        )


def test_approved_event_is_append_only_and_duplicate_command_reuses_it(authority):
    control, business = authority[:2]
    pending = _pending(authority)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    repeated = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    assert approved == repeated
    assert approved.status == "APPROVED" and approved.approver_id == "reviewer-1"
    assert approved.approved_at == 102 and approved.bound_digest == pending.bound_digest
    with control.transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == approved
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
        assert (
            connection.execute(
                "SELECT approval_payload FROM approval_challenges WHERE approval_id=?",
                (pending.approval_id,),
            ).fetchone()[0]
            is not None
        )
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_rejection_is_terminal_and_resolution_command_cannot_change(authority):
    pending = _pending(authority)
    rejected = _resolve(authority, pending.approval_id, "reject-1", "REJECTED")
    assert rejected.status == "REJECTED" and rejected.approved_at is None
    with pytest.raises(ApprovalStateConflict):
        _resolve(authority, pending.approval_id, "reject-1", "APPROVED")
    with pytest.raises(ApprovalStateConflict):
        _resolve(authority, pending.approval_id, "approve-later", "APPROVED")
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == rejected
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_wrong_role_initiator_and_expired_challenge_cannot_resolve(authority):
    pending = _pending(authority)
    for actor, role, now in (
        ("reviewer-1", "finance_reviewer", 102),
        (pending.authority.user_id, pending.approver_role, 102),
        ("reviewer-1", pending.approver_role, pending.expires_at),
    ):
        with pytest.raises(ApprovalStateConflict):
            _resolve(
                authority,
                pending.approval_id,
                f"denied-{actor}-{role}-{now}",
                "APPROVED",
                actor=actor,
                role=role,
                now=now,
            )
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == pending
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 0


def test_concurrent_opposing_decisions_commit_at_most_one_event(authority):
    pending = _pending(authority)

    def decide(decision):
        try:
            return _resolve(authority, pending.approval_id, f"race-{decision}", decision)
        except ApprovalStateConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(decide, ("APPROVED", "REJECTED")))
    winner = next(result for result in results if result is not None)
    assert sum(result is not None for result in results) == 1
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == winner
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_changed_event_digest_fails_closed(authority):
    pending = _pending(authority)
    _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    with authority[0].transaction() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("UPDATE approval_events SET approval_digest=?", ("0" * 64,))
    with authority[0].transaction() as connection:
        connection.execute("DROP TRIGGER approval_events_no_update")
        connection.execute("UPDATE approval_events SET approval_digest=?", ("0" * 64,))
    with authority[0].transaction() as connection:
        with pytest.raises(ApprovalStateCorrupt):
            current_approval_in(connection, pending.approval_id)


def test_agent_status_reflects_durable_resolution_without_exposing_payload(authority):
    pending = _pending(authority)
    token = authority[2].issue_task(authority[3].task.task_id)
    http = client(authority)
    _resolve(authority, pending.approval_id, "approve-status", "APPROVED")
    response = http.get(
        f"/v1/approvals/{pending.approval_id}",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert response.status_code == 200
    assert response.json() == {"schema_version": 1, "status": "APPROVED"}
