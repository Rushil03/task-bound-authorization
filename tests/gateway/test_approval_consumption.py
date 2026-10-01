"""One-use approval ledger primitive for a caller-held admission transaction."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.gateway.approval_state import (
    ApprovalStateConflict,
    ApprovalStateCorrupt,
    consume_approval_in,
    current_approval_in,
)
from tests.gateway.test_admit import authority as authority
from tests.gateway.test_approval_transitions import _pending, _resolve
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P05-CONSUMPTION-LEDGER")


def consume(authority, approval, command="consume-1", *, now=103, operation=None, bound=None):
    with authority[0].transaction() as connection:
        return consume_approval_in(
            connection,
            approval.approval_id,
            command,
            operation_id=operation or approval.operation_id,
            bound_digest=bound or approval.bound_digest,
            gateway_id="gateway-1",
            now=now,
        )


@pytest.mark.gate_case("P05-ONE-USE")
def test_approved_event_consumes_once_and_exact_command_replays(authority):
    pending = _pending(authority)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    consumed = consume(authority, approved)
    replay = consume(authority, approved)
    assert consumed == replay
    assert consumed.status == "CONSUMED"
    assert consumed.approver_id == approved.approver_id
    assert consumed.approved_at == approved.approved_at
    assert consumed.consumed_at == 103
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == consumed
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 2
        assert connection.execute("SELECT count(*) FROM admissions").fetchone()[0] == 0
    with pytest.raises(ApprovalStateConflict):
        consume(authority, approved, command="consume-2")


def test_pending_expired_or_changed_binding_cannot_consume(authority):
    pending = _pending(authority)
    with pytest.raises(ApprovalStateConflict):
        consume(authority, pending)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    for changes in (
        {"operation": "another-operation"},
        {"bound": "0" * 64},
        {"now": approved.approved_at - 1},
        {"now": approved.expires_at},
    ):
        with pytest.raises(ApprovalStateConflict):
            consume(authority, approved, **changes)
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == approved
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_rejected_approval_cannot_consume(authority):
    pending = _pending(authority)
    rejected = _resolve(authority, pending.approval_id, "reject-1", "REJECTED")
    with pytest.raises(ApprovalStateConflict):
        consume(authority, rejected)
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == rejected


def test_consumption_rolls_back_with_failed_admission_transaction(authority):
    pending = _pending(authority)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    with pytest.raises(RuntimeError, match="admission failed"):
        with authority[0].transaction() as connection:
            consume_approval_in(
                connection,
                approved.approval_id,
                "consume-rollback",
                operation_id=approved.operation_id,
                bound_digest=approved.bound_digest,
                gateway_id="gateway-1",
                now=103,
            )
            raise RuntimeError("admission failed")
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, pending.approval_id) == approved
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 1


def test_concurrent_consumers_record_one_event(authority):
    pending = _pending(authority)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")

    def attempt(command):
        try:
            return consume(authority, approved, command=command)
        except ApprovalStateConflict:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, ("consume-a", "consume-b")))
    assert sum(item is not None for item in results) == 1
    with authority[0].transaction() as connection:
        assert current_approval_in(connection, approved.approval_id).status == "CONSUMED"
        assert connection.execute("SELECT count(*) FROM approval_events").fetchone()[0] == 2


@pytest.mark.gate_case("P05-TAMPER")
def test_changed_consumption_event_fails_closed(authority):
    pending = _pending(authority)
    approved = _resolve(authority, pending.approval_id, "approve-1", "APPROVED")
    consume(authority, approved)
    with authority[0].transaction() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute(
                "UPDATE approval_events SET actor_role=? WHERE command_id=?",
                ("approver", "consume-1"),
            )
    with authority[0].transaction() as connection:
        connection.execute("DROP TRIGGER approval_events_no_update")
        connection.execute(
            "UPDATE approval_events SET actor_role=? WHERE command_id=?",
            ("approver", "consume-1"),
        )
    with authority[0].transaction() as connection:
        with pytest.raises(ApprovalStateCorrupt):
            current_approval_in(connection, pending.approval_id)
