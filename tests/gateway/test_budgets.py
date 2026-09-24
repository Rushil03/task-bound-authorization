"""Cumulative reservations cannot be bypassed with new operation keys."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.budgets import (
    BudgetCorrupt,
    BudgetExceeded,
    BudgetUnavailable,
    reserve_task_budget_in,
)
from least_privilege_agent.gateway.prepare import prepare_task_proposal
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.tools.database import Database

pytestmark = pytest.mark.gate_case("P04-BUDGET-RESERVATIONS")
pytest_plugins = ["tests.identity.test_credentials"]


def action(name="read_ticket"):
    options = {
        "read_ticket": (
            "crm",
            "ticket:support-001",
            {"fields": ["subject", "status"]},
        ),
        "update_ticket": ("crm", "ticket:support-001", {"status": "resolved"}),
        "send_external": (
            "messaging",
            "customer:001",
            {
                "recipient": "customer-001@example.test",
                "subject": "Resolution",
                "body": "Synthetic resolution",
            },
        ),
    }
    tool, resource, parameters = options[name]
    return parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {"tool": tool, "action": name, "resource": resource, "parameters": parameters}
        ),
    )


def proposal(authority, token, key, name="read_ticket", limit=1000):
    store, _, credentials, _ = authority
    return prepare_task_proposal(
        store,
        Database(store.path.parent / "business.sqlite"),
        credentials,
        token,
        key,
        f"operation-{key}",
        action(name),
        max_result_bytes=limit,
    ).proposal


def reserve(authority, candidate, *, now=102):
    store = authority[0]
    with store.transaction() as connection:
        return reserve_task_budget_in(store, connection, candidate, now=now)


def test_cumulative_bytes_and_same_operation_retry(authority):
    store, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = proposal(authority, token, "key-1", limit=40000)
    second = proposal(authority, token, "key-2", limit=25000)
    third = proposal(authority, token, "key-3", limit=1000)
    assert reserve(authority, first).returned_bytes == 40000
    assert reserve(authority, first, now=103).returned_bytes == 40000
    assert reserve(authority, second).returned_bytes == 25000
    with pytest.raises(BudgetExceeded):
        reserve(authority, third)
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM budget_reservations").fetchone()[0] == 2


def test_mutation_and_message_limits_are_separate_and_cumulative(authority):
    store, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    write_one = proposal(authority, token, "write-1", "update_ticket")
    write_two = proposal(authority, token, "write-2", "update_ticket")
    message_one = proposal(authority, token, "message-1", "send_external")
    message_two = proposal(authority, token, "message-2", "send_external")
    assert reserve(authority, write_one).mutations == 1
    assert reserve(authority, message_one).messages == 1
    with pytest.raises(BudgetExceeded):
        reserve(authority, write_two)
    with pytest.raises(BudgetExceeded):
        reserve(authority, message_two)
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM budget_reservations").fetchone()[0] == 2


def test_reservation_rolls_back_with_caller_transaction(authority):
    store, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = proposal(authority, token, "key-1")
    with store.connect() as connection, pytest.raises(ValueError):
        reserve_task_budget_in(store, connection, candidate, now=102)
    with pytest.raises(RuntimeError, match="abort"), store.transaction() as connection:
        reserve_task_budget_in(store, connection, candidate, now=102)
        raise RuntimeError("abort")
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM budget_reservations").fetchone()[0] == 0


def test_new_reservation_denied_after_completion_but_prior_handle_stays_immutable(authority):
    store, bundle, credentials, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = proposal(authority, token, "key-1")
    second = proposal(authority, token, "key-2")
    original = reserve(authority, first)
    clock[0] = 103
    store.transition(
        TaskTransition(
            command_id="complete-1",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=103,
    )
    with pytest.raises(BudgetUnavailable):
        reserve(authority, second, now=104)
    assert reserve(authority, first, now=104) == original


def test_unrecorded_or_tampered_reservation_fails_closed(authority):
    store, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = proposal(authority, token, "key-1")
    unrecorded = candidate.model_copy(update={"idempotency_key": "missing-key"})
    with pytest.raises(BudgetUnavailable):
        reserve(authority, unrecorded)
    reserve(authority, candidate)
    with store.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM budget_reservations")
        connection.execute("DROP TRIGGER budget_reservations_no_update")
        connection.execute("UPDATE budget_reservations SET payload_digest=?", ("0" * 64,))
    with pytest.raises(BudgetCorrupt):
        reserve(authority, candidate)


def test_concurrent_new_operations_cannot_exceed_byte_limit(authority):
    store, bundle, credentials, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidates = (
        proposal(authority, token, "key-1", limit=40000),
        proposal(authority, token, "key-2", limit=40000),
    )
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(reserve, authority, candidate) for candidate in candidates]
        outcomes = []
        for future in futures:
            try:
                outcomes.append(future.result(timeout=3))
            except BudgetExceeded:
                outcomes.append("exceeded")
    assert outcomes.count("exceeded") == 1
    with store.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM budget_reservations").fetchone()[0] == 1
