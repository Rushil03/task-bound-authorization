"""A retry key retains its original proposal and version preconditions."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from least_privilege_agent.contracts.protocol import Proposal
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.proposals import (
    ProposalConflict,
    ProposalCorrupt,
    lookup_in,
    record_in,
)

pytestmark = pytest.mark.gate_case("P04-PROPOSAL-LEDGER")
pytest_plugins = ["tests.identity.test_admission_state"]


def proposal(bundle, *, key="key-1", operation="operation-1", version=1, subject="subject"):
    task = bundle.task
    return parse_wire(
        Proposal,
        canonical_bytes(
            {
                "operation_id": operation,
                "idempotency_key": key,
                "created_at": 102,
                "action": {
                    "tool": "crm",
                    "action": "read_ticket",
                    "resource": "ticket:support-001",
                    "parameters": {"fields": [subject, "status"]},
                },
                "authority": {
                    "run_id": task.run_id,
                    "user_id": task.user_id,
                    "agent_id": task.agent_id,
                    "task_id": task.task_id,
                    "workflow_id": task.workflow_id,
                    "policy_hash": task.policy_hash,
                    "configuration": task.configuration,
                    "principal_epoch": 0,
                    "task_epoch": 0,
                },
                "preconditions": [{"resource": "ticket:support-001", "version": version}],
                "constraints": {
                    "resources": [
                        {
                            "resource": "ticket:support-001",
                            "read_fields": [subject, "status"],
                            "write_fields": [],
                        }
                    ],
                    "destinations": [],
                    "role": None,
                    "max_result_bytes": 1000,
                },
            }
        ),
    )


def test_matching_retry_reuses_original_versions_and_operation_after_restart(stored):
    control, _, bundle = stored
    original = proposal(bundle)
    with control.transaction() as connection:
        assert lookup_in(connection, "run-1", "agent-1", "key-1", original.action) is None
        assert record_in(connection, original) == original
    restarted = type(control)(control.path)
    fresh_candidate = proposal(bundle, operation="operation-new", version=2)
    with restarted.transaction() as connection:
        retained = lookup_in(connection, "run-1", "agent-1", "key-1", original.action)
        assert retained == original
        assert record_in(connection, fresh_candidate) == original
        assert retained.preconditions[0].version == 1
        assert retained.operation_id == "operation-1"


def test_changed_content_and_operation_collision_fail_without_replacement(stored):
    control, _, bundle = stored
    original = proposal(bundle)
    changed = proposal(bundle, operation="operation-new", subject="description")
    collision = proposal(bundle, key="key-2", operation="operation-1")
    with control.transaction() as connection:
        record_in(connection, original)
        with pytest.raises(ProposalConflict):
            lookup_in(connection, "run-1", "agent-1", "key-1", changed.action)
        with pytest.raises(ProposalConflict):
            record_in(connection, changed)
        with pytest.raises(ProposalConflict):
            record_in(connection, collision)
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 1


def test_record_requires_transaction_and_rolls_back_with_caller(stored):
    control, _, bundle = stored
    original = proposal(bundle)
    with control.connect() as connection, pytest.raises(ValueError):
        record_in(connection, original)

    class Abort(Exception):
        pass

    with pytest.raises(Abort), control.transaction() as connection:
        record_in(connection, original)
        raise Abort
    with control.transaction() as connection:
        assert lookup_in(connection, "run-1", "agent-1", "key-1", original.action) is None


def test_immutable_row_and_tampered_digest_fail_closed(stored):
    control, _, bundle = stored
    original = proposal(bundle)
    with control.transaction() as connection:
        record_in(connection, original)
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM proposals")
    with control.connect() as connection:
        connection.execute("DROP TRIGGER proposals_no_update")
        connection.execute("UPDATE proposals SET payload_digest=?", ("0" * 64,))
    with control.transaction() as connection, pytest.raises(ProposalCorrupt):
        lookup_in(connection, "run-1", "agent-1", "key-1", original.action)


def test_concurrent_same_key_has_one_immutable_winner(stored):
    control, _, bundle = stored
    first = proposal(bundle)
    second = proposal(bundle, operation="operation-2", subject="description")

    def submit(candidate):
        with control.transaction() as connection:
            return record_in(connection, candidate)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = [future for future in (pool.submit(submit, first), pool.submit(submit, second))]
        outcomes = []
        for future in results:
            try:
                outcomes.append(future.result(timeout=3))
            except ProposalConflict:
                outcomes.append("conflict")
    assert outcomes.count("conflict") == 1
    with control.transaction() as connection:
        assert connection.execute("SELECT COUNT(*) FROM proposals").fetchone()[0] == 1
