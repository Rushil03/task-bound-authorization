"""LOW/MEDIUM task admission is an atomic, version-bound control commit."""

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.gateway.admissions import (
    AdmissionConflict,
    AdmissionCorrupt,
    lookup_admission_in,
    record_admission_in,
)
from least_privilege_agent.gateway.admit import (
    AdmissionUnavailable,
    ApprovalRequired,
    admit_task_operation,
)
from least_privilege_agent.gateway.budgets import BudgetExceeded
from least_privilege_agent.gateway.prepare import prepare_task_proposal
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.credentials import (
    AgentCredentials,
    AgentKey,
    InvalidAgentCredential,
)
from least_privilege_agent.identity.lifecycle import TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.policy.binding import PolicyDrift, snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from tests.identity.test_compile import compile_example

pytestmark = pytest.mark.gate_case("P04-LOW-MEDIUM-ADMISSION")
pytest_plugins = ["tests.identity.test_compile"]
ROOT = Path(__file__).parents[2]


@pytest.fixture
def authority(setup, tmp_path):
    business, _, workflows = setup
    risk = load_risk_policy(ROOT / "config/risk_policy.yaml")
    snapshot = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    original = compile_example(setup, "support_resolution", "ticket:support-001")
    run = original.provenance.run.model_copy(update={"policy_hash": snapshot.policy_hash})
    bundle = compile_example(
        setup, "support_resolution", "ticket:support-001", changes={"run": run}
    )
    actions = tuple(rule.action for rule in workflows.policy("support_resolution").actions)
    principals = PrincipalCatalog(
        users=(bundle.provenance.user,),
        agents=(bundle.provenance.agent,),
        roles=({"role_id": bundle.provenance.user.role, "entitlements": actions},),
        broad_entitlements=actions,
    )
    control = ControlStore(tmp_path / "control.sqlite")
    control.initialize()
    control.register(bundle.provenance.run, bundle.provenance.assignment)
    control.create("create-1", bundle)
    control.transition(
        TaskTransition(
            command_id="activate-1",
            task_id=bundle.task.task_id,
            target="ACTIVE",
            expected_revision=0,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=101,
    )
    clock = [101]
    credentials = AgentCredentials(
        issuer="test-agent-issuer",
        task_key=AgentKey("task-key", b"t" * 32),
        baseline_key=AgentKey("baseline-key", b"b" * 32),
        store=control,
        principals=principals,
        clock=lambda: clock[0],
        jti_factory=lambda: "test-jti",
    )
    return control, business, credentials, bundle, workflows, risk, snapshot, clock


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


def prepare(authority, token, key="key-1", name="read_ticket", limit=1000):
    control, business, credentials, *_ = authority
    return prepare_task_proposal(
        control,
        business,
        credentials,
        token,
        key,
        f"operation-{key}",
        action(name),
        max_result_bytes=limit,
    ).proposal


def admit(authority, token, candidate, *, decision="decision-1", attempt="attempt-1", risk=None):
    control, business, credentials, _, workflows, policy, snapshot, _ = authority
    return admit_task_operation(
        control,
        business,
        credentials,
        token,
        candidate,
        workflows,
        risk or policy,
        snapshot,
        decision_id=decision,
        tool_attempt_id=attempt,
    )


def counts(authority):
    control = authority[0]
    with control.transaction() as connection:
        return tuple(
            connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("proposals", "budget_reservations", "admissions")
        )


def test_low_admission_persists_decision_reservation_and_intent_before_effect(authority):
    control, business, credentials, bundle, _, _, snapshot, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admitted = admit(authority, token, candidate)
    assert not admitted.reused
    assert admitted.record.decision.effect == "ALLOW"
    assert admitted.record.decision.risk == "LOW"
    assert admitted.record.intent.execution_deadline == 101 + snapshot.operation_timeout_seconds
    assert admitted.record.intent.reservation.returned_bytes == 1000
    assert counts(authority) == (1, 1, 1)
    with control.transaction() as connection, pytest.raises(AdmissionConflict):
        record_admission_in(
            connection,
            admitted.record.decision.model_copy(update={"risk": None, "risk_evaluated": False}),
            admitted.record.intent,
        )
    with business.connect() as connection:
        assert connection.execute("SELECT COUNT(*) FROM operations").fetchone()[0] == 0
    assert control.path != business.path


def test_medium_write_admission_still_has_no_business_effect(authority):
    _, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token, name="update_ticket")
    admitted = admit(authority, token, candidate)
    assert admitted.record.decision.risk == "MEDIUM"
    assert admitted.record.intent.reservation.mutations == 1
    with business.connect() as connection:
        row = connection.execute(
            "SELECT value FROM crm WHERE run_id=? AND resource=? AND field='status'",
            ("run-1", "ticket:support-001"),
        ).fetchone()
        assert json.loads(row[0]) != "resolved"


def test_stale_proposal_versions_fail_without_budget_or_admission(authority):
    _, business, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    with business.transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:support-001"),
        )
    with pytest.raises(AdmissionUnavailable):
        admit(authority, token, candidate)
    assert counts(authority) == (1, 0, 0)


def test_high_risk_waits_for_approval_without_reservation(authority):
    _, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token, name="send_external")
    with pytest.raises(ApprovalRequired):
        admit(authority, token, candidate)
    assert counts(authority) == (1, 0, 0)


def test_policy_drift_and_invalid_token_fail_without_reservation(authority):
    _, _, credentials, bundle, _, risk, _, _ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    changed = risk.model_copy(update={"version": risk.version + 1})
    with pytest.raises(PolicyDrift):
        admit(authority, token, candidate, risk=changed)
    with pytest.raises(InvalidAgentCredential):
        admit(authority, "not-a-token", candidate)
    assert counts(authority) == (1, 0, 0)


def test_cumulative_budget_failure_rolls_back_second_admission(authority):
    _, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1", limit=40000)
    second = prepare(authority, token, "key-2", limit=40000)
    admit(authority, token, first)
    with pytest.raises(BudgetExceeded):
        admit(authority, token, second, decision="decision-2", attempt="attempt-2")
    assert counts(authority) == (2, 1, 1)


def test_attempt_id_collision_rolls_back_new_reservation(authority):
    _, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    admit(authority, token, first)
    with pytest.raises(AdmissionConflict):
        admit(authority, token, second, decision="decision-2", attempt="attempt-1")
    assert counts(authority) == (2, 1, 1)


def test_same_operation_retry_keeps_first_intent_after_task_completion(authority):
    control, _, credentials, bundle, *_, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    first = prepare(authority, token, "key-1")
    second = prepare(authority, token, "key-2")
    original = admit(authority, token, first).record
    clock[0] = 102
    control.transition(
        TaskTransition(
            command_id="complete-1",
            task_id=bundle.task.task_id,
            target="COMPLETED",
            expected_revision=1,
            expected_epoch=0,
        ),
        actor="controller-1",
        now=102,
    )
    repeated = admit(
        authority, token, first, decision="ignored-new-decision", attempt="ignored-new-attempt"
    )
    assert repeated.reused and repeated.record == original
    with pytest.raises(InvalidAgentCredential):
        admit(authority, token, second, decision="decision-2", attempt="attempt-2")
    assert counts(authority) == (2, 1, 1)


def test_concurrent_same_operation_has_one_durable_admission(authority):
    _, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(admit, authority, token, candidate, decision="d1", attempt="a1")
        second = pool.submit(admit, authority, token, candidate, decision="d2", attempt="a2")
        results = (first.result(timeout=3), second.result(timeout=3))
    assert results[0].record == results[1].record
    assert sum(not result.reused for result in results) == 1
    assert counts(authority) == (1, 1, 1)


def test_expiry_while_waiting_for_business_lock_leaves_no_admission(authority):
    _, business, credentials, bundle, *_, clock = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    entered = Event()

    def attempt():
        entered.set()
        return admit(authority, token, candidate)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with business.transaction():
            future = pool.submit(attempt)
            assert entered.wait(1)
            assert not future.done()
            clock[0] = bundle.task.expires_at
        with pytest.raises(InvalidAgentCredential):
            future.result(timeout=3)
    assert counts(authority) == (1, 0, 0)


def test_immutable_admission_and_corrupt_digest_fail_closed(authority):
    control, _, credentials, bundle, *_ = authority
    token = credentials.issue_task(bundle.task.task_id)
    candidate = prepare(authority, token)
    admit(authority, token, candidate)
    with control.connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM admissions")
        connection.execute("DROP TRIGGER admissions_no_update")
        connection.execute("UPDATE admissions SET decision_digest=?", ("0" * 64,))
    with control.transaction() as connection, pytest.raises(AdmissionCorrupt):
        lookup_admission_in(connection, candidate.operation_id)
