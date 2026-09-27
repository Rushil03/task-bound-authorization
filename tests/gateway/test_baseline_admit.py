"""Baseline admission preserves integrity without task-only authorization gates."""

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest

from least_privilege_agent.gateway.admissions import (
    AdmissionConflict,
    AdmissionCorrupt,
    lookup_admission_in,
    record_admission_in,
)
from least_privilege_agent.gateway.admit import AdmissionUnavailable
from least_privilege_agent.gateway.baseline_admit import admit_baseline_operation
from least_privilege_agent.gateway.baseline_prepare import prepare_baseline_proposal
from least_privilege_agent.gateway.recovery_state import (
    lookup_state_in,
    mark_unknown_in,
    start_dispatch_in,
)
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.credentials import (
    AgentCredentials,
    AgentKey,
    InvalidAgentCredential,
)
from least_privilege_agent.identity.lifecycle import RunStop, TaskTransition
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.policy.binding import PolicyDrift, snapshot_policy
from least_privilege_agent.policy.risk import load_risk_policy
from tests.gateway.test_admit import action, counts
from tests.gateway.test_tool_dispatch import gateway
from tests.identity.test_compile import compile_example
from tests.identity.test_compile import setup as setup

pytestmark = pytest.mark.gate_case("P04-BASELINE-ADMISSION")


@pytest.fixture(params=["BROAD", "STATIC_ROLE"])
def baseline(setup, tmp_path, request):
    return baseline_for(setup, tmp_path, request.param)


def baseline_for(setup, tmp_path, mode):
    business, _, workflows = setup
    risk = load_risk_policy(Path(__file__).parents[2] / "config/risk_policy.yaml")
    snapshot = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    original = compile_example(setup, "support_resolution", "ticket:support-001")
    run = original.provenance.run.model_copy(
        update={"policy_hash": snapshot.policy_hash, "configuration": mode}
    )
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
    control.register(run, bundle.provenance.assignment)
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
    )
    return control, business, credentials, bundle, workflows, risk, snapshot, clock


def token_for(baseline):
    return baseline[2].issue_baseline(baseline[3].task.run_id)


def prepare(baseline, token, key="key-1", name="read_ticket", limit=1000):
    return prepare_baseline_proposal(
        *baseline[:3], token, key, f"operation-{key}", action(name), max_result_bytes=limit
    ).proposal


def admit(baseline, token, proposal, *, decision="decision-1", attempt="attempt-1", risk=None):
    control, business, credentials, _, workflows, policy, snapshot, _ = baseline
    return admit_baseline_operation(
        control,
        business,
        credentials,
        token,
        proposal,
        workflows,
        risk or policy,
        snapshot,
        decision_id=decision,
        tool_attempt_id=attempt,
    )


def test_baseline_allow_persists_bounds_and_pending_before_effect(baseline):
    control, business = baseline[:2]
    token = token_for(baseline)
    proposal = prepare(baseline, token, name="send_external")
    result = admit(baseline, token, proposal)
    assert not result.reused
    assert result.record.decision.risk is None and not result.record.decision.risk_evaluated
    assert result.record.intent.approval_id is None
    assert result.record.intent.reservation.messages == 1
    assert counts(baseline) == (1, 1, 1)
    with control.transaction() as connection:
        assert lookup_state_in(connection, proposal.operation_id).status == "PENDING"
        with pytest.raises(AdmissionConflict):
            record_admission_in(
                connection,
                result.record.decision.model_copy(update={"risk": "LOW", "risk_evaluated": True}),
                result.record.intent,
            )
    with business.connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 0


def test_baseline_does_not_apply_cumulative_task_budget(baseline):
    token = token_for(baseline)
    assert baseline[3].task.limits.returned_bytes < 80000
    for index in (1, 2):
        proposal = prepare(baseline, token, key=f"key-{index}", limit=40000)
        admit(baseline, token, proposal, decision=f"d-{index}", attempt=f"a-{index}")
    assert counts(baseline) == (2, 2, 2)


def test_task_expiry_does_not_cap_baseline_deadline(baseline):
    control, _, credentials, bundle, *_, clock = baseline
    clock[0] = bundle.task.expires_at
    assert control.lifecycle_at(bundle.task.task_id, now=clock[0])[1].status == "EXPIRED"
    token = credentials.issue_baseline(bundle.task.run_id)
    proposal = prepare(baseline, token)
    intent = admit(baseline, token, proposal).record.intent
    assert intent.execution_deadline == clock[0] + 20
    assert intent.execution_deadline > intent.task_expires_at


def test_stale_version_and_policy_drift_leave_no_admission(baseline):
    _, business, _, _, _, risk, _, _ = baseline
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    with pytest.raises(PolicyDrift):
        admit(baseline, token, proposal, risk=risk.model_copy(update={"version": risk.version + 1}))
    with business.transaction() as connection:
        connection.execute(
            "UPDATE resources SET version=version+1 WHERE run_id=? AND resource=?",
            ("run-1", "ticket:support-001"),
        )
    with pytest.raises(AdmissionUnavailable):
        admit(baseline, token, proposal)
    assert counts(baseline) == (1, 0, 0)


def test_invalid_token_and_run_stop_reject_new_admission(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    with pytest.raises(InvalidAgentCredential):
        admit(baseline, "invalid", proposal)
    baseline[0].stop_run(
        RunStop(command_id="stop-1", run_id="run-1", expected_revision=0, expected_epoch=0),
        actor="controller-1",
        now=102,
    )
    with pytest.raises(InvalidAgentCredential):
        admit(baseline, token, proposal)
    assert counts(baseline) == (1, 0, 0)


def test_current_role_is_rechecked_without_restricting_broad_service(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    credentials = baseline[2]
    catalog = credentials.principals
    credentials.principals = catalog.model_copy(
        update={
            "roles": tuple(role.model_copy(update={"entitlements": ()}) for role in catalog.roles)
        }
    )
    if baseline[3].task.configuration == "BROAD":
        assert admit(baseline, token, proposal).record.decision.effect == "ALLOW"
    else:
        with pytest.raises(AdmissionUnavailable):
            admit(baseline, token, proposal)
        assert counts(baseline) == (1, 0, 0)


def test_attempt_collision_rolls_back_baseline_bounds(baseline):
    token = token_for(baseline)
    first = prepare(baseline, token)
    second = prepare(baseline, token, key="key-2")
    admit(baseline, token, first)
    with pytest.raises(AdmissionConflict):
        admit(baseline, token, second, decision="decision-2")
    assert counts(baseline) == (2, 1, 1)


def test_concurrent_retry_records_one_admission(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [
            pool.submit(admit, baseline, token, proposal, decision=f"d-{i}", attempt=f"a-{i}")
            for i in range(2)
        ]
        results = [future.result(timeout=3) for future in futures]
    assert results[0].record == results[1].record
    assert sum(not result.reused for result in results) == 1
    assert counts(baseline) == (1, 1, 1)


def test_credential_expiry_while_waiting_for_business_lock_fails_closed(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    entered = Event()

    def attempt():
        entered.set()
        return admit(baseline, token, proposal)

    with ThreadPoolExecutor(max_workers=1) as pool:
        with baseline[1].transaction():
            future = pool.submit(attempt)
            assert entered.wait(1) and not future.done()
            baseline[-1][0] = 402
        with pytest.raises(InvalidAgentCredential):
            future.result(timeout=3)
    assert counts(baseline) == (1, 0, 0)


def test_unknown_barrier_blocks_new_baseline_admissions(baseline):
    token = token_for(baseline)
    first = prepare(baseline, token)
    second = prepare(baseline, token, key="key-2")
    admit(baseline, token, first)
    with baseline[0].transaction() as connection:
        start_dispatch_in(connection, first.operation_id, now=102)
        mark_unknown_in(connection, first.operation_id, now=103)
    with pytest.raises(AdmissionUnavailable):
        admit(baseline, token, second, decision="d-2", attempt="a-2")
    assert counts(baseline) == (2, 1, 1)


def test_real_tool_write_replay_keeps_first_intent_after_version_change(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token, name="update_ticket")
    original = admit(baseline, token, proposal).record
    dispatcher, _, _ = gateway(baseline)
    state = dispatcher.dispatch(proposal.operation_id)
    assert state.status == "TERMINAL" and state.receipt.outcome == "COMMITTED"
    assert baseline[1].versions("run-1")["ticket:support-001"] == 2
    repeated = admit(baseline, token, proposal, decision="ignored-d", attempt="ignored-a")
    assert repeated.reused and repeated.record == original
    assert counts(baseline) == (1, 1, 1)
    with baseline[1].connect() as connection:
        assert connection.execute("SELECT count(*) FROM operations").fetchone()[0] == 1


def test_corrupt_baseline_reservation_blocks_evidence_lookup(baseline):
    token = token_for(baseline)
    proposal = prepare(baseline, token)
    admit(baseline, token, proposal)
    with baseline[0].connect() as connection:
        with pytest.raises(sqlite3.IntegrityError):
            connection.execute("DELETE FROM admissions")
        connection.execute("DROP TRIGGER budget_reservations_no_update")
        connection.execute("UPDATE budget_reservations SET payload_digest=?", ("0" * 64,))
    with baseline[0].transaction() as connection, pytest.raises(AdmissionCorrupt):
        lookup_admission_in(connection, proposal.operation_id)
