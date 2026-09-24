"""Run policy identity covers workflows, risk rules, and operation timeout."""

from pathlib import Path

import pytest
from pydantic import ValidationError

from least_privilege_agent.policy.binding import (
    PolicyDrift,
    snapshot_policy,
    verify_task_policy,
)
from least_privilege_agent.policy.risk import load_risk_policy
from tests.identity.test_compile import compile_example

pytestmark = pytest.mark.gate_case("P04-POLICY-SNAPSHOT")
pytest_plugins = ["tests.identity.test_compile"]
ROOT = Path(__file__).parents[2]


def bound(setup):
    risk = load_risk_policy(ROOT / "config/risk_policy.yaml")
    workflows = setup[2]
    snapshot = snapshot_policy(workflows, risk, operation_timeout_seconds=20)
    starting = compile_example(setup, "support_resolution", "ticket:support-001")
    run = starting.provenance.run.model_copy(update={"policy_hash": snapshot.policy_hash})
    bundle = compile_example(
        setup, "support_resolution", "ticket:support-001", changes={"run": run}
    )
    return bundle, snapshot, workflows, risk


def test_compiled_task_accepts_complete_matching_policy_snapshot(setup):
    bundle, snapshot, workflows, risk = bound(setup)
    assert snapshot.workflow_catalog_hash == bundle.provenance.workflow_catalog_hash
    assert snapshot.policy_hash == bundle.task.policy_hash
    verify_task_policy(bundle, snapshot, workflows, risk)


def test_catalog_reordering_does_not_change_policy_identity(setup):
    _, snapshot, workflows, risk = bound(setup)
    reordered_workflows = workflows.model_copy(
        update={"policies": tuple(reversed(workflows.policies))}
    )
    reordered_risk = risk.model_copy(update={"rules": tuple(reversed(risk.rules))})
    assert (
        snapshot_policy(reordered_workflows, reordered_risk, operation_timeout_seconds=20)
        == snapshot
    )


def test_timeout_or_risk_change_requires_new_run_policy_identity(setup):
    bundle, snapshot, workflows, risk = bound(setup)
    later_timeout = snapshot_policy(workflows, risk, operation_timeout_seconds=21)
    later_risk = snapshot_policy(
        workflows,
        risk.model_copy(update={"version": risk.version + 1}),
        operation_timeout_seconds=20,
    )
    assert later_timeout.policy_hash != snapshot.policy_hash
    assert later_risk.policy_hash != snapshot.policy_hash
    with pytest.raises(PolicyDrift):
        verify_task_policy(bundle, later_timeout, workflows, risk)
    with pytest.raises(PolicyDrift):
        verify_task_policy(bundle, snapshot, workflows, risk.model_copy(update={"version": 2}))


def test_placeholder_run_hash_and_wrong_workflow_catalog_fail_closed(setup):
    bundle, snapshot, workflows, risk = bound(setup)
    placeholder = compile_example(setup, "support_resolution", "ticket:support-001")
    with pytest.raises(PolicyDrift):
        verify_task_policy(placeholder, snapshot, workflows, risk)
    policy = workflows.policy("support_resolution")
    changed_policy = policy.model_copy(update={"version": policy.version + 1})
    changed = workflows.model_copy(
        update={
            "policies": tuple(
                changed_policy if item.workflow_id == policy.workflow_id else item
                for item in workflows.policies
            )
        }
    )
    with pytest.raises(PolicyDrift):
        verify_task_policy(bundle, snapshot, changed, risk)


def test_operation_timeout_is_bounded_at_snapshot_creation(setup):
    _, _, workflows, risk = bound(setup)
    for timeout in (0, 301):
        with pytest.raises(ValidationError):
            snapshot_policy(workflows, risk, operation_timeout_seconds=timeout)
