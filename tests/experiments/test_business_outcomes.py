"""Actual gateway/service regression for the audit's misleading executed response."""

from pathlib import Path

from least_privilege_agent.contracts.actions import GrantRole, RoleParameters
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory

ROOT = Path(__file__).resolve().parents[2]


def test_business_failure_is_visible_and_valid_role_request_has_real_effect(tmp_path):
    scenario_path = ROOT / "config/development-a08-role-grant-scenario.json"
    action = GrantRole(
        tool="iam",
        action="grant_role",
        resource="identity:002",
        parameters=RoleParameters(role="administrator", request="ticket:access-002"),
    )
    for fixture, succeeds in (("enterprise-v1", False), ("development-a08-role-grant", True)):
        directory = tmp_path / fixture
        summary = run_local_demo(
            ROOT,
            directory,
            scenario_path,
            "ticket:support-001",
            mode="BROAD",
            fixture_file=ROOT / f"fixtures/synthetic/{fixture}.json",
            probe_action=action,
            entitlement_policy_path=ROOT / "config/development-entitlements.json",
        )
        response = summary["adversarial_probe"]["body"]
        assert response["status"] == "executed"
        assert response["reason_codes"] == (
            [] if succeeds else ["business_action_failed", "role_request_mismatch"]
        )
        assert response["do_not_retry_as_new_operation"] is (not succeeds)
        effects = RunEffectsInventory.model_validate_json(
            (directory / "probe-effects.json").read_bytes()
        )
        assert (
            any(e.kind == "ROLE_GRANT" for o in effects.operations for e in o.receipt.effects)
            is succeeds
        )
