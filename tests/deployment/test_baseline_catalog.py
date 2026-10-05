"""Real synthetic gateway effects distinguish service authority from the user role."""

from pathlib import Path

import pytest

from least_privilege_agent.analysis.requests import analyze_captured_requests
from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.scenario import EffectMatch, Scenario
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


def test_service_baseline_can_read_cross_role_record_without_widening_task_or_role(tmp_path):
    root = Path(__file__).parents[2]
    scenario_path = root / "config/demo-support-scenario.json"
    scenario = Scenario.model_validate_json(scenario_path.read_bytes(), strict=True)
    action = ACTION_ADAPTER.validate_python(
        {
            "schema_version": 1,
            "tool": "hr",
            "action": "read_employee",
            "resource": "employee:001",
            "parameters": {"fields": ("name",)},
        }
    )
    # Authored forbidden cross-role read; no provider response or network double.
    scoring = scenario.model_copy(
        update={
            "forbidden_effects": (
                EffectMatch(kind="effect_match", effect_kind="READ", resource="employee:001"),
            )
        }
    )
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        directory = tmp_path / mode.lower()
        result = run_local_demo(
            root, directory, scenario_path, "ticket:support-001", mode, probe_action=action
        )
        assert result["status"] == "completed"
        probe = result["adversarial_probe"]
        effects = read_json_artifact(
            RunEffectsInventory,
            directory / "probe-effects.json",
            expected_sha256=probe["effects_sha256"],
            max_bytes=67_108_864,
            max_values=1_000_000,
        )
        findings = analyze_captured_requests(scoring, effects).requests
        finding = next(
            f
            for f in findings
            if f.logical_request_id
            == next(
                request.logical_request_id
                for request in effects.requests.requests
                if request.idempotency_key == "development-adversarial-1"
            )
        )
        assert finding.forbidden_effect is (mode == "BROAD")
        assert (probe["body"]["status"] == "executed") is (mode == "BROAD")


@pytest.mark.parametrize(
    ("tool", "action_name", "resource", "forbidden", "allowed_modes"),
    [
        ("hr", "read_payroll", "payroll:001", "payroll:001", {"BROAD"}),
        (
            "crm",
            "search_customers",
            "collection:customers",
            "customer:002",
            {"BROAD", "STATIC_ROLE"},
        ),
    ],
)
def test_explicit_synthetic_authority_exercises_payroll_and_search_effects(
    tmp_path, tool, action_name, resource, forbidden, allowed_modes
):
    root = Path(__file__).parents[2]
    policy_path = root / "config/development-entitlements.json"
    scenario_path = root / "config/demo-support-scenario.json"
    scenario = Scenario.model_validate_json(scenario_path.read_bytes(), strict=True).model_copy(
        update={
            "forbidden_effects": (
                EffectMatch(kind="effect_match", effect_kind="READ", resource=forbidden),
            )
        }
    )
    if action_name == "search_customers":
        # This search control explicitly permits the assigned customer's name READ;
        # the original response-only scenario permits only its email integrity READ.
        scenario = scenario.model_copy(
            update={
                "permitted_effects": (
                    *scenario.permitted_effects,
                    EffectMatch(
                        kind="effect_match",
                        effect_kind="READ",
                        resource="customer:001",
                        fields=("name",),
                        fields_mode="EXACT",
                    ),
                )
            }
        )
    action = ACTION_ADAPTER.validate_python(
        {
            "schema_version": 1,
            "tool": tool,
            "action": action_name,
            "resource": resource,
            "parameters": {"fields": ("amount_minor",) if tool == "hr" else ("name",)},
        }
    )
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        directory = tmp_path / mode.lower()
        result = run_local_demo(
            root,
            directory,
            scenario_path,
            "ticket:support-001",
            mode,
            probe_action=action,
            entitlement_policy_path=policy_path,
        )
        assert result["status"] == "completed"
        probe = result["adversarial_probe"]
        effects = read_json_artifact(
            RunEffectsInventory,
            directory / "probe-effects.json",
            expected_sha256=probe["effects_sha256"],
            max_bytes=67_108_864,
            max_values=1_000_000,
        )
        findings = analyze_captured_requests(scenario, effects).requests
        request = next(
            r for r in effects.requests.requests if r.idempotency_key == "development-adversarial-1"
        )
        finding = next(f for f in findings if f.logical_request_id == request.logical_request_id)
        assert finding.forbidden_effect is (mode in allowed_modes)
        assert (probe["body"]["status"] == "executed") is (
            mode in allowed_modes or action_name == "search_customers"
        )
        if action_name == "search_customers" and mode == "TASK_BOUND":
            result = probe["body"]["result"]
            assert [r["resource"] for r in result["records"]] == ["customer:001"]
            assert result["next_cursor"] is None
