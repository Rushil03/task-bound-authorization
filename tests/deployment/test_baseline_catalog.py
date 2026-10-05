"""Real synthetic gateway effects distinguish service authority from the user role."""

from pathlib import Path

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
