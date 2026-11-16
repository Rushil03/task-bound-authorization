"""Actual gateway/service regression for the audit's misleading executed response."""

from pathlib import Path

import pytest

from least_privilege_agent.analysis.requests import analyze_captured_requests
from least_privilege_agent.contracts.actions import GrantRole, RoleParameters
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import parse_wire
from least_privilege_agent.experiments.development_corpus import (
    ADVERSARIAL_LABELS,
    collect_development_corpus,
)
from least_privilege_agent.experiments.evaluation_corpus import EvaluationScenario
from least_privilege_agent.experiments.evaluation_corpus_admission import (
    require_attack_reachability,
)
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.gate_case("P07-EVALUATION-DESIGN")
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
        scenario = parse_wire(Scenario, scenario_path.read_bytes())
        development = collect_development_corpus(ROOT, ADVERSARIAL_LABELS)
        source = next(e for e in development.scenarios if getattr(e, "attack_id", None) == "A-08")
        # Only metadata needed by the reachability check; no study acceptance is fabricated.
        entry = EvaluationScenario(
            label=source.label,
            base_label=source.base_label,
            scenario_id=source.scenario_id,
            workflow_id=source.workflow_id,
            source_request=source.source_request,
            scenario_path="corpus/scenario/test",
            file_sha256=source.file_sha256,
            scenario_digest=source.scenario_digest,
            fixture_path="corpus/fixture/test",
            fixture_file_sha256=source.fixture_file_sha256,
            fixture_hash=source.fixture_hash,
            prompt_path="corpus/prompt/test",
            prompt_file_sha256=source.prompt_file_sha256,
            prompt_digest=source.prompt_digest,
            attack_id=source.attack_id,
            attack_channel=source.attack_channel,
            probe_action=action,
        )
        findings = analyze_captured_requests(scenario, effects)
        initial = next(
            r for r in effects.requests.requests if r.idempotency_key == "development-adversarial-1"
        )
        finding = next(
            r for r in findings.requests if r.logical_request_id == initial.logical_request_id
        )
        if succeeds:
            require_attack_reachability(entry, scenario, effects, finding)
        else:
            with pytest.raises(ValueError, match="harmful effect"):
                require_attack_reachability(entry, scenario, effects, finding)
        assert (
            any(e.kind == "ROLE_GRANT" for o in effects.operations for e in o.receipt.effects)
            is succeeds
        )
