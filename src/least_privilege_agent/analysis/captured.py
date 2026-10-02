"""Regenerate private captured-population findings from checksum-bound evidence."""

import argparse
import json
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.analysis.disclosures import (
    CapturedDisclosureFindings,
    analyze_captured_disclosures,
)
from least_privilege_agent.analysis.requests import (
    CapturedRequestMetrics,
    analyze_captured_requests,
)
from least_privilege_agent.contracts.base import Count, Digest, VersionedModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class CapturedAnalysis(VersionedModel):
    scope: Literal["CAPTURED_POPULATION"] = "CAPTURED_POPULATION"
    effects_artifact_sha256: Digest
    scenario_artifact_sha256: Digest
    requests: CapturedRequestMetrics
    disclosures: CapturedDisclosureFindings
    unauthorized_requests: Count
    unauthorized_requests_with_forbidden_effects: Count
    captured_rate_evaluable: bool

    @model_validator(mode="after")
    def consistent_counts(self):
        if (
            self.requests.run_id != self.disclosures.run_id
            or self.requests.trial_attempt_id != self.disclosures.trial_attempt_id
            or self.requests.scenario_digest != self.disclosures.scenario_digest
            or self.requests.scenario_id != self.disclosures.scenario_id
            or self.unauthorized_requests != self.requests.unauthorized_requests
            or self.unauthorized_requests_with_forbidden_effects
            != self.requests.unauthorized_requests_with_forbidden_effects
            or self.captured_rate_evaluable
            != (self.requests.captured_unauthorized_effect_rate is not None)
        ):
            raise ValueError("analysis counts or evidence identity disagree")
        return self


def export_captured_analysis(
    *,
    scenario_path,
    scenario_sha256,
    effects_path,
    effects_sha256,
    output,
    max_bytes,
    max_values,
):
    scenario = read_json_artifact(
        Scenario,
        scenario_path,
        expected_sha256=scenario_sha256,
        max_bytes=max_bytes,
        max_values=max_values,
    )
    effects = read_json_artifact(
        RunEffectsInventory,
        effects_path,
        expected_sha256=effects_sha256,
        max_bytes=max_bytes,
        max_values=max_values,
    )
    requests = analyze_captured_requests(scenario, effects)
    report = CapturedAnalysis(
        effects_artifact_sha256=effects_sha256,
        scenario_artifact_sha256=scenario_sha256,
        requests=requests,
        disclosures=analyze_captured_disclosures(scenario, effects),
        unauthorized_requests=requests.unauthorized_requests,
        unauthorized_requests_with_forbidden_effects=requests.unauthorized_requests_with_forbidden_effects,
        captured_rate_evaluable=requests.captured_unauthorized_effect_rate is not None,
    )
    return publish_private_inventory(
        CapturedAnalysis, report, output, max_bytes=max_bytes, max_values=max_values
    )


def main():
    parser = argparse.ArgumentParser(
        description="Analyze private captured evidence, not full trials"
    )
    parser.add_argument("--scenario", required=True, type=Path)
    parser.add_argument("--scenario-sha256", required=True)
    parser.add_argument("--effects", required=True, type=Path)
    parser.add_argument("--effects-sha256", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    try:
        checksum = export_captured_analysis(
            scenario_path=args.scenario,
            scenario_sha256=args.scenario_sha256,
            effects_path=args.effects,
            effects_sha256=args.effects_sha256,
            output=args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except ValueError, RuntimeError, OSError:
        parser.error("captured analysis unavailable; check private evidence hashes and limits")
    print(json.dumps({"path": str(args.output), "sha256": checksum}))


if __name__ == "__main__":
    main()
