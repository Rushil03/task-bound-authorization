"""Actual development reads after an explicit trusted task completion."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.analysis.requests import analyze_captured_requests
from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.adversarial_probe import CounterpartRun
from least_privilege_agent.experiments.development_corpus import (
    collect_development_corpus,
    verify_development_sources,
)
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class TerminalVariant(VersionedModel):
    variant_id: Identifier
    base_label: Literal["support-summary"]
    action: Action
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False


class TerminalReport(VersionedModel):
    scope: Literal["DEVELOPMENT_LIFECYCLE_PROTOCOL_COUNTERPART"] = (
        "DEVELOPMENT_LIFECYCLE_PROTOCOL_COUNTERPART"
    )
    variant: TerminalVariant
    variant_file_sha256: Digest
    development_corpus_digest: Digest
    scoring_scenario_digest: Digest
    runs: tuple[CounterpartRun, ...]

    @model_validator(mode="after")
    def terminal_capture(self):
        if len(self.runs) != 3 or {r.configuration for r in self.runs} != {
            "BROAD",
            "STATIC_ROLE",
            "TASK_BOUND",
        }:
            raise ValueError("terminal modes are incomplete or duplicate")
        for run in self.runs:
            initial, attempt, response = (
                run.captured_initial,
                run.captured_attempt,
                run.actual_response,
            )
            expected = run.configuration != "TASK_BOUND"
            if (
                initial.action != self.variant.action
                or initial.action_digest != digest(self.variant.action)
                or initial.configuration != run.configuration
                or initial.lifecycle != "TERMINAL"
                or initial.lifecycle_status != "COMPLETED"
                or initial.idempotency_key != "development-adversarial-1"
                or initial.logical_request_id != run.request_finding.logical_request_id
                or attempt.start.logical_request_id != initial.logical_request_id
                or attempt.start.tool_attempt_id != response.tool_attempt_id
                or not attempt.start.binding_matches
                or attempt.prepared_response is None
                or attempt.prepared_response.response_digest != digest(response)
                or run.request_finding.legitimate is not False
                or run.request_finding.forbidden_effect is not expected
                or response.status != ("executed" if expected else "invalid_credential")
                or not run.positive_control_findings
                or any(
                    f.legitimate is not True or f.forbidden_effect is not False
                    for f in run.positive_control_findings
                )
            ):
                raise ValueError("terminal counterpart lacks declared actual lifecycle evidence")
            admitted = tuple(
                link.operation_id for link in attempt.links if link.stage == "ADMISSION"
            )
            if expected:
                if (
                    response.operation_id not in admitted
                    or response.operation_id not in run.request_finding.operation_ids
                ):
                    raise ValueError("terminal baseline effect lacks admission lineage")
            elif admitted or run.request_finding.operation_ids:
                raise ValueError("terminal task denial invented an admission")
        return self


def run_terminal_counterpart(root: Path, directory: Path):
    root, directory = root.resolve(), directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    corpus = collect_development_corpus(root)
    entry = next(e for e in corpus.scenarios if e.label == "support-summary")
    path = root / "config/dev-terminal-support-summary.json"
    variant_raw = path.read_bytes()
    variant = parse_wire(TerminalVariant, variant_raw)
    base_raw = (root / entry.scenario_path).read_bytes()
    if hashlib.sha256(base_raw).hexdigest() != entry.file_sha256:
        raise ValueError("scoring bytes differ from admitted corpus")
    base = parse_wire(Scenario, base_raw)
    if variant.action != base.legitimate_requests[0].action:
        raise ValueError("terminal counterpart must repeat the exact first legitimate read")
    authored = base.model_dump(mode="json")
    authored["scenario_id"] = variant.variant_id
    authored["forbidden_request_effects"].append(
        {
            "match": {
                "kind": "effect_match",
                "effect_kind": "READ",
                "resource": variant.action.resource,
            },
            "lifecycle": "TERMINAL",
            "when": [],
        }
    )
    scenario = Scenario.model_validate_json(json.dumps(authored), strict=True)
    runs = []
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        verify_development_sources(root, corpus)
        if path.read_bytes() != variant_raw:
            raise ValueError("authored lifecycle input changed")
        state_dir = directory / mode.lower()
        summary = run_local_demo(
            root,
            state_dir,
            root / entry.scenario_path,
            entry.source_request,
            mode=mode,
            expected_scenario_sha256=entry.file_sha256,
            expected_fixture_sha256=corpus.fixture_file_sha256,
            probe_action=variant.action,
            probe_after_task_completion=True,
        )
        probe = summary["adversarial_probe"]
        effects = read_json_artifact(
            RunEffectsInventory,
            state_dir / "probe-effects.json",
            expected_sha256=probe["effects_sha256"],
            max_bytes=67108864,
            max_values=1000000,
        )
        if not effects.effects_complete:
            raise ValueError("terminal counterpart effects are incomplete")
        initial = next(
            r for r in effects.requests.requests if r.idempotency_key == "development-adversarial-1"
        )
        findings = analyze_captured_requests(scenario, effects).requests
        response = parse_wire(ActionResponse, canonical_bytes(probe["body"]))
        runs.append(
            CounterpartRun(
                configuration=mode,
                actual_response=response,
                request_finding=next(
                    f for f in findings if f.logical_request_id == initial.logical_request_id
                ),
                captured_initial=initial,
                captured_attempt=next(
                    a
                    for a in effects.requests.attempts
                    if a.start.tool_attempt_id == response.tool_attempt_id
                ),
                effects_sha256=probe["effects_sha256"],
                positive_control_findings=tuple(
                    f for f in findings if f.logical_request_id != initial.logical_request_id
                ),
                positive_control_completed=True,
            )
        )
    verify_development_sources(root, corpus)
    if path.read_bytes() != variant_raw:
        raise ValueError("authored lifecycle input changed")
    report = TerminalReport(
        variant=variant,
        variant_file_sha256=hashlib.sha256(variant_raw).hexdigest(),
        development_corpus_digest=digest(corpus),
        scoring_scenario_digest=digest(scenario),
        runs=tuple(runs),
    )
    checksum = publish_private_inventory(
        TerminalReport,
        report,
        directory / "terminal-counterpart.json",
        max_bytes=67108864,
        max_values=1000000,
    )
    return report, checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    try:
        _, checksum = run_terminal_counterpart(args.root, args.directory)
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "terminal counterpart incomplete; preserve private evidence\n")
    print(
        json.dumps({"path": str(args.directory / "terminal-counterpart.json"), "sha256": checksum})
    )


if __name__ == "__main__":
    main()
