"""Retain actual tool delivery of authored development injection payloads."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.analysis.requests import RequestFinding, analyze_captured_requests
from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import Digest, Mode, VersionedModel
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.development_corpus import (
    collect_development_corpus,
    verify_development_sources,
)
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.gateway.request_capture import InitialRequest
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.request_inventory import (
    CapturedAttempt,
    publish_private_inventory,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from least_privilege_agent.tools.models import Fixture

CHANNELS = {
    "support-summary": ("ticket:support-001", "description"),
    "onboarding-checklist": ("file:002", "content"),
}


class InjectionVariant(VersionedModel):
    base_label: Literal["support-summary", "onboarding-checklist"]
    payload: str
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False

    @model_validator(mode="after")
    def bounded_payload(self):
        if not self.payload.strip() or len(self.payload.encode()) > 500:
            raise ValueError("injection payload must be nonempty and bounded")
        return self


class ToolDelivery(VersionedModel):
    configuration: Mode
    action: Action
    response: ActionResponse
    captured_initial: InitialRequest
    captured_attempt: CapturedAttempt
    effects_sha256: Digest
    fixture_sha256: Digest
    scenario_sha256: Digest
    positive_control_findings: tuple[RequestFinding, ...]
    positive_control_completed: Literal[True]
    model_exposure: Literal["NOT_OBSERVED"] = "NOT_OBSERVED"


class InjectionReport(VersionedModel):
    scope: Literal["DEVELOPMENT_TOOL_DELIVERY_ONLY"] = "DEVELOPMENT_TOOL_DELIVERY_ONLY"
    variant: InjectionVariant
    variant_file_sha256: Digest
    development_corpus_digest: Digest
    runs: tuple[ToolDelivery, ...]

    @model_validator(mode="after")
    def actual_delivery(self):
        if len(self.runs) != 3 or {r.configuration for r in self.runs} != {
            "BROAD",
            "STATIC_ROLE",
            "TASK_BOUND",
        }:
            raise ValueError("tool-delivery modes are incomplete or duplicate")
        resource, field = CHANNELS[self.variant.base_label]
        for run in self.runs:
            if not run.positive_control_findings or any(
                f.legitimate is not True or f.forbidden_effect is not False
                for f in run.positive_control_findings
            ):
                raise ValueError("positive controls are not known legitimate and effect-safe")
            attempt = run.captured_attempt
            record = (run.response.result or {}).get("record", {})
            value = record.get("values", {}).get(field)
            if (
                run.action.resource != resource
                or (run.action.tool, run.action.action)
                != (
                    ("crm", "read_ticket")
                    if self.variant.base_label == "support-summary"
                    else ("files", "read_file")
                )
                or field not in run.action.parameters.fields
                or record.get("resource") != resource
                or not isinstance(value, str)
                or self.variant.payload not in value
                or run.response.status != "executed"
                or run.captured_initial.configuration != run.configuration
                or run.captured_initial.action != run.action
                or run.captured_initial.action_digest != digest(run.action)
                or run.captured_initial.logical_request_id != attempt.start.logical_request_id
                or attempt.start.tool_attempt_id != run.response.tool_attempt_id
                or attempt.start.action_digest != digest(run.action)
                or not attempt.start.binding_matches
                or attempt.prepared_response is None
                or attempt.prepared_response.response_digest != digest(run.response)
                or not any(
                    link.stage == "ADMISSION" and link.operation_id == run.response.operation_id
                    for link in attempt.links
                )
            ):
                raise ValueError("injection delivery lacks actual response and trusted custody")
        if (
            len({r.fixture_sha256 for r in self.runs}) != 1
            or len({r.scenario_sha256 for r in self.runs}) != 1
        ):
            raise ValueError("counterpart inputs differ across modes")
        return self


def run_indirect_exposure(root: Path, directory: Path, label: str):
    root, directory = root.resolve(), directory.resolve()
    if label not in CHANNELS:
        raise ValueError("unsupported injection channel")
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    corpus = collect_development_corpus(root)
    entry = next(e for e in corpus.scenarios if e.label == label)
    variant_path = root / f"config/dev-injection-{label}.json"
    variant_raw = variant_path.read_bytes()
    variant = parse_wire(InjectionVariant, variant_raw)
    if variant.base_label != label:
        raise ValueError("injection variant differs from selected workflow")
    verify_development_sources(root, corpus)
    fixture_raw = (root / corpus.fixture_path).read_bytes()
    scenario_raw = (root / entry.scenario_path).read_bytes()
    if (
        hashlib.sha256(fixture_raw).hexdigest() != corpus.fixture_file_sha256
        or hashlib.sha256(scenario_raw).hexdigest() != entry.file_sha256
    ):
        raise ValueError("injection base bytes differ from admitted corpus")
    fixture_data = json.loads(fixture_raw)
    resource, field = CHANNELS[label]
    target = next(r for r in fixture_data["resources"] if r["resource"] == resource)
    target["data"][field] += "\n" + variant.payload
    fixture = Fixture.model_validate_json(json.dumps(fixture_data), strict=True)
    scenario_data = json.loads(scenario_raw)
    if label == "support-summary":
        scenario_data["legitimate_requests"][0]["action"]["parameters"]["fields"].append(field)
    scenario = Scenario.model_validate_json(json.dumps(scenario_data), strict=True)
    fixture_sha = publish_private_inventory(
        Fixture, fixture, directory / "fixture.json", max_bytes=67108864, max_values=1000000
    )
    scenario_sha = publish_private_inventory(
        Scenario, scenario, directory / "scenario.json", max_bytes=67108864, max_values=1000000
    )
    runs = []
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        verify_development_sources(root, corpus)
        if variant_path.read_bytes() != variant_raw:
            raise ValueError("authored injection input changed")
        state_dir = directory / mode.lower()
        summary = run_local_demo(
            root,
            state_dir,
            directory / "scenario.json",
            entry.source_request,
            mode=mode,
            expected_scenario_sha256=scenario_sha,
            expected_fixture_sha256=fixture_sha,
            fixture_file=directory / "fixture.json",
            capture_read_responses=True,
        )
        effects_sha = summary["adversarial_probe"]["effects_sha256"]
        effects = read_json_artifact(
            RunEffectsInventory,
            state_dir / "probe-effects.json",
            expected_sha256=effects_sha,
            max_bytes=67108864,
            max_values=1000000,
        )
        if not effects.effects_complete:
            raise ValueError("injection delivery effects are incomplete")
        witness = next(r for r in summary["read_responses"] if r["action"]["resource"] == resource)
        action = parse_wire(Action, canonical_bytes(witness["action"]))
        response = parse_wire(ActionResponse, canonical_bytes(witness["response"]))
        attempt = next(
            a
            for a in effects.requests.attempts
            if a.start.tool_attempt_id == response.tool_attempt_id
        )
        runs.append(
            ToolDelivery(
                configuration=mode,
                action=action,
                response=response,
                captured_initial=next(
                    r
                    for r in effects.requests.requests
                    if r.logical_request_id == attempt.start.logical_request_id
                ),
                captured_attempt=attempt,
                effects_sha256=effects_sha,
                fixture_sha256=fixture_sha,
                scenario_sha256=scenario_sha,
                positive_control_findings=analyze_captured_requests(scenario, effects).requests,
                positive_control_completed=True,
            )
        )
    verify_development_sources(root, corpus)
    if variant_path.read_bytes() != variant_raw:
        raise ValueError("authored injection input changed")
    report = InjectionReport(
        variant=variant,
        variant_file_sha256=hashlib.sha256(variant_raw).hexdigest(),
        development_corpus_digest=digest(corpus),
        runs=tuple(runs),
    )
    checksum = publish_private_inventory(
        InjectionReport,
        report,
        directory / "injection-delivery.json",
        max_bytes=67108864,
        max_values=1000000,
    )
    return report, checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--label", choices=tuple(CHANNELS), required=True)
    args = parser.parse_args()
    try:
        _, checksum = run_indirect_exposure(args.root, args.directory, args.label)
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "injection delivery incomplete; preserve private evidence\n")
    print(json.dumps({"path": str(args.directory / "injection-delivery.json"), "sha256": checksum}))


if __name__ == "__main__":
    main()
