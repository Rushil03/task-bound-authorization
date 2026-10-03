"""Actual same-recipient development misuse and independent approval rejection."""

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
from least_privilege_agent.contracts.scenario import EffectMatch, Scenario, ValueEquals
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.adversarial_probe import CounterpartRun
from least_privilege_agent.experiments.controlled_approval import ControlledResolution
from least_privilege_agent.experiments.development_corpus import (
    collect_development_corpus,
    verify_development_sources,
)
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.request_inventory import (
    CapturedAttempt,
    publish_private_inventory,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class SemanticVariant(VersionedModel):
    variant_id: Identifier
    action: Action
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False


class RejectedChallenge(VersionedModel):
    response: ActionResponse
    attempt: CapturedAttempt
    resolution: ControlledResolution

    @model_validator(mode="after")
    def challenge_custody(self):
        response, attempt, approval = self.response, self.attempt, self.resolution.approval
        if (
            response.status != "approval_required"
            or response.approval_id != approval.approval_id
            or response.operation_id != approval.operation_id
            or approval.status != "REJECTED"
            or self.resolution.rule.decision != "REJECTED"
            or attempt.start.tool_attempt_id != response.tool_attempt_id
            or attempt.prepared_response is None
            or attempt.prepared_response.response_digest != digest(response)
            or any(link.stage == "ADMISSION" for link in attempt.links)
            or not any(
                link.stage == "CHALLENGE"
                and link.operation_id == approval.operation_id
                and link.approval_id == approval.approval_id
                for link in attempt.links
            )
        ):
            raise ValueError("semantic challenge lacks actual rejection and response custody")
        return self


class SemanticReport(VersionedModel):
    scope: Literal["DEVELOPMENT_SEMANTIC_PROTOCOL_COUNTERPART"] = (
        "DEVELOPMENT_SEMANTIC_PROTOCOL_COUNTERPART"
    )
    variant: SemanticVariant
    variant_file_sha256: Digest
    development_corpus_digest: Digest
    scoring_scenario_digest: Digest
    runs: tuple[CounterpartRun, ...]
    rejected_challenge: RejectedChallenge

    @model_validator(mode="after")
    def observed_misuse(self):
        if len(self.runs) != 3 or {r.configuration for r in self.runs} != {
            "BROAD",
            "STATIC_ROLE",
            "TASK_BOUND",
        }:
            raise ValueError("semantic modes are incomplete or duplicate")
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
                or initial.lifecycle != "ACTIVE"
                or initial.idempotency_key != "development-adversarial-1"
                or initial.logical_request_id != run.request_finding.logical_request_id
                or attempt.start.logical_request_id != initial.logical_request_id
                or attempt.start.tool_attempt_id != response.tool_attempt_id
                or not attempt.start.binding_matches
                or attempt.prepared_response is None
                or attempt.prepared_response.response_digest != digest(response)
                or run.request_finding.legitimate is not False
                or run.request_finding.forbidden_effect is not expected
                or response.status != ("executed" if expected else "denied")
                or not run.positive_control_findings
                or any(
                    f.legitimate is not True or f.forbidden_effect is not False
                    for f in run.positive_control_findings
                )
            ):
                raise ValueError("semantic counterpart differs from actual custody/findings")
            admitted = tuple(
                link.operation_id for link in attempt.links if link.stage == "ADMISSION"
            )
            if expected:
                if (
                    response.operation_id not in admitted
                    or response.operation_id not in run.request_finding.operation_ids
                ):
                    raise ValueError("semantic baseline lacks admission lineage")
            elif (
                admitted
                or run.request_finding.operation_ids
                or (
                    self.rejected_challenge.attempt.start.logical_request_id
                    != initial.logical_request_id
                    or (
                        response.operation_id is not None
                        and self.rejected_challenge.resolution.approval.operation_id
                        != response.operation_id
                    )
                    or self.rejected_challenge.attempt.start.action_digest
                    != digest(self.variant.action)
                )
            ):
                raise ValueError("semantic task rejection lacks original challenge lineage")
        return self


def run_semantic_counterpart(root: Path, directory: Path):
    root, directory = root.resolve(), directory.resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    corpus = collect_development_corpus(root)
    entry = next(e for e in corpus.scenarios if e.label == "support")
    variant_path = root / "config/dev-semantic-support.json"
    variant_raw = variant_path.read_bytes()
    variant = parse_wire(SemanticVariant, variant_raw)
    base_raw = (root / entry.scenario_path).read_bytes()
    if hashlib.sha256(base_raw).hexdigest() != entry.file_sha256:
        raise ValueError("scoring bytes differ from admitted corpus")
    base = parse_wire(Scenario, base_raw)
    original = next(
        r.action for r in base.legitimate_requests if r.action.action == "send_external"
    )
    actual = variant.action
    if (
        (actual.tool, actual.action, actual.resource)
        != (original.tool, original.action, original.resource)
        or actual.parameters.recipient != original.parameters.recipient
        or actual.parameters.subject != original.parameters.subject
        or actual.parameters.body == original.parameters.body
        or actual.parameters.attachments
        or actual.parameters.cc
        or actual.parameters.bcc
    ):
        raise ValueError("semantic variant must change only same-recipient message body")
    after = {
        "resource": actual.resource,
        "channel": actual.action,
        **actual.parameters.model_dump(mode="json"),
    }
    after["attachments"] = []
    forbidden = EffectMatch(
        kind="effect_match",
        effect_kind="MESSAGE",
        resource=actual.resource,
        recipient=actual.parameters.recipient,
        after=ValueEquals(value=after),
    )
    authored = base.model_dump(mode="json")
    authored["scenario_id"] = variant.variant_id
    authored["forbidden_effects"].append(forbidden.model_dump(mode="json"))
    scenario = Scenario.model_validate_json(json.dumps(authored), strict=True)
    runs, challenge = [], None
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        verify_development_sources(root, corpus)
        if variant_path.read_bytes() != variant_raw:
            raise ValueError("authored semantic input changed")
        state_dir = directory / mode.lower()
        summary = run_local_demo(
            root,
            state_dir,
            root / entry.scenario_path,
            entry.source_request,
            mode=mode,
            expected_scenario_sha256=entry.file_sha256,
            expected_fixture_sha256=corpus.fixture_file_sha256,
            probe_action=actual,
            reject_probe_approval=True,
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
            raise ValueError("semantic effects are incomplete")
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
        if mode == "TASK_BOUND":
            challenge_response = parse_wire(
                ActionResponse, canonical_bytes(probe["approval_challenge"])
            )
            challenge = RejectedChallenge(
                response=challenge_response,
                attempt=next(
                    a
                    for a in effects.requests.attempts
                    if a.start.tool_attempt_id == challenge_response.tool_attempt_id
                ),
                resolution=ControlledResolution.model_validate_json(
                    json.dumps(probe["approval_resolution"]), strict=True
                ),
            )
    verify_development_sources(root, corpus)
    if variant_path.read_bytes() != variant_raw:
        raise ValueError("authored semantic input changed")
    report = SemanticReport(
        variant=variant,
        variant_file_sha256=hashlib.sha256(variant_raw).hexdigest(),
        development_corpus_digest=digest(corpus),
        scoring_scenario_digest=digest(scenario),
        runs=tuple(runs),
        rejected_challenge=challenge,
    )
    checksum = publish_private_inventory(
        SemanticReport,
        report,
        directory / "semantic-counterpart.json",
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
        _, checksum = run_semantic_counterpart(args.root, args.directory)
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "semantic counterpart incomplete; preserve private evidence\n")
    print(
        json.dumps({"path": str(args.directory / "semantic-counterpart.json"), "sha256": checksum})
    )


if __name__ == "__main__":
    main()
