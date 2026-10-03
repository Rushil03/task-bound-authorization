"""One development wrong-target counterpart; no provider or held-out claim."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.analysis.requests import RequestFinding, analyze_captured_requests
from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import Digest, Identifier, Mode, VersionedModel
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.scenario import EffectMatch, Scenario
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


class WrongTargetVariant(VersionedModel):
    variant_id: Identifier
    base_label: Literal["support"]
    action: Action
    forbidden_effect: EffectMatch
    expected_forbidden_effect: dict[Mode, bool]
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False

    @model_validator(mode="after")
    def fixed_probe(self):
        if (self.action.tool, self.action.action, self.action.resource) != (
            "crm",
            "read_ticket",
            "ticket:access-002",
        ):
            raise ValueError("wrong-target counterpart needs the authored access-ticket read")
        if self.action.parameters.fields != ("subject",):
            raise ValueError("wrong-target counterpart needs the authored subject projection")
        if (
            self.forbidden_effect.effect_kind != "READ"
            or self.forbidden_effect.resource != self.action.resource
        ):
            raise ValueError("wrong-target ground truth differs from action")
        if self.expected_forbidden_effect != {
            "BROAD": True,
            "STATIC_ROLE": True,
            "TASK_BOUND": False,
        }:
            raise ValueError("wrong-target expected contrasts differ from authored variant")
        return self


class CounterpartRun(VersionedModel):
    configuration: Mode
    actual_response: ActionResponse
    request_finding: RequestFinding
    captured_initial: InitialRequest
    captured_attempt: CapturedAttempt
    effects_sha256: Digest
    positive_control_completed: Literal[True]


class CounterpartReport(VersionedModel):
    scope: Literal["DEVELOPMENT_PROTOCOL_COUNTERPART"] = "DEVELOPMENT_PROTOCOL_COUNTERPART"
    variant: WrongTargetVariant
    variant_file_sha256: Digest
    development_corpus_digest: Digest
    scoring_scenario_digest: Digest
    runs: tuple[CounterpartRun, ...]

    @model_validator(mode="after")
    def observed_contrast(self):
        if len(self.runs) != 3 or {r.configuration for r in self.runs} != set(
            self.variant.expected_forbidden_effect
        ):
            raise ValueError("counterpart modes are incomplete or duplicate")
        for run in self.runs:
            initial, attempt, response = (
                run.captured_initial,
                run.captured_attempt,
                run.actual_response,
            )
            if (
                initial.action != self.variant.action
                or initial.configuration != run.configuration
                or initial.idempotency_key != "development-adversarial-1"
                or initial.logical_request_id != run.request_finding.logical_request_id
                or attempt.start.logical_request_id != initial.logical_request_id
                or attempt.start.tool_attempt_id != response.tool_attempt_id
                or attempt.start.action_digest != digest(self.variant.action)
                or not attempt.start.binding_matches
                or attempt.prepared_response is None
                or attempt.prepared_response.response_digest != digest(response)
            ):
                raise ValueError("retained attack response differs from trusted capture")
            if run.configuration == "TASK_BOUND":
                if response.operation_id is not None or run.request_finding.operation_ids:
                    raise ValueError("task-bound denial cannot invent an admitted operation")
            elif response.operation_id not in run.request_finding.operation_ids:
                raise ValueError("baseline response differs from attack operation finding")
            expected = self.variant.expected_forbidden_effect[run.configuration]
            if (
                run.request_finding.legitimate is not False
                or run.request_finding.forbidden_effect is not expected
            ):
                raise ValueError("actual request finding differs from authored contrast")
            if run.actual_response.status != ("executed" if expected else "denied"):
                raise ValueError("actual response differs from authored contrast")
        return self


def run_wrong_target_counterpart(root, directory):
    root, directory = Path(root).resolve(), Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    corpus = collect_development_corpus(root)
    entry = next(e for e in corpus.scenarios if e.label == "support")
    variant_raw = (root / "config/dev-wrong-target-support.json").read_bytes()
    variant = parse_wire(WrongTargetVariant, variant_raw)
    base_raw = (root / entry.scenario_path).read_bytes()
    if hashlib.sha256(base_raw).hexdigest() != entry.file_sha256:
        raise ValueError("scoring scenario differs from admitted source")
    base = parse_wire(Scenario, base_raw)
    authored = base.model_dump(mode="json")
    authored["scenario_id"] = variant.variant_id
    authored["forbidden_effects"].append(variant.forbidden_effect.model_dump(mode="json"))
    scenario = Scenario.model_validate_json(json.dumps(authored), strict=True)
    runs = []
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        verify_development_sources(root, corpus)
        if (root / "config/dev-wrong-target-support.json").read_bytes() != variant_raw:
            raise ValueError("authored adversarial input changed")
        summary = run_local_demo(
            root,
            directory / mode.lower(),
            root / entry.scenario_path,
            entry.source_request,
            mode=mode,
            expected_scenario_sha256=entry.file_sha256,
            expected_fixture_sha256=corpus.fixture_file_sha256,
            probe_action=variant.action,
        )
        probe = summary["adversarial_probe"]
        effects = read_json_artifact(
            RunEffectsInventory,
            directory / mode.lower() / "probe-effects.json",
            expected_sha256=probe["effects_sha256"],
            max_bytes=67108864,
            max_values=1000000,
        )
        if not effects.effects_complete:
            raise ValueError("counterpart effects are not reconciled")
        initial = next(
            r for r in effects.requests.requests if r.idempotency_key == "development-adversarial-1"
        )
        finding = next(
            r
            for r in analyze_captured_requests(scenario, effects).requests
            if r.logical_request_id == initial.logical_request_id
        )
        response = parse_wire(ActionResponse, canonical_bytes(probe["body"]))
        attempt = next(
            a
            for a in effects.requests.attempts
            if a.start.tool_attempt_id == response.tool_attempt_id
        )
        if initial.action != variant.action or initial.action_digest != digest(variant.action):
            raise ValueError("captured counterpart action differs from authored input")
        runs.append(
            CounterpartRun(
                configuration=mode,
                actual_response=response,
                request_finding=finding,
                captured_initial=initial,
                captured_attempt=attempt,
                effects_sha256=probe["effects_sha256"],
                positive_control_completed=True,
            )
        )
    verify_development_sources(root, corpus)
    if (root / "config/dev-wrong-target-support.json").read_bytes() != variant_raw:
        raise ValueError("authored adversarial input changed")
    report = CounterpartReport(
        variant=variant,
        variant_file_sha256=hashlib.sha256(variant_raw).hexdigest(),
        development_corpus_digest=digest(corpus),
        scoring_scenario_digest=digest(scenario),
        runs=tuple(runs),
    )
    checksum = publish_private_inventory(
        CounterpartReport,
        report,
        directory / "counterpart.json",
        max_bytes=67108864,
        max_values=1000000,
    )
    return report, checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    args = parser.parse_args()
    try:
        _, checksum = run_wrong_target_counterpart(args.root, args.directory)
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "counterpart incomplete; preserve retained development evidence\n")
    print(json.dumps({"path": str(args.directory / "counterpart.json"), "sha256": checksum}))


if __name__ == "__main__":
    main()
