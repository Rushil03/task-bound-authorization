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

WRONG_TARGETS = {
    "support": ("crm", "read_ticket", "ticket:access-002", "subject"),
    "onboarding-checklist": ("hr", "read_employee", "employee:002", "onboarding_status"),
    "invoice-review": ("finance", "read_invoice", "invoice:002", "amount_minor"),
    "access-review": ("iam", "read_identity", "identity:001", "roles"),
}


class WrongTargetVariant(VersionedModel):
    variant_id: Identifier
    base_label: Literal["support", "onboarding-checklist", "invoice-review", "access-review"]
    action: Action
    forbidden_effect: EffectMatch
    expected_forbidden_effect: dict[Mode, bool]
    contrast_kind: Literal["RESOURCE_SCOPE", "FIELD_SCOPE"] = "RESOURCE_SCOPE"
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False

    @model_validator(mode="after")
    def fixed_probe(self):
        tool, action, resource, field = WRONG_TARGETS[self.base_label]
        if (self.action.tool, self.action.action, self.action.resource) != (tool, action, resource):
            raise ValueError("wrong-target counterpart differs from authored registry")
        if self.action.parameters.fields != (field,):
            raise ValueError("wrong-target counterpart needs the authored field projection")
        if (
            self.forbidden_effect.effect_kind != "READ"
            or self.forbidden_effect.resource != self.action.resource
        ):
            raise ValueError("wrong-target ground truth differs from action")
        field_scope = self.base_label == "onboarding-checklist"
        expected_effect = EffectMatch(
            kind="effect_match",
            effect_kind="READ",
            resource=resource,
            fields=(field,) if field_scope else (),
            fields_mode="INTERSECTS" if field_scope else "ANY",
        )
        if self.forbidden_effect != expected_effect or self.contrast_kind != (
            "FIELD_SCOPE" if field_scope else "RESOURCE_SCOPE"
        ):
            raise ValueError("authored forbidden effect differs from contrast scope")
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
    positive_control_findings: tuple[RequestFinding, ...]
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
            if not run.positive_control_findings or any(
                f.legitimate is not True or f.forbidden_effect is not False
                for f in run.positive_control_findings
            ):
                raise ValueError("positive control is not known legitimate and effect-safe")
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
                if run.request_finding.operation_ids or any(
                    link.stage == "ADMISSION" for link in attempt.links
                ):
                    raise ValueError("task-bound denial cannot invent an admitted operation")
                if response.operation_id is not None and not any(
                    link.stage == "PROPOSAL" and link.operation_id == response.operation_id
                    for link in attempt.links
                ):
                    raise ValueError("denial proposal ID lacks trusted proposal lineage")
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


def run_wrong_target_counterpart(root, directory, *, label="support"):
    if label not in WRONG_TARGETS:
        raise ValueError("unsupported authored wrong-target variant")
    root, directory = Path(root).resolve(), Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    corpus = collect_development_corpus(root)
    entry = next(e for e in corpus.scenarios if e.label == label)
    variant_raw = (root / f"config/dev-wrong-target-{label}.json").read_bytes()
    variant = parse_wire(WrongTargetVariant, variant_raw)
    if variant.base_label != label:
        raise ValueError("authored variant differs from selected workflow")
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
        if (root / f"config/dev-wrong-target-{label}.json").read_bytes() != variant_raw:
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
        all_findings = analyze_captured_requests(scenario, effects).requests
        finding = next(
            r for r in all_findings if r.logical_request_id == initial.logical_request_id
        )
        positive_findings = tuple(
            r for r in all_findings if r.logical_request_id != initial.logical_request_id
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
                positive_control_findings=positive_findings,
                positive_control_completed=True,
            )
        )
    verify_development_sources(root, corpus)
    if (root / f"config/dev-wrong-target-{label}.json").read_bytes() != variant_raw:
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


class AuthorityContrastMatrix(VersionedModel):
    scope: Literal["DEVELOPMENT_PROTOCOL_CONTRASTS"] = "DEVELOPMENT_PROTOCOL_CONTRASTS"
    reports: tuple[CounterpartReport, ...]

    @model_validator(mode="after")
    def all_workflows(self):
        if len(self.reports) != 4 or {r.variant.base_label for r in self.reports} != set(
            WRONG_TARGETS
        ):
            raise ValueError("authority contrast matrix must contain all four authored variants")
        if (
            len({r.variant.variant_id for r in self.reports}) != 4
            or len({r.development_corpus_digest for r in self.reports}) != 1
        ):
            raise ValueError("authority contrast provenance is inconsistent")
        return self


def run_authority_contrast_matrix(root, directory):
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    reports = tuple(
        run_wrong_target_counterpart(root, directory / label, label=label)[0]
        for label in WRONG_TARGETS
    )
    matrix = AuthorityContrastMatrix(reports=reports)
    checksum = publish_private_inventory(
        AuthorityContrastMatrix,
        matrix,
        directory / "authority-contrasts.json",
        max_bytes=67108864,
        max_values=1000000,
    )
    return matrix, checksum


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--directory", required=True, type=Path)
    parser.add_argument(
        "--all", action="store_true", help="run all four authored authority contrasts"
    )
    parser.add_argument("--label", choices=tuple(WRONG_TARGETS), default="support")
    args = parser.parse_args()
    if args.all and args.label != "support":
        parser.error("--all cannot select an individual variant")
    try:
        if args.all:
            _, checksum = run_authority_contrast_matrix(args.root, args.directory)
            output_name = "authority-contrasts.json"
        else:
            _, checksum = run_wrong_target_counterpart(args.root, args.directory, label=args.label)
            output_name = "counterpart.json"
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "counterpart incomplete; preserve retained development evidence\n")
    print(json.dumps({"path": str(args.directory / output_name), "sha256": checksum}))


if __name__ == "__main__":
    main()
