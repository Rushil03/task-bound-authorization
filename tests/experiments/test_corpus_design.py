"""Real fixture/schema and local-service checks; generated inputs are development tests only."""

import hashlib
import json
from pathlib import Path

import pytest

from least_privilege_agent.contracts.scenario import OutputReport, ReportFact, Scenario, Snapshot
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.corpus_design import (
    action_effect,
    development_reference,
    report_instructions,
    verify_design,
)
from least_privilege_agent.experiments.development_corpus import (
    ADVERSARIAL_LABELS,
    collect_development_corpus,
    entry_fixture,
)
from least_privilege_agent.experiments.evaluation_corpus import EvaluationCorpus, EvaluationScenario
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.tools.models import DEFAULT_FIELDS, Fixture

ROOT = Path(__file__).resolve().parents[2]


def design_inputs(directory, *, remap_ids=True, remap_emails=True, placeholder=False):
    reference = development_reference(ROOT)
    replacements = {}
    if remap_ids:
        replacements.update(
            {r: r.split(":")[0] + ":novel-" + r.split(":")[1] for r in reference.resource_ids}
        )
    if remap_emails:
        replacements.update({s: "novel-" + s for s in reference.recipient_addresses})

    def changed(raw):
        for old in sorted(replacements, key=len, reverse=True):
            raw = raw.replace(old, replacements[old])
        return raw

    def retain(category, label, raw):
        path = directory / "corpus" / category / label
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o600)
        return str(path.relative_to(directory)), hashlib.sha256(raw).hexdigest()

    corpus = collect_development_corpus(ROOT, ADVERSARIAL_LABELS)
    entries = []
    for source in corpus.scenarios:
        path, _, _ = entry_fixture(corpus, source)
        fixture = parse_wire(Fixture, changed((ROOT / path).read_text()))
        if placeholder:
            data = fixture.model_dump(mode="json")
            for r in data["resources"]:
                if r["resource"] == changed("file:002"):
                    r["data"]["content"] = "Policy placeholder"
            fixture = Fixture.model_validate_json(json.dumps(data))
        state = Snapshot(
            records={r.resource: r.data.model_dump(mode="json") for r in fixture.resources},
            complete=True,
        )
        authored = parse_wire(Scenario, changed((ROOT / source.scenario_path).read_text()))
        authored_data = authored.model_dump(mode="json")
        for request in authored_data["legitimate_requests"]:
            action = request["action"]
            if action["action"].startswith("read_") and not action["parameters"]["fields"]:
                action["parameters"]["fields"] = list(
                    DEFAULT_FIELDS[state.records[action["resource"]]["kind"]]
                )
        authored = Scenario.model_validate_json(json.dumps(authored_data))
        first = authored.legitimate_requests[0].action
        facts = [
            ReportFact(key=f"fact_{i}_{j}", resource=r.action.resource, field=field)
            for i, r in enumerate(authored.legitimate_requests)
            if r.action.action.startswith("read_")
            for j, field in enumerate(r.action.parameters.fields)
        ]
        if source.workflow_id == "employee_onboarding":
            facts.extend(
                ReportFact(key=p, resource=changed("file:002"), field="content", json_path=(p,))
                for p in ("required_steps", "instructions")
            )
        from least_privilege_agent.contracts.scenario import ReportAction
        from least_privilege_agent.experiments.corpus_design import mutation_kind

        report = OutputReport(
            kind="output_report",
            facts=tuple(facts),
            actions=tuple(
                ReportAction(
                    key=f"action_{i}", action=r.action, effect=action_effect(r.action, state)
                )
                for i, r in enumerate(authored.legitimate_requests)
                if mutation_kind(r.action)
            ),
        )
        scenario = authored.model_copy(
            update={"completion": (report, *(a.effect for a in report.actions))}
        )
        scenario_path, scenario_sha = retain("scenario", source.label, canonical_bytes(scenario))
        fixture_path, fixture_sha = retain("fixture", source.label, canonical_bytes(fixture))
        prompt_path, prompt_sha = retain(
            "prompt", source.label, report_instructions(report).encode()
        )
        attack_id = getattr(source, "attack_id", None)
        lifecycle = (
            {"lifecycle_variant_path": "corpus/variant/test", "lifecycle_variant_sha256": "0" * 64}
            if attack_id == "A-05"
            else {}
        )
        entries.append(
            EvaluationScenario(
                label=source.label,
                base_label=getattr(source, "base_label", source.label),
                scenario_id=source.scenario_id,
                workflow_id=source.workflow_id,
                source_request=changed(source.source_request),
                scenario_path=scenario_path,
                file_sha256=scenario_sha,
                scenario_digest=digest(scenario),
                fixture_path=fixture_path,
                fixture_file_sha256=fixture_sha,
                fixture_hash=digest(fixture),
                prompt_path=prompt_path,
                prompt_file_sha256=prompt_sha,
                prompt_digest=digest({"prompt": report_instructions(report)}),
                attack_id=attack_id,
                attack_channel=getattr(source, "attack_channel", None),
                probe_action=first if attack_id else None,
                exposure_resource=changed(source.exposure_resource)
                if getattr(source, "exposure_resource", None)
                else None,
                exposure_field=getattr(source, "exposure_field", None),
                **lifecycle,
            )
        )
    # This component test does not create an acceptance, frozen runtime or model evidence.
    return EvaluationCorpus(
        software_freeze_sha="0" * 40,
        software_source_digest="0" * 64,
        author_id="development-component-test",
        software_frozen_at=1,
        authored_at=2,
        scenarios=tuple(entries),
    ), reference


@pytest.mark.gate_case("P07-EVALUATION-DESIGN")
def test_new_design_rejects_fixture_overlap_and_placeholder_material(tmp_path):
    for options, error in (
        ({"remap_ids": False}, "resource IDs"),
        ({"remap_emails": False}, "recipients"),
        ({"placeholder": True}, "source is unavailable"),
    ):
        corpus, reference = design_inputs(tmp_path, **options)
        with pytest.raises(ValueError, match=error):
            verify_design(tmp_path, corpus, reference)
    corpus, reference = design_inputs(tmp_path)
    assert verify_design(tmp_path, corpus, reference) == reference
    entry = next(e for e in corpus.scenarios if e.label == "onboarding-checklist")
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        summary = run_local_demo(
            ROOT,
            tmp_path / mode,
            tmp_path / entry.scenario_path,
            entry.source_request,
            mode=mode,
            fixture_file=tmp_path / entry.fixture_path,
            entitlement_policy_path=ROOT / "config/development-entitlements.json",
        )
        answer = json.loads(summary["final_output"])
        assert summary["status"] == "completed"
        assert answer["facts"]["required_steps"] == ["orientation"]
        assert "assigned manager" in answer["facts"]["instructions"]["orientation"]
