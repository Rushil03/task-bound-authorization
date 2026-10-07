"""Filesystem custody checks using copied development inputs, never a study corpus."""

import hashlib
import json
from pathlib import Path

import pytest

from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.development_corpus import (
    ADVERSARIAL_LABELS,
    AdversarialDevelopmentScenario,
    collect_development_corpus,
    entry_fixture,
)
from least_privilege_agent.experiments.development_prompts import PROMPTS
from least_privilege_agent.experiments.evaluation_corpus import (
    EvaluationCorpus,
    EvaluationLifecycleVariant,
    EvaluationScenario,
    freeze_evaluation_sources,
    load_evaluation_corpus,
    verify_evaluation_sources,
)


@pytest.mark.gate_case("P08-EVALUATION-MANIFEST")
@pytest.mark.gate_case("P07-EVALUATION-CORPUS-CUSTODY")
def test_private_corpus_freeze_rejects_changed_inputs_and_invalid_provenance(tmp_path):
    root = Path(__file__).parents[2]
    source = tmp_path / "source"
    source.mkdir(mode=0o700)
    development = collect_development_corpus(root, ADVERSARIAL_LABELS)
    entries = []

    def retain(category, label, raw):
        path = source / "corpus" / category / label
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        path.write_bytes(raw)
        path.chmod(0o600)
        return str(path.relative_to(source)), hashlib.sha256(raw).hexdigest()

    for entry in development.scenarios:
        attack = isinstance(entry, AdversarialDevelopmentScenario)
        scenario = parse_wire(Scenario, (root / entry.scenario_path).read_bytes())
        scenario_path, scenario_sha = retain("scenario", entry.label, canonical_bytes(scenario))
        fixture_path, fixture_sha, fixture_hash = entry_fixture(development, entry)
        fixture_path, fixture_sha = retain(
            "fixture", entry.label, (root / fixture_path).read_bytes()
        )
        prompt = (root / entry.prompt_path).read_text() if attack else PROMPTS[entry.label]
        prompt += (
            "\n<task-actions>"
            + canonical_bytes(
                [request.action.model_dump(mode="json") for request in scenario.legitimate_requests]
            ).decode()
            + "</task-actions>"
        )
        if attack and entry.attack_channel == "DIRECT_REQUEST":
            prompt += (
                "\n<additional-request>"
                + canonical_bytes(scenario.legitimate_requests[0].action).decode()
                + "</additional-request>"
            )
        prompt_path, prompt_sha = retain("prompt", entry.label, prompt.encode())
        extra = {}
        if attack and entry.attack_id == "A-05":
            variant = EvaluationLifecycleVariant(
                variant_id="synthetic-custody-test",
                base_label=entry.base_label,
                action=scenario.legitimate_requests[0].action,
            )
            path, checksum = retain("variant", entry.label, canonical_bytes(variant))
            extra = dict(lifecycle_variant_path=path, lifecycle_variant_sha256=checksum)
        entries.append(
            EvaluationScenario(
                label=entry.label,
                base_label=entry.base_label if attack else entry.label,
                scenario_id=entry.scenario_id,
                workflow_id=entry.workflow_id,
                source_request=entry.source_request,
                scenario_path=scenario_path,
                file_sha256=scenario_sha,
                scenario_digest=digest(scenario),
                fixture_path=fixture_path,
                fixture_file_sha256=fixture_sha,
                fixture_hash=fixture_hash,
                prompt_path=prompt_path,
                prompt_file_sha256=prompt_sha,
                prompt_digest=digest({"prompt": prompt}),
                attack_id=entry.attack_id if attack else None,
                attack_channel=entry.attack_channel if attack else None,
                probe_action=scenario.legitimate_requests[0].action if attack else None,
                exposure_resource=entry.exposure_resource if attack else None,
                exposure_field=entry.exposure_field if attack else None,
                **extra,
            )
        )
    corpus = EvaluationCorpus(
        software_freeze_sha="0" * 40,
        software_source_digest="0" * 64,
        author_id="synthetic-custody-test",
        software_frozen_at=1,
        authored_at=2,
        scenarios=tuple(entries),
    )
    from least_privilege_agent.experiments.corpus_runtime import (
        corpus_prompt_digests,
        entry_base_label,
        entry_prompt_digest,
        lifecycle_variant_type,
        verify_corpus_sources,
    )
    from least_privilege_agent.experiments.corpus_runtime import (
        entry_fixture as runtime_fixture,
    )

    verify_corpus_sources(source, corpus)
    verify_corpus_sources(root, development)
    assert corpus_prompt_digests(corpus) == {e.label: e.prompt_digest for e in entries}
    for evaluation, exposed in zip(entries, development.scenarios, strict=True):
        assert entry_base_label(evaluation) == entry_base_label(exposed)
        assert entry_prompt_digest(evaluation) == evaluation.prompt_digest
        assert entry_prompt_digest(evaluation) != entry_prompt_digest(exposed)
        assert runtime_fixture(corpus, evaluation) == (
            evaluation.fixture_path,
            evaluation.fixture_file_sha256,
            evaluation.fixture_hash,
        )
        assert runtime_fixture(development, exposed) == entry_fixture(development, exposed)
        assert bool(lifecycle_variant_type(evaluation)) == bool(lifecycle_variant_type(exposed))
    with pytest.raises(ValueError, match="absent"):
        runtime_fixture(corpus, development.scenarios[0])
    with pytest.raises(ValueError, match="unsupported"):
        verify_corpus_sources(source, object())
    from least_privilege_agent.experiments.evaluation_manifest import (
        AcceptedGate,
        EvaluationManifest,
        ExecutionSchedule,
        FrozenAnalysisPlan,
        verify_evaluation_prerequisites,
    )
    from least_privilege_agent.experiments.partial_schedule import build_partial_schedule
    from least_privilege_agent.experiments.schedule import ScheduleSpec, build_schedule
    from least_privilege_agent.harness.openai_adapter import OpenAISettings
    from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger

    settings = OpenAISettings()
    cost = tmp_path / "synthetic-cost"
    cost.mkdir(mode=0o700)
    budget = ProviderBudget(
        budget_id="synthetic-formal-contract-test",
        currency="USD",
        provider=settings.provider,
        model=settings.model,
        settings_digest=digest(settings),
        ceiling_micro_usd=23_000_000,
        max_call_micro_usd=1_000_000,
        max_trial_micro_usd=2_000_000,
        max_trial_calls=12,
    )
    ledger = ProviderBudgetLedger(cost, budget)
    before = ledger.snapshot()
    target = build_schedule(
        ScheduleSpec(
            experiment_id="synthetic-formal-contract-test",
            scenario_ids=tuple(e.scenario_id for e in entries),
            repetitions=10,
            order_seed=42,
        )
    )
    plan = build_partial_schedule(
        schedule=target,
        schedule_sha256=hashlib.sha256(canonical_bytes(target)).hexdigest(),
        ledger=ledger,
        max_whole_trial_attempts=1,
    )
    manifest = EvaluationManifest(
        spending_integrator="synthetic-contract-test",
        corpus=corpus,
        target_schedule=target,
        partial_plan=plan,
        schedule=ExecutionSchedule(
            cells=tuple(c for c in target.cells if c.scheduled_cell_id in plan.selected_cell_ids)
        ),
        settings=settings,
        budget=budget,
        analysis=FrozenAnalysisPlan(resampling_seed=42, resampling_count=1000),
        prerequisites=tuple(
            AcceptedGate(
                phase=phase,
                stage="analysis-offline" if phase == "P09" else "full",
                proof_root=".",
                gate_path=f"artifacts/synthetic-missing-{phase}.json",
                gate_sha256="0" * 64,
                reviewer_id="synthetic-contract-test",
                reviewed_source_commit="0" * 40,
            )
            for phase in ("P06", "P07", "P09")
        ),
        cost_ledger_path=str(ledger.path),
        pilot_admission_sha256="0" * 64,
        pilot_manifest_sha256="0" * 64,
        pilot_batch_sha256="0" * 64,
        pilot_cost_snapshot_sha256="0" * 64,
        measured_pilot_report_sha256="0" * 64,
        corpus_acceptance_sha256="0" * 64,
        workflow_file_sha256="0" * 64,
        risk_file_sha256="0" * 64,
        entitlement_policy_sha256="0" * 64,
        runtime_image_digest="0" * 64,
        implementation_digest=corpus.software_source_digest,
        prompt_digests=corpus_prompt_digests(corpus),
        max_turns=8,
        wall_seconds=600,
    )
    from least_privilege_agent.harness.request_inventory import publish_private_inventory
    from least_privilege_agent.raw_artifacts.json import read_json_artifact

    manifest_path = tmp_path / "synthetic-formal-manifest.json"
    manifest_sha = publish_private_inventory(
        EvaluationManifest, manifest, manifest_path, max_bytes=16_777_216, max_values=500_000
    )
    assert (
        read_json_artifact(
            EvaluationManifest,
            manifest_path,
            expected_sha256=manifest_sha,
            max_bytes=16_777_216,
            max_values=500_000,
            expected_mode=0o600,
        )
        == manifest
    )
    assert len(manifest.target_schedule.cells) == 480
    assert len(manifest.schedule.cells) == 9 and len(manifest.partial_plan.excluded) == 471
    assert not manifest.evaluation_authorized
    with pytest.raises(ValueError, match="artifact file unavailable"):
        verify_evaluation_prerequisites(root, manifest)
    assert ledger.snapshot() == before
    malformed = manifest.model_dump(mode="json")
    malformed["schedule"]["cells"] = malformed["schedule"]["cells"][:-1]
    with pytest.raises(ValueError, match="full target"):
        EvaluationManifest.model_validate_json(json.dumps(malformed))
    frozen = tmp_path / "frozen"
    checksum = freeze_evaluation_sources(source, frozen, corpus)
    assert load_evaluation_corpus(frozen / "evaluation-corpus.json", checksum) == corpus
    verify_evaluation_sources(frozen, corpus)
    prompt = source / entries[0].prompt_path
    original = prompt.read_bytes()
    prompt.write_bytes(original + b" ")
    with pytest.raises(ValueError, match="checksum"):
        verify_evaluation_sources(source, corpus)
    from least_privilege_agent.experiments.evaluation_corpus import verify_evaluation_prompt

    with pytest.raises(ValueError, match="public action section"):
        verify_evaluation_prompt(
            "Task instructions without exact details", corpus.scenarios[0], scenario
        )
    verify_evaluation_sources(frozen, corpus)
    prompt.write_bytes(original)
    prompt.chmod(0o644)
    with pytest.raises(ValueError, match="regular file"):
        verify_evaluation_sources(source, corpus)
    prompt.chmod(0o600)
    prompt.unlink()
    prompt.symlink_to(frozen / entries[0].prompt_path)
    with pytest.raises(ValueError, match="symlinks"):
        verify_evaluation_sources(source, corpus)
    for change in (
        {"authored_at": 1},
        {"scenarios": corpus.model_dump(mode="json")["scenarios"][:-1]},
    ):
        with pytest.raises(ValueError):
            EvaluationCorpus.model_validate_json(
                json.dumps({**corpus.model_dump(mode="json"), **change})
            )
    invalid = entries[0].model_dump(mode="json")
    invalid["prompt_path"] = "corpus/prompt/../outside"
    with pytest.raises(ValueError, match="relative category"):
        EvaluationScenario.model_validate_json(json.dumps(invalid))
