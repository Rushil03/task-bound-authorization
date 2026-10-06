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
        assert entry_prompt_digest(evaluation) == entry_prompt_digest(exposed)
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
    frozen = tmp_path / "frozen"
    checksum = freeze_evaluation_sources(source, frozen, corpus)
    assert load_evaluation_corpus(frozen / "evaluation-corpus.json", checksum) == corpus
    verify_evaluation_sources(frozen, corpus)
    prompt = source / entries[0].prompt_path
    original = prompt.read_bytes()
    prompt.write_bytes(original + b" ")
    with pytest.raises(ValueError, match="checksum"):
        verify_evaluation_sources(source, corpus)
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
