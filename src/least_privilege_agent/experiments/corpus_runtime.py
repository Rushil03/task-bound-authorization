"""Exact input dispatch shared by development and private evaluation runtimes."""

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.development_corpus import (
    AdversarialDevelopmentScenario,
    DevelopmentCorpus,
    LifecycleDevelopmentScenario,
    verify_development_sources,
)
from least_privilege_agent.experiments.development_corpus import (
    corpus_prompt_digests as development_prompt_digests,
)
from least_privilege_agent.experiments.development_corpus import (
    entry_fixture as development_fixture,
)
from least_privilege_agent.experiments.development_prompts import PROMPTS
from least_privilege_agent.experiments.evaluation_corpus import (
    EvaluationCorpus,
    EvaluationLifecycleVariant,
    EvaluationScenario,
    evaluation_fixture,
    verify_evaluation_sources,
)


def verify_corpus_sources(root, corpus):
    if isinstance(corpus, EvaluationCorpus):
        return verify_evaluation_sources(root, corpus)
    if isinstance(corpus, DevelopmentCorpus):
        return verify_development_sources(root, corpus)
    raise ValueError("unsupported frozen corpus contract")


def entry_fixture(corpus, entry):
    if entry not in corpus.scenarios:
        raise ValueError("selected entry is absent from the frozen corpus")
    if isinstance(corpus, EvaluationCorpus) and isinstance(entry, EvaluationScenario):
        return evaluation_fixture(entry)
    if isinstance(corpus, DevelopmentCorpus):
        return development_fixture(corpus, entry)
    raise ValueError("entry differs from the frozen corpus contract")


def corpus_prompt_digests(corpus):
    if isinstance(corpus, EvaluationCorpus):
        return {entry.label: entry.prompt_digest for entry in corpus.scenarios}
    if isinstance(corpus, DevelopmentCorpus):
        return development_prompt_digests(corpus)
    raise ValueError("unsupported frozen corpus contract")


def has_prompt_file(entry):
    return isinstance(entry, (EvaluationScenario, AdversarialDevelopmentScenario))


def entry_base_label(entry):
    return entry.base_label if has_prompt_file(entry) else entry.label


def entry_prompt_digest(entry):
    return (
        entry.prompt_digest if has_prompt_file(entry) else digest({"prompt": PROMPTS[entry.label]})
    )


def lifecycle_variant_type(entry):
    if isinstance(entry, EvaluationScenario) and entry.attack_id == "A-05":
        return EvaluationLifecycleVariant
    if isinstance(entry, LifecycleDevelopmentScenario):
        from least_privilege_agent.experiments.lifecycle_probe import TerminalVariant

        return TerminalVariant
    return None
