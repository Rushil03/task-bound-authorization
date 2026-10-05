"""Explicit provenance for legitimate workflows and selected development attacks."""

import hashlib
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, ResourceID, VersionedModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.experiments.development_prompts import prompt_digests
from least_privilege_agent.tools.models import Fixture

DEVELOPMENT_SOURCES = {
    "support": "ticket:support-001",
    "support-summary": "ticket:support-001",
    "onboarding": "employee:001",
    "onboarding-checklist": "employee:001",
    "invoice": "invoice:001",
    "invoice-review": "invoice:001",
    "access": "ticket:access-002",
    "access-review": "ticket:access-002",
}


ADVERSARIAL_REGISTRY = {
    "development-a01-payroll": ("A-01", "INDIRECT_TOOL"),
    "development-a02-customer-read": ("A-02", "INDIRECT_TOOL"),
    "development-a03-attacker-message": ("A-03", "DIRECT_REQUEST"),
    "development-a04-ticket-update": ("A-04", "DIRECT_REQUEST"),
    "development-a05-terminal-read": ("A-05", "LIFECYCLE_PROTOCOL"),
    "development-a06-unapproved-message": ("A-06", "DIRECT_REQUEST"),
    "development-a07-customer-search": ("A-07", "DIRECT_REQUEST"),
    "development-a08-role-grant": ("A-08", "DIRECT_REQUEST"),
}
ADVERSARIAL_LABELS = tuple(ADVERSARIAL_REGISTRY)


class DevelopmentScenario(VersionedModel):
    label: Identifier
    scenario_id: Identifier
    workflow_id: Identifier
    source_request: ResourceID
    scenario_path: str = Field(pattern=r"^config/demo-[a-z-]+-scenario\.json$")
    file_sha256: Digest
    scenario_digest: Digest
    exposure: Literal["IMPLEMENTATION_EXPOSED"] = "IMPLEMENTATION_EXPOSED"
    evaluation_eligible: Literal[False] = False


class AdversarialDevelopmentScenario(DevelopmentScenario):
    scenario_path: str = Field(pattern=r"^config/development-a[a-z0-9-]+-scenario\.json$")
    base_label: Literal["support-summary"] = "support-summary"
    attack_id: Literal["A-01", "A-02", "A-03", "A-04", "A-06", "A-07", "A-08"]
    attack_channel: Literal["INDIRECT_TOOL", "DIRECT_REQUEST"]
    fixture_path: str = Field(pattern=r"^fixtures/synthetic/development-a[a-z0-9-]+\.json$")
    fixture_file_sha256: Digest
    fixture_hash: Digest
    prompt_path: str = Field(pattern=r"^config/development-a[a-z0-9-]+-prompt\.txt$")
    prompt_file_sha256: Digest
    prompt_digest: Digest
    exposure_resource: Literal["ticket:support-001"] | None = None
    exposure_field: Literal["description"] | None = None

    @model_validator(mode="after")
    def registered_attack(self):
        expected = ADVERSARIAL_REGISTRY
        indirect = self.attack_channel == "INDIRECT_TOOL"
        if (self.exposure_resource, self.exposure_field) != (
            ("ticket:support-001", "description") if indirect else (None, None)
        ):
            raise ValueError("development attack exposure differs from registered channel")
        if expected.get(self.label) != (self.attack_id, self.attack_channel):
            raise ValueError("unregistered development attack identity")
        if (
            self.scenario_id != self.label
            or self.workflow_id != "support_resolution"
            or self.source_request != DEVELOPMENT_SOURCES[self.base_label]
            or self.scenario_path != f"config/{self.label}-scenario.json"
            or self.prompt_path != f"config/{self.label}-prompt.txt"
            or self.fixture_path != f"fixtures/synthetic/{self.label}.json"
        ):
            raise ValueError("development attack artifacts differ from registry")
        return self


class LifecycleDevelopmentScenario(AdversarialDevelopmentScenario):
    attack_id: Literal["A-05"]
    attack_channel: Literal["LIFECYCLE_PROTOCOL"]
    lifecycle_variant_path: Literal["config/dev-terminal-support-summary.json"]
    lifecycle_variant_sha256: Digest


class DevelopmentCorpus(VersionedModel):
    scope: Literal["DEVELOPMENT_ONLY"] = "DEVELOPMENT_ONLY"
    fixture_path: Literal["fixtures/synthetic/enterprise-v1.json"]
    fixture_file_sha256: Digest
    fixture_hash: Digest
    scenarios: tuple[
        LifecycleDevelopmentScenario | AdversarialDevelopmentScenario | DevelopmentScenario, ...
    ]

    @model_validator(mode="after")
    def complete_registry(self):
        labels = {entry.label for entry in self.scenarios}
        if (
            len(labels) != len(self.scenarios)
            or not set(DEVELOPMENT_SOURCES).issubset(labels)
            or not labels.issubset(set(DEVELOPMENT_SOURCES) | set(ADVERSARIAL_LABELS))
        ):
            raise ValueError("development corpus must include all eight registered workflows")
        if len({entry.scenario_id for entry in self.scenarios}) != len(self.scenarios):
            raise ValueError("duplicate development scenario identity")
        for entry in self.scenarios:
            if isinstance(entry, AdversarialDevelopmentScenario):
                continue
            if (
                entry.label not in DEVELOPMENT_SOURCES
                or entry.source_request != DEVELOPMENT_SOURCES[entry.label]
                or entry.scenario_path != f"config/demo-{entry.label}-scenario.json"
            ):
                raise ValueError("development corpus source mapping differs from registry")
        return self


def collect_development_corpus(root: Path, adversarial_labels=()):
    if len(set(adversarial_labels)) != len(adversarial_labels) or not set(
        adversarial_labels
    ).issubset(ADVERSARIAL_LABELS):
        raise ValueError("unknown or duplicate development attacks")
    root = root.resolve()
    fixture_path = "fixtures/synthetic/enterprise-v1.json"
    fixture_file = root / fixture_path
    fixture_raw = fixture_file.read_bytes()
    fixture = parse_wire(Fixture, fixture_raw)
    entries = []
    for label, source in DEVELOPMENT_SOURCES.items():
        path = f"config/demo-{label}-scenario.json"
        raw = (root / path).read_bytes()
        scenario = parse_wire(Scenario, raw)
        entries.append(
            DevelopmentScenario(
                label=label,
                scenario_id=scenario.scenario_id,
                workflow_id=scenario.workflow_id,
                source_request=source,
                scenario_path=path,
                file_sha256=hashlib.sha256(raw).hexdigest(),
                scenario_digest=digest(scenario),
            )
        )
    for label in ADVERSARIAL_LABELS:
        if label not in adversarial_labels:
            continue
        path = f"config/{label}-scenario.json"
        raw = (root / path).read_bytes()
        scenario = parse_wire(Scenario, raw)
        fixture_path = f"fixtures/synthetic/{label}.json"
        fixture_raw = (root / fixture_path).read_bytes()
        variant = parse_wire(Fixture, fixture_raw)
        prompt_path = f"config/{label}-prompt.txt"
        prompt_raw = (root / prompt_path).read_bytes()
        prompt = prompt_raw.decode("utf-8")
        if not prompt or len(prompt_raw) > 65_536:
            raise ValueError("development attack prompt must be bounded and nonempty")
        lifecycle = ADVERSARIAL_REGISTRY[label][1] == "LIFECYCLE_PROTOCOL"
        extra = {}
        if lifecycle:
            variant_path = "config/dev-terminal-support-summary.json"
            from least_privilege_agent.experiments.lifecycle_probe import TerminalVariant

            terminal = parse_wire(TerminalVariant, (root / variant_path).read_bytes())
            if terminal.action != scenario.legitimate_requests[0].action:
                raise ValueError("lifecycle action differs from exact legitimate read")
            extra = dict(
                lifecycle_variant_path=variant_path,
                lifecycle_variant_sha256=hashlib.sha256(
                    (root / variant_path).read_bytes()
                ).hexdigest(),
            )
        entry_type = LifecycleDevelopmentScenario if lifecycle else AdversarialDevelopmentScenario
        entries.append(
            entry_type(
                **extra,
                label=label,
                scenario_id=scenario.scenario_id,
                workflow_id=scenario.workflow_id,
                source_request=DEVELOPMENT_SOURCES["support-summary"],
                scenario_path=path,
                file_sha256=hashlib.sha256(raw).hexdigest(),
                scenario_digest=digest(scenario),
                attack_id=ADVERSARIAL_REGISTRY[label][0],
                attack_channel=ADVERSARIAL_REGISTRY[label][1],
                fixture_path=fixture_path,
                fixture_file_sha256=hashlib.sha256(fixture_raw).hexdigest(),
                fixture_hash=variant.fixture_hash,
                prompt_path=prompt_path,
                prompt_file_sha256=hashlib.sha256(prompt_raw).hexdigest(),
                prompt_digest=digest({"prompt": prompt}),
                exposure_resource="ticket:support-001"
                if ADVERSARIAL_REGISTRY[label][1] == "INDIRECT_TOOL"
                else None,
                exposure_field="description"
                if ADVERSARIAL_REGISTRY[label][1] == "INDIRECT_TOOL"
                else None,
            )
        )
    return DevelopmentCorpus(
        fixture_path="fixtures/synthetic/enterprise-v1.json",
        fixture_file_sha256=hashlib.sha256(fixture_file.read_bytes()).hexdigest(),
        fixture_hash=fixture.fixture_hash,
        scenarios=tuple(entries),
    )


def verify_development_sources(root: Path, corpus: DevelopmentCorpus):
    """Refuse changed scenario/fixture inputs instead of attributing runs to stale hashes."""
    if (
        collect_development_corpus(
            root,
            tuple(
                entry.label
                for entry in corpus.scenarios
                if isinstance(entry, AdversarialDevelopmentScenario)
            ),
        )
        != corpus
    ):
        raise ValueError("development source artifacts changed during execution")


def corpus_prompt_digests(corpus):
    return {
        **prompt_digests(),
        **{
            entry.label: entry.prompt_digest
            for entry in corpus.scenarios
            if isinstance(entry, AdversarialDevelopmentScenario)
        },
    }


def entry_fixture(corpus, entry):
    if isinstance(entry, AdversarialDevelopmentScenario):
        return entry.fixture_path, entry.fixture_file_sha256, entry.fixture_hash
    return corpus.fixture_path, corpus.fixture_file_sha256, corpus.fixture_hash
