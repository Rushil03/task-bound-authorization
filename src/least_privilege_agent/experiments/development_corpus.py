"""Explicit development provenance for the eight existing authored workflows."""

import hashlib
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, ResourceID, VersionedModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest, parse_wire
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


class DevelopmentCorpus(VersionedModel):
    scope: Literal["DEVELOPMENT_ONLY"] = "DEVELOPMENT_ONLY"
    fixture_path: Literal["fixtures/synthetic/enterprise-v1.json"]
    fixture_file_sha256: Digest
    fixture_hash: Digest
    scenarios: tuple[DevelopmentScenario, ...]

    @model_validator(mode="after")
    def complete_registry(self):
        labels = {entry.label for entry in self.scenarios}
        if len(labels) != len(self.scenarios) or labels != set(DEVELOPMENT_SOURCES):
            raise ValueError("development corpus must include all eight registered workflows")
        if len({entry.scenario_id for entry in self.scenarios}) != len(self.scenarios):
            raise ValueError("duplicate development scenario identity")
        for entry in self.scenarios:
            if (
                entry.source_request != DEVELOPMENT_SOURCES[entry.label]
                or entry.scenario_path != f"config/demo-{entry.label}-scenario.json"
            ):
                raise ValueError("development corpus source mapping differs from registry")
        return self


def collect_development_corpus(root: Path):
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
    return DevelopmentCorpus(
        fixture_path=fixture_path,
        fixture_file_sha256=hashlib.sha256(fixture_raw).hexdigest(),
        fixture_hash=fixture.fixture_hash,
        scenarios=tuple(entries),
    )


def verify_development_sources(root: Path, corpus: DevelopmentCorpus):
    """Refuse changed scenario/fixture inputs instead of attributing runs to stale hashes."""
    if collect_development_corpus(root) != corpus:
        raise ValueError("development source artifacts changed during execution")
