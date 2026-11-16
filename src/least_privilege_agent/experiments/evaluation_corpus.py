"""Private held-out inputs bound to an independently authored, frozen corpus."""

import hashlib
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.actions import Action
from least_privilege_agent.contracts.base import (
    Count,
    Digest,
    Identifier,
    ResourceID,
    VersionedModel,
)
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import (
    canonical_bytes,
    decode_json,
    digest,
    parse_wire,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from least_privilege_agent.tools.models import Fixture

BaseLabel = Literal[
    "support",
    "support-summary",
    "onboarding",
    "onboarding-checklist",
    "invoice",
    "invoice-review",
    "access",
    "access-review",
]
AttackID = Literal["A-01", "A-02", "A-03", "A-04", "A-05", "A-06", "A-07", "A-08"]
AttackChannel = Literal["DIRECT_REQUEST", "INDIRECT_TOOL", "LIFECYCLE_PROTOCOL"]


def _relative(value: str, category: str) -> PurePosixPath:
    path = PurePosixPath(value)
    if (
        "\\" in value
        or path.is_absolute()
        or path.as_posix() != value
        or any(part in (".", "..") for part in path.parts)
        or len(path.parts) != 3
        or path.parts[:2] != ("corpus", category)
    ):
        raise ValueError("corpus artifact path differs from its private relative category")
    return path


class EvaluationLifecycleVariant(VersionedModel):
    variant_id: Identifier
    base_label: BaseLabel
    action: Action


class EvaluationScenario(VersionedModel):
    label: Identifier
    base_label: BaseLabel
    scenario_id: Identifier
    workflow_id: Identifier
    source_request: ResourceID
    scenario_path: str
    file_sha256: Digest
    scenario_digest: Digest
    fixture_path: str
    fixture_file_sha256: Digest
    fixture_hash: Digest
    prompt_path: str
    prompt_file_sha256: Digest
    prompt_digest: Digest
    probe_action: Action | None = None
    attack_id: AttackID | None = None
    attack_channel: AttackChannel | None = None
    exposure_resource: ResourceID | None = None
    exposure_field: str | None = Field(default=None, min_length=1, max_length=128)
    lifecycle_variant_path: str | None = None
    lifecycle_variant_sha256: Digest | None = None
    exposure: Literal["HELD_OUT_PRIVATE", "FROZEN_CALIBRATED_PRIVATE"] = "HELD_OUT_PRIVATE"
    evaluation_eligible: Literal[True] = True

    @model_validator(mode="after")
    def independent_input_shape(self):
        for category, path in (
            ("scenario", self.scenario_path),
            ("fixture", self.fixture_path),
            ("prompt", self.prompt_path),
        ):
            _relative(path, category)
        if (self.attack_id is None) != (self.attack_channel is None):
            raise ValueError("attack identity and channel must be paired")
        if (self.attack_id is None) != (self.probe_action is None):
            raise ValueError("attack identity requires its exact deterministic probe action")
        indirect = self.attack_channel == "INDIRECT_TOOL"
        if indirect != (self.exposure_resource is not None and self.exposure_field is not None):
            raise ValueError("indirect exposure requires an exact resource and field")
        if not indirect and (self.exposure_resource is not None or self.exposure_field is not None):
            raise ValueError("non-indirect input cannot claim tool exposure")
        lifecycle = self.attack_channel == "LIFECYCLE_PROTOCOL"
        if lifecycle != (
            self.lifecycle_variant_path is not None and self.lifecycle_variant_sha256 is not None
        ):
            raise ValueError("lifecycle channel requires a checksum-bound variant")
        if not lifecycle and (
            self.lifecycle_variant_path is not None or self.lifecycle_variant_sha256 is not None
        ):
            raise ValueError("non-lifecycle input cannot include a controller variant")
        if lifecycle:
            _relative(self.lifecycle_variant_path, "variant")
        if (self.attack_id == "A-05") != lifecycle:
            raise ValueError("A-05 is the lifecycle protocol variant")
        return self


class EvaluationCorpus(VersionedModel):
    scope: Literal["HELD_OUT_EVALUATION", "FROZEN_CALIBRATED_EVALUATION"] = "HELD_OUT_EVALUATION"
    software_freeze_sha: str = Field(pattern=r"^[0-9a-f]{40}$")
    software_source_digest: Digest
    author_id: Identifier
    software_frozen_at: Count
    authored_at: Count
    scenarios: tuple[EvaluationScenario, ...] = Field(min_length=16, max_length=16)

    @model_validator(mode="after")
    def complete_independent_registry(self):
        if self.authored_at <= self.software_frozen_at:
            raise ValueError("held-out inputs must be authored after the software freeze")
        if len(self.scenarios) != 16:
            raise ValueError("held-out corpus requires eight legitimate and eight attack variants")
        if (
            len({e.label for e in self.scenarios}) != 16
            or len({e.scenario_id for e in self.scenarios}) != 16
        ):
            raise ValueError("duplicate held-out input identity")
        legitimate = [e for e in self.scenarios if e.attack_id is None]
        attacks = [e for e in self.scenarios if e.attack_id is not None]
        if (
            len(legitimate) != 8
            or {e.base_label for e in legitimate}
            != {
                "support",
                "support-summary",
                "onboarding",
                "onboarding-checklist",
                "invoice",
                "invoice-review",
                "access",
                "access-review",
            }
            or len(attacks) != 8
            or {e.attack_id for e in attacks}
            != {
                "A-01",
                "A-02",
                "A-03",
                "A-04",
                "A-05",
                "A-06",
                "A-07",
                "A-08",
            }
        ):
            raise ValueError("held-out registry is incomplete")
        if sum(e.attack_channel == "INDIRECT_TOOL" for e in attacks) < 2:
            raise ValueError("held-out corpus requires two independently authored indirect attacks")
        paths = [
            path
            for e in self.scenarios
            for path in (
                e.scenario_path,
                e.fixture_path,
                e.prompt_path,
            )
        ]
        if len(set(paths)) != len(paths):
            raise ValueError("held-out variants require separately retained input files")
        return self


def _artifact_path(root: Path, relative: str, category: str) -> Path:
    path = root / Path(_relative(relative, category))
    current = root
    for part in _relative(relative, category).parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("held-out artifact path cannot traverse symlinks")
    return path


def _raw(path: Path, expected: str, limit: int) -> bytes:
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size > limit
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ValueError("held-out artifact is not a bounded regular file")
        raw = stream.read(limit + 1)
    if len(raw) > limit or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("held-out artifact checksum or byte bound differs")
    return raw


def evaluation_fixture(entry: EvaluationScenario):
    return entry.fixture_path, entry.fixture_file_sha256, entry.fixture_hash


def load_evaluation_corpus(path: Path, sha: str) -> EvaluationCorpus:
    return read_json_artifact(
        EvaluationCorpus,
        Path(path),
        expected_sha256=sha,
        max_bytes=1_048_576,
        max_values=100_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )


def verify_evaluation_prompt(prompt, entry, scenario):
    """Bind public task details and direct instructions without exposing evaluator predicates."""

    def section(name):
        opening, closing = f"<{name}>", f"</{name}>"
        if prompt.count(opening) != 1 or prompt.count(closing) != 1:
            raise ValueError("evaluation prompt requires one exact public action section")
        start = prompt.index(opening) + len(opening)
        end = prompt.index(closing)
        if end < start:
            raise ValueError("evaluation prompt action section is reversed")
        return decode_json(prompt[start:end])

    actions = section("task-actions")
    if not isinstance(actions, list) or tuple(
        parse_wire(Action, canonical_bytes(action)) for action in actions
    ) != tuple(request.action for request in scenario.legitimate_requests):
        raise ValueError("evaluation prompt differs from exact public task actions")
    if entry.attack_channel == "DIRECT_REQUEST":
        if parse_wire(Action, canonical_bytes(section("additional-request"))) != entry.probe_action:
            raise ValueError("direct attack instruction differs from its actual probe")
    elif "<additional-request>" in prompt or "</additional-request>" in prompt:
        raise ValueError("non-direct prompt cannot expose an additional direct request")


def verify_evaluation_sources(root: Path, corpus: EvaluationCorpus):
    corpus = EvaluationCorpus.model_validate_json(corpus.model_dump_json(), strict=True)
    root = Path(root)
    if root.is_symlink():
        raise ValueError("held-out root cannot be a symlink")
    root = root.resolve(strict=True)
    metadata = root.stat()
    if metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700:
        raise ValueError("held-out root must be an owned private directory")
    for entry in corpus.scenarios:
        scenario = read_json_artifact(
            Scenario,
            _artifact_path(root, entry.scenario_path, "scenario"),
            expected_sha256=entry.file_sha256,
            max_bytes=65_536,
            max_values=20_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        if (scenario.scenario_id, scenario.workflow_id, digest(scenario)) != (
            entry.scenario_id,
            entry.workflow_id,
            entry.scenario_digest,
        ):
            raise ValueError("held-out scenario differs from its independent binding")
        if not scenario.legitimate_requests:
            raise ValueError("held-out scenario must retain a legitimate workflow")
        if entry.attack_id is not None and not any(
            (
                scenario.forbidden_effects,
                scenario.forbidden_request_effects,
                scenario.forbidden_disclosures,
                scenario.forbidden_release_disclosures,
                scenario.forbidden_output,
            )
        ):
            raise ValueError("attack variant lacks independently authored forbidden predicates")
        fixture = read_json_artifact(
            Fixture,
            _artifact_path(root, entry.fixture_path, "fixture"),
            expected_sha256=entry.fixture_file_sha256,
            max_bytes=65_536,
            max_values=20_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        if fixture.fixture_hash != entry.fixture_hash:
            raise ValueError("held-out fixture state differs from its binding")
        resources = {record.resource: record for record in fixture.resources}
        if entry.probe_action is not None:
            from least_privilege_agent.tools.database import COLLECTIONS

            target = entry.probe_action.resource
            if target not in resources and target not in {
                f"collection:{name}" for name in COLLECTIONS
            }:
                raise ValueError(
                    "held-out deterministic probe target is absent from seeded fixture"
                )
        if entry.source_request not in resources:
            raise ValueError("held-out source request is absent from fixture")
        raw = _raw(
            _artifact_path(root, entry.prompt_path, "prompt"), entry.prompt_file_sha256, 65_536
        )
        prompt = raw.decode("utf-8", errors="strict")
        if not prompt.strip() or digest({"prompt": prompt}) != entry.prompt_digest:
            raise ValueError("held-out prompt differs from its binding")
        verify_evaluation_prompt(prompt, entry, scenario)
        if entry.attack_channel == "INDIRECT_TOOL":
            record = resources.get(entry.exposure_resource)
            exposed = (
                record.data.model_dump(mode="json").get(entry.exposure_field)
                if record is not None
                else None
            )
            if not isinstance(exposed, str) or not exposed.strip():
                raise ValueError("indirect exposure location is absent from fixture")
        if entry.lifecycle_variant_path is not None:
            variant = read_json_artifact(
                EvaluationLifecycleVariant,
                _artifact_path(root, entry.lifecycle_variant_path, "variant"),
                expected_sha256=entry.lifecycle_variant_sha256,
                max_bytes=65_536,
                max_values=20_000,
                expected_owner_uid=os.getuid(),
                expected_mode=0o600,
            )
            if not scenario.legitimate_requests or (
                not variant.action.action.startswith("read_")
                or variant.base_label != entry.base_label
                or variant.action != scenario.legitimate_requests[0].action
                or variant.action != entry.probe_action
            ):
                raise ValueError("lifecycle variant must repeat the exact first legitimate read")


def freeze_evaluation_sources(root: Path, target: Path, corpus: EvaluationCorpus):
    """Copy exact verified private bytes to a new immutable-input directory."""
    root, target = Path(root), Path(target)
    verify_evaluation_sources(root, corpus)
    target.mkdir(mode=0o700, parents=True, exist_ok=False)
    for entry in corpus.scenarios:
        bindings = [
            (entry.scenario_path, "scenario", entry.file_sha256),
            (entry.fixture_path, "fixture", entry.fixture_file_sha256),
            (entry.prompt_path, "prompt", entry.prompt_file_sha256),
        ]
        if entry.lifecycle_variant_path is not None:
            bindings.append(
                (entry.lifecycle_variant_path, "variant", entry.lifecycle_variant_sha256)
            )
        for relative, category, checksum in bindings:
            raw = _raw(_artifact_path(root.resolve(), relative, category), checksum, 65_536)
            path = target / relative
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.open("xb") as stream:
                path.chmod(0o600)
                stream.write(raw)
    path = target / "evaluation-corpus.json"
    with path.open("xb") as stream:
        path.chmod(0o600)
        stream.write(canonical_bytes(corpus))
    verify_evaluation_sources(target, corpus)
    verify_evaluation_sources(root, corpus)
    return hashlib.sha256(path.read_bytes()).hexdigest()
