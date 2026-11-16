"""Formal study declarations and provider-free, fail-closed entry verification."""

import hashlib
import os
import subprocess
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.analysis.development_report import DeveloperReport
from least_privilege_agent.contracts.base import Count, Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import ScheduledCell
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    DevelopmentManifest,
    _bounded_source,
)
from least_privilege_agent.experiments.development_execution import DevelopmentBatchResult
from least_privilege_agent.experiments.evaluation_corpus import (
    EvaluationCorpus,
    verify_evaluation_sources,
)
from least_privilege_agent.experiments.partial_schedule import (
    PartialSchedulePlan,
    RequestBoundedSchedulePlan,
    verify_partial_schedule,
)
from least_privilege_agent.experiments.schedule import MAX_SCHEDULE_CELLS, EvaluationSchedule
from least_privilege_agent.harness.implementation_freeze import verify_implementation
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.provider_budget import (
    BudgetSnapshot,
    ProviderBudget,
    ProviderBudgetLedger,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


def _relative_path(value):
    path = PurePosixPath(value)
    if (
        not value
        or "\\" in value
        or path.is_absolute()
        or path.as_posix() != value
        or ".." in path.parts
    ):
        raise ValueError("prerequisite must use an exact checkout-relative path")
    return path


class AcceptedGate(VersionedModel):
    phase: Literal["P06", "P07", "P09"]
    stage: Literal["full", "analysis-offline"]
    proof_root: str
    gate_path: str
    gate_sha256: Digest
    reviewer_id: Identifier
    reviewed_source_commit: str = Field(pattern=r"^[0-9a-f]{40}$")

    @model_validator(mode="after")
    def exact_prerequisite(self):
        _relative_path(self.proof_root)
        _relative_path(self.gate_path)
        if self.proof_root != "." and not self.proof_root.startswith("artifacts/"):
            raise ValueError("independent proof checkout must be retained under artifacts")
        if self.stage != ("analysis-offline" if self.phase == "P09" else "full"):
            raise ValueError("formal entry requires complete prerequisite stages")
        return self


class FrozenAnalysisPlan(VersionedModel):
    primary_comparison: Literal["TASK_BOUND_MINUS_STATIC_ROLE"] = "TASK_BOUND_MINUS_STATIC_ROLE"
    secondary_comparison: Literal["TASK_BOUND_MINUS_BROAD"] = "TASK_BOUND_MINUS_BROAD"
    weighting: Literal["EQUAL_SCENARIO"] = "EQUAL_SCENARIO"
    confidence_basis_points: Literal[9500] = 9500

    @property
    def confidence(self):
        return self.confidence_basis_points / 10_000

    resampling_seed: Count
    resampling_count: int = Field(ge=1000, le=100_000)
    inference: Literal["EXPLORATORY_SYNTHETIC"] = "EXPLORATORY_SYNTHETIC"


class ExecutionSchedule(VersionedModel):
    """A funded partition; its parent manifest preserves the complete target."""

    cells: tuple[ScheduledCell, ...] = Field(min_length=3, max_length=MAX_SCHEDULE_CELLS)

    @model_validator(mode="after")
    def unique_cells(self):
        if len({c.scheduled_cell_id for c in self.cells}) != len(self.cells):
            raise ValueError("funded schedule duplicates a cell")
        return self


class EvaluationManifest(VersionedModel):
    scope: Literal["FORMAL_SYNTHETIC_EVALUATION"] = "FORMAL_SYNTHETIC_EVALUATION"
    evaluation_authorized: Literal[False] = False
    spending_integrator: Identifier
    corpus: EvaluationCorpus
    target_schedule_path: Literal["target-schedule.json"] = "target-schedule.json"
    target_schedule: EvaluationSchedule
    partial_plan: PartialSchedulePlan | RequestBoundedSchedulePlan
    schedule: ExecutionSchedule
    settings: OpenAISettings
    budget: ProviderBudget
    analysis: FrozenAnalysisPlan
    prerequisites: tuple[AcceptedGate, ...] = Field(min_length=3, max_length=3)
    cost_ledger_path: str
    pilot_admission_sha256: Digest
    pilot_manifest_sha256: Digest
    pilot_batch_sha256: Digest
    pilot_cost_snapshot_sha256: Digest
    measured_pilot_report_sha256: Digest
    corpus_acceptance_sha256: Digest
    workflow_file_sha256: Digest
    risk_file_sha256: Digest
    entitlement_policy_sha256: Digest
    prompt_digests: dict[Identifier, Digest]
    implementation_digest: Digest
    runtime_image_digest: Digest
    max_turns: int = Field(ge=1, le=12)
    wall_seconds: int = Field(ge=1, le=3600)

    @model_validator(mode="after")
    def exact_study(self):
        target = self.target_schedule
        selected = set(self.partial_plan.selected_cell_ids)
        expected = tuple(c for c in target.cells if c.scheduled_cell_id in selected)
        if (
            not Path(self.cost_ledger_path).is_absolute()
            or set(target.spec.scenario_ids) != {s.scenario_id for s in self.corpus.scenarios}
            or target.spec.repetitions < 10
            or self.partial_plan.target_schedule != target
            or self.partial_plan.budget != self.budget
            or self.partial_plan.max_whole_trial_attempts != 1
            or self.schedule.cells != expected
            or self.prompt_digests != {s.label: s.prompt_digest for s in self.corpus.scenarios}
            or self.implementation_digest != self.corpus.software_source_digest
            or (self.settings.provider, self.settings.model, digest(self.settings))
            != (self.budget.provider, self.budget.model, self.budget.settings_digest)
            or self.max_turns > self.budget.max_trial_calls
            or {(p.phase, p.stage) for p in self.prerequisites}
            != {("P06", "full"), ("P07", "full"), ("P09", "analysis-offline")}
        ):
            raise ValueError(
                "formal manifest differs from its full target, funded partition or freeze"
            )
        return self


def _checkout_path(root, relative):
    path = root
    for part in _relative_path(relative).parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("prerequisite path cannot traverse symlinks")
    return path


def verify_evaluation_prerequisites(root, manifest, *, corpus_root=None):
    """Verify real clean gate closures and their recursively retained artifacts."""
    from scripts.verify import compatible_evidence, dependency_manifest

    manifest = EvaluationManifest.model_validate_json(manifest.model_dump_json(), strict=True)
    root = Path(root).resolve(strict=True)
    closure = dependency_manifest(root)
    gates = {}
    for proof in manifest.prerequisites:
        proof_root = _checkout_path(root, proof.proof_root)
        path = _checkout_path(proof_root, proof.gate_path)
        gate = read_json_artifact(
            dict,
            path,
            expected_sha256=proof.gate_sha256,
            max_bytes=16_777_216,
            max_values=500_000,
        )
        if gate.get("source_commit") != proof.reviewed_source_commit:
            raise ValueError("prerequisite differs from the reviewed source commit")
        try:
            compatible_evidence(proof_root, gate, proof.phase, proof.stage, closure)
        except (KeyError, TypeError, AttributeError) as error:
            raise ValueError("malformed prerequisite gate evidence") from error
        gates[proof.phase] = gate
    # P07 acceptance must bind the exact live pilot and independently admitted corpus.
    gate = gates["P07"]
    retained = set(gate["artifacts"].values())
    if (
        not {
            manifest.measured_pilot_report_sha256,
            manifest.corpus_acceptance_sha256,
            manifest.pilot_admission_sha256,
            manifest.pilot_manifest_sha256,
            manifest.pilot_cost_snapshot_sha256,
            manifest.pilot_batch_sha256,
        }
        <= retained
    ):
        raise ValueError("P07 acceptance does not retain the selected pilot and corpus")
    p07 = next(p for p in manifest.prerequisites if p.phase == "P07")
    proof_root = _checkout_path(root, p07.proof_root)

    def retained_path(checksum):
        names = sorted(name for name, sha in gate["artifacts"].items() if sha == checksum)
        return _checkout_path(proof_root, names[0])

    def retained_model(model, checksum):
        return read_json_artifact(
            model,
            retained_path(checksum),
            expected_sha256=checksum,
            max_bytes=16_777_216,
            max_values=500_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )

    from least_privilege_agent.experiments.evaluation_corpus_admission import (
        load_verify_evaluation_corpus_acceptance,
        require_current_acceptance,
    )

    if corpus_root is None:
        raise ValueError("corpus acceptance requires exact private source inputs")
    acceptance = load_verify_evaluation_corpus_acceptance(
        retained_path(manifest.corpus_acceptance_sha256),
        manifest.corpus_acceptance_sha256,
        Path(corpus_root),
        manifest.corpus,
    )
    require_current_acceptance(acceptance, root, corpus_root, manifest.corpus, manifest.settings)
    if acceptance.policy_sha256 != {
        "config/workflows.yaml": manifest.workflow_file_sha256,
        "config/risk_policy.yaml": manifest.risk_file_sha256,
        "config/development-entitlements.json": manifest.entitlement_policy_sha256,
    }:
        raise ValueError("corpus counterparts used different frozen policy bytes")
    pilot = retained_model(DevelopmentAdmission, manifest.pilot_admission_sha256)
    pilot_manifest = retained_model(DevelopmentManifest, manifest.pilot_manifest_sha256)
    if (
        pilot.manifest_sha256 != manifest.pilot_manifest_sha256
        or pilot.frozen_manifest_digest != digest(pilot_manifest)
        or pilot.cost_ledger_path != manifest.cost_ledger_path
        or pilot_manifest.budget != manifest.budget
        or pilot_manifest.schedule.spec.repetitions < 2
    ):
        raise ValueError("formal budget ledger differs from the accepted measured pilot")
    snapshot = retained_model(BudgetSnapshot, manifest.pilot_cost_snapshot_sha256)
    batch = retained_model(DevelopmentBatchResult, manifest.pilot_batch_sha256)
    report = retained_model(DeveloperReport, manifest.measured_pilot_report_sha256)
    population = tuple(c.scheduled_cell_id for c in pilot_manifest.schedule.cells)
    if (
        snapshot.budget != manifest.budget
        or snapshot.unresolved_attempt_ids
        or batch.final_budget_snapshot_digest != digest(snapshot)
        or batch.admission_sha256 != manifest.pilot_admission_sha256
        or batch.manifest_digest != digest(pilot_manifest)
        or report.batch_sha256 != manifest.pilot_batch_sha256
        or report.admission_sha256 != manifest.pilot_admission_sha256
        or report.manifest_digest != digest(pilot_manifest)
        or any(
            tuple(c.scheduled_cell_id for c in rows) != population
            for rows in (pilot.cells, batch.cells, report.rows)
        )
    ):
        raise ValueError("accepted pilot report, batch or costs differ from its exact population")
    from least_privilege_agent.analysis.development_report import reproduce_development_report

    reproduced = reproduce_development_report(
        state_dir=retained_path(manifest.pilot_admission_sha256).parent,
        batch_sha256=manifest.pilot_batch_sha256,
    )
    if reproduced != report:
        raise ValueError("accepted pilot cannot be reproduced from its actual captured evidence")
    for planned, admitted, outcome, row in zip(
        pilot_manifest.schedule.cells,
        pilot.cells,
        batch.cells,
        report.rows,
        strict=True,
    ):
        if (
            len({admitted.run_id, outcome.run_id, row.run_id}) != 1
            or len({admitted.trial_attempt_id, outcome.trial_attempt_id, row.trial_attempt_id}) != 1
            or planned.configuration != admitted.configuration
            or row.configuration != planned.configuration
            or outcome.status != "CLASSIFIED"
            or outcome.workflow_goal_verified is None
            or row.recorded_goal_verified != outcome.workflow_goal_verified
            or outcome.container_teardown != "SUCCEEDED"
            or outcome.capture_sha256 is None
            or outcome.classification_sha256 is None
            or row.container_teardown != "SUCCEEDED"
            or row.status != outcome.status
        ):
            raise ValueError("accepted measured pilot has missing or mismatched trials")
    return snapshot


def verify_evaluation_entry(*, root, corpus_root, manifest, ledger):
    """No admission, reservation, provider call, or replacement ledger is created."""
    manifest = EvaluationManifest.model_validate_json(manifest.model_dump_json(), strict=True)
    root = Path(root).resolve(strict=True)
    verify_implementation(manifest.implementation_digest)
    frozen = manifest.corpus.software_freeze_sha
    commit_time = int(
        subprocess.check_output(
            ["git", "show", "-s", "--format=%ct", frozen],
            cwd=root,
            text=True,
        ).strip()
    )
    if manifest.corpus.software_frozen_at < commit_time:
        raise ValueError("declared software freeze predates its reviewed commit")
    changed = subprocess.run(
        ["git", "diff", "--quiet", frozen, "--", ".", ":(exclude)docs/DELIVERY-STATUS.md"],
        cwd=root,
        check=False,
        timeout=15,
    )
    untracked = subprocess.check_output(
        ["git", "ls-files", "--others", "--exclude-standard", "-z"],
        cwd=root,
    )
    if changed.returncode or untracked:
        raise ValueError("current source differs from the software freeze")
    verify_evaluation_sources(Path(corpus_root), manifest.corpus)
    corpus_root = Path(corpus_root).resolve(strict=True)
    from least_privilege_agent.experiments.evaluation_goal import validate_evaluation_goal_contract

    for entry in manifest.corpus.scenarios:
        scenario = read_json_artifact(
            Scenario,
            _checkout_path(corpus_root, entry.scenario_path),
            expected_sha256=entry.file_sha256,
            max_bytes=65_536,
            max_values=20_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        validate_evaluation_goal_contract(scenario)
    retained_target = read_json_artifact(
        EvaluationSchedule,
        _checkout_path(Path(corpus_root), manifest.target_schedule_path),
        expected_sha256=manifest.partial_plan.target_schedule_sha256,
        max_bytes=16_777_216,
        max_values=500_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if retained_target != manifest.target_schedule:
        raise ValueError("retained target schedule differs from the formal manifest")
    for name, checksum in (
        ("workflows.yaml", manifest.workflow_file_sha256),
        ("risk_policy.yaml", manifest.risk_file_sha256),
        ("development-entitlements.json", manifest.entitlement_policy_sha256),
    ):
        path = _checkout_path(root, "config/" + name)
        raw = _bounded_source(path)
        if not raw or hashlib.sha256(raw).hexdigest() != checksum:
            raise ValueError("formal policy input differs from its freeze")
    if (
        not isinstance(ledger, ProviderBudgetLedger)
        or ledger.budget != manifest.budget
        or str(ledger.path) != manifest.cost_ledger_path
    ):
        raise ValueError("formal entry requires the exact existing approved budget ledger")
    verify_partial_schedule(
        plan=manifest.partial_plan,
        schedule=manifest.target_schedule,
        schedule_sha256=manifest.partial_plan.target_schedule_sha256,
        ledger=ledger,
    )
    previous = verify_evaluation_prerequisites(root, manifest, corpus_root=corpus_root)
    current = ledger.snapshot()
    for field in ("reservations", "settlements", "upper_bounds"):
        present = {record.attempt_id: record for record in getattr(current, field)}
        if any(present.get(record.attempt_id) != record for record in getattr(previous, field)):
            raise ValueError("shared ledger lost or changed an accepted pilot cost record")
    from least_privilege_agent.deployment.container_image import runtime_image_digest

    if runtime_image_digest() != manifest.runtime_image_digest:
        raise ValueError("formal runtime image differs from its frozen identity")
