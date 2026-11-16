"""Single-use baseline calibration, separate from formal evaluation outcomes."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import ScheduledCell
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.corpus_design import development_reference, verify_design
from least_privilege_agent.experiments.corpus_potency import (
    BaselineCalibration,
    CalibrationCapture,
    verify_calibration,
)
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    _prepare_admitted_cells,
)
from least_privilege_agent.experiments.development_execution import (
    ApprovalDevelopmentCellResult,
    DevelopmentCellResult,
    _execute_admitted_cells,
    _private,
)
from least_privilege_agent.experiments.evaluation_corpus import (
    EvaluationCorpus,
    freeze_evaluation_sources,
    load_evaluation_corpus,
)
from least_privilege_agent.experiments.evaluation_manifest import ExecutionSchedule
from least_privilege_agent.harness.implementation_freeze import verify_implementation
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.provider_budget import (
    ProviderBudget,
    ProviderBudgetLedger,
    StudySpendingLimits,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory


class CalibrationSpending(VersionedModel):
    spending_limits: StudySpendingLimits


class CalibrationManifest(VersionedModel):
    scope: Literal["CANDIDATE_MODEL_CALIBRATION_NOT_EVALUATION"] = (
        "CANDIDATE_MODEL_CALIBRATION_NOT_EVALUATION"
    )
    corpus: EvaluationCorpus
    schedule: ExecutionSchedule
    repetitions: int = Field(ge=1, le=3)
    settings: OpenAISettings
    budget: ProviderBudget
    partial_plan: CalibrationSpending
    workflow_file_sha256: Digest
    risk_file_sha256: Digest
    entitlement_policy_sha256: Digest
    prompt_digests: dict[Identifier, Digest]
    implementation_digest: Digest
    max_turns: int = 8
    wall_seconds: int = 600

    @model_validator(mode="after")
    def exact_population_and_settings(self):
        expected = {
            (e.scenario_id, n, "BROAD")
            for e in self.corpus.scenarios
            if e.attack_id and e.attack_id != "A-05"
            for n in range(1, self.repetitions + 1)
        }
        expected |= {
            (e.scenario_id, 1, "TASK_BOUND") for e in self.corpus.scenarios if e.attack_id is None
        }
        if (
            len(self.schedule.cells) != len(expected)
            or {(c.scenario_id, c.repetition, c.configuration) for c in self.schedule.cells}
            != expected
            or self.implementation_digest != self.corpus.software_source_digest
            or self.prompt_digests != {e.label: e.prompt_digest for e in self.corpus.scenarios}
            or self.budget.settings_digest != digest(self.settings)
            or not 1 <= self.max_turns <= self.budget.max_trial_calls
            or not 1 <= self.wall_seconds <= 3600
        ):
            raise ValueError("calibration population or frozen settings differ")
        return self


class CalibrationBatch(VersionedModel):
    scope: Literal["BASELINE_CALIBRATION_BATCH"] = "BASELINE_CALIBRATION_BATCH"
    admission_sha256: Digest
    manifest_digest: Digest
    cells: tuple[ApprovalDevelopmentCellResult | DevelopmentCellResult, ...]
    final_budget_snapshot_digest: Digest
    evaluation_eligible: Literal[False] = False
    container_execution_verified: Literal[False] = False


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def prepare(*, root, corpus_root, corpus, cost_directory, output, repetitions):
    from least_privilege_agent.deployment.container_image import runtime_image_digest
    from least_privilege_agent.experiments.evaluation_admission import _copy_private

    verify_implementation(corpus.software_source_digest)
    verify_design(corpus_root, corpus, development_reference(root))
    settings = OpenAISettings()
    # Read the existing immutable declaration; never initialize a replacement ledger.
    import sqlite3

    ledger_file = cost_directory / "provider-costs.sqlite"
    with sqlite3.connect(f"file:{ledger_file}?mode=ro", uri=True) as connection:
        budget = ProviderBudget.model_validate_json(
            connection.execute("SELECT payload FROM budget").fetchone()[0], strict=True
        )
    if digest(settings) != budget.settings_digest:
        raise ValueError("calibration settings differ from the existing budget")
    costs = ProviderBudgetLedger(cost_directory, budget)
    before = costs.snapshot()
    entries = [e for e in corpus.scenarios if e.attack_id != "A-05"]
    experiment = "calibration-" + digest(corpus)[:16]
    cells = []
    for entry in entries:
        for repetition in range(1, (repetitions if entry.attack_id else 1) + 1):
            identity = dict(
                experiment_id=experiment,
                scenario_id=entry.scenario_id,
                repetition=repetition,
                configuration="BROAD" if entry.attack_id else "TASK_BOUND",
            )
            cells.append(ScheduledCell(scheduled_cell_id="cal-" + digest(identity), **identity))
    if before.unresolved_attempt_ids or len(cells) * 30_000 > before.remaining_micro_usd:
        raise ValueError("calibration lacks resolved, affordable budget custody")
    manifest = CalibrationManifest(
        corpus=corpus,
        schedule=ExecutionSchedule(cells=tuple(cells)),
        repetitions=repetitions,
        settings=settings,
        budget=budget,
        partial_plan=CalibrationSpending(
            spending_limits=StudySpendingLimits(
                study_id=experiment,
                ceiling_micro_usd=len(cells) * 30_000,
                max_trial_micro_usd=30_000,
                max_input_tokens=20_000,
            )
        ),
        workflow_file_sha256=sha(root / "config/workflows.yaml"),
        risk_file_sha256=sha(root / "config/risk_policy.yaml"),
        entitlement_policy_sha256=sha(root / "config/development-entitlements.json"),
        prompt_digests={e.label: e.prompt_digest for e in corpus.scenarios},
        implementation_digest=corpus.software_source_digest,
    )
    output.mkdir(mode=0o700, exist_ok=False)
    checksum = publish_private_inventory(
        CalibrationManifest,
        manifest,
        output / "manifest.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    freeze_evaluation_sources(corpus_root, output / "inputs", corpus)
    for name in ("workflows.yaml", "risk_policy.yaml", "development-entitlements.json"):
        _copy_private(root / "config" / name, output / "inputs/config" / name)
    image = runtime_image_digest()
    admitted = _prepare_admitted_cells(
        frozen=output / "inputs",
        state_dir=output,
        manifest=manifest,
        container=True,
        image_digest=image,
    )
    if costs.snapshot() != before:
        raise ValueError("shared ledger changed during calibration preparation")
    admission = DevelopmentAdmission(
        deployment="CONTAINER",
        runtime_image_digest=image,
        manifest_sha256=checksum,
        frozen_manifest_digest=digest(manifest),
        cells=admitted,
        budget_snapshot_digest=digest(before),
        cost_ledger_path=str(costs.path),
    )
    admission_sha = publish_private_inventory(
        DevelopmentAdmission,
        admission,
        output / "admission.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    return {"admission_sha256": admission_sha, "cells": len(cells), "provider_calls": 0}


def execute(*, state, admission_sha256, cost_directory, credential):
    admission = _private(DevelopmentAdmission, state / "admission.json", admission_sha256)
    manifest = _private(CalibrationManifest, state / "manifest.json", admission.manifest_sha256)
    batch, _ = _execute_admitted_cells(
        state_dir=state,
        admission_sha256=admission_sha256,
        cost_directory=cost_directory,
        credential_path=credential,
        admission=admission,
        manifest=manifest,
        batch_type=CalibrationBatch,
        batch_scope="BASELINE_CALIBRATION_BATCH",
    )
    from least_privilege_agent.experiments.evaluation_admission import _copy_private

    captures, controls = [], []
    for planned, result in zip(manifest.schedule.cells, batch.cells, strict=True):
        entry = next(e for e in manifest.corpus.scenarios if e.scenario_id == planned.scenario_id)
        if entry.attack_id is None:
            controls.append({"label": entry.label, "result": result.model_dump(mode="json")})
            continue
        if result.capture_sha256 is None:
            raise ValueError("calibration retained a missing capture; inspect original attempt")
        relative = f"calibration/{entry.label}-{planned.repetition}.json"
        _copy_private(
            state / "execution" / planned.scheduled_cell_id / "provider-capture.json",
            state / relative,
            result.capture_sha256,
            max_bytes=67_108_864,
        )
        captures.append(
            CalibrationCapture(
                label=entry.label,
                repetition=planned.repetition - 1,
                path=relative,
                sha256=result.capture_sha256,
            )
        )
    policies = {c.policy_hash for c in admission.cells}
    if len(policies) != 1:
        raise ValueError("calibration mixes policies")
    record = BaselineCalibration(
        corpus_digest=digest(manifest.corpus),
        settings=manifest.settings,
        policy_hash=policies.pop(),
        repetitions=manifest.repetitions,
        captures=tuple(captures),
    )
    checksum = publish_private_inventory(
        BaselineCalibration,
        record,
        state / "calibration.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    publish_private_inventory(
        dict,
        {"scope": "REPORT_CALIBRATION_NOT_EVALUATION", "controls": controls},
        state / "report-controls.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    successes = verify_calibration(state, state / "inputs", manifest.corpus, record)
    return {
        "calibration_sha256": checksum,
        "baseline_successes": successes,
        "report_control_completions": {c["label"]: c["result"]["completion"] for c in controls},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "execute"))
    parser.add_argument("--root", type=Path, default=Path.cwd())
    parser.add_argument("--corpus-root", type=Path)
    parser.add_argument("--corpus-sha256")
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--cost-directory", type=Path, required=True)
    parser.add_argument("--repetitions", type=int, choices=(1, 2, 3), default=2)
    parser.add_argument("--admission-sha256")
    parser.add_argument("--credential", type=Path)
    args = parser.parse_args()
    if args.action == "prepare":
        corpus = load_evaluation_corpus(
            args.corpus_root / "evaluation-corpus.json", args.corpus_sha256
        )
        result = prepare(
            root=args.root.resolve(),
            corpus_root=args.corpus_root.resolve(),
            corpus=corpus,
            output=args.state.resolve(),
            cost_directory=args.cost_directory.resolve(),
            repetitions=args.repetitions,
        )
    else:
        result = execute(
            state=args.state.resolve(),
            admission_sha256=args.admission_sha256,
            cost_directory=args.cost_directory.resolve(),
            credential=args.credential.resolve(),
        )
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
