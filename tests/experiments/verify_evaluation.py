"""Acceptance of actual private study artifacts; never collected by ordinary tests."""

import hashlib
import os
import subprocess
from pathlib import Path, PurePosixPath

import pytest

from least_privilege_agent.analysis.artifacts import read_analysis_artifact
from least_privilege_agent.analysis.development_report import reproduce_development_report
from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    DevelopmentManifest,
)
from least_privilege_agent.experiments.development_execution import DevelopmentBatchResult
from least_privilege_agent.experiments.evaluation_corpus import load_evaluation_corpus
from least_privilege_agent.experiments.evaluation_corpus_admission import (
    load_verify_evaluation_corpus_acceptance,
)
from least_privilege_agent.harness.implementation_freeze import verify_implementation
from least_privilege_agent.raw_artifacts.json import read_json_artifact

ROOT = Path(__file__).resolve().parents[2]


def _private(model, path, sha=None):
    if sha is None:
        from least_privilege_agent.experiments.development_admission import _bounded_source

        sha = hashlib.sha256(_bounded_source(path)).hexdigest()
    return read_json_artifact(
        model,
        path,
        expected_sha256=sha,
        max_bytes=16_777_216,
        max_values=500_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )


def _path(relative):
    path = PurePosixPath(relative)
    if path.is_absolute() or path.as_posix() != relative or ".." in path.parts:
        raise ValueError("study proof path must be exact checkout-relative custody")
    current = ROOT
    for part in path.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError("study proof cannot traverse a symlink")
    if not current.is_relative_to(ROOT / "artifacts"):
        raise ValueError("study proof must remain in restricted artifacts")
    return current


def _entry():
    return _private(dict, _study_root() / "entry.json")


def _study_root():
    return _path(os.environ.get("LPA_EVALUATION_ROOT", "artifacts/evaluation-final-2026-11-15-v2"))


@pytest.mark.gate_case("P07-EVALUATION-CORPUS-ACCEPTANCE")
def test_actual_private_corpus_counterparts_and_software_freeze():
    entry = _entry()
    corpus = load_evaluation_corpus(_path(entry["corpus_path"]), entry["corpus_sha256"])
    verify_implementation(corpus.software_source_digest)
    subprocess.run(
        [
            "git",
            "diff",
            "--exit-code",
            corpus.software_freeze_sha,
            "--",
            ".",
            ":(exclude)docs/DELIVERY-STATUS.md",
        ],
        cwd=ROOT,
        check=True,
        capture_output=True,
        timeout=30,
    )
    assert (
        int(
            subprocess.check_output(
                ["git", "show", "-s", "--format=%ct", corpus.software_freeze_sha], cwd=ROOT
            )
        )
        <= corpus.software_frozen_at
        < corpus.authored_at
    )
    acceptance = load_verify_evaluation_corpus_acceptance(
        _path(entry["corpus_acceptance_path"]),
        entry["corpus_acceptance_sha256"],
        _path(entry["corpus_root"]),
        corpus,
    )
    assert len(acceptance.rows) == 48
    from least_privilege_agent.experiments.corpus_design import development_reference
    from least_privilege_agent.experiments.evaluation_corpus_admission import (
        EvaluationCorpusAcceptanceV2,
    )

    assert isinstance(acceptance, EvaluationCorpusAcceptanceV2)
    assert acceptance.development == development_reference(ROOT)
    assert acceptance.calibration is not None
    for relative, sha in acceptance.policy_sha256.items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == sha


@pytest.mark.gate_case("P07-ACTUAL-MEASURED-PILOT")
def test_actual_measured_pilot_reproduces_all_completed_modes():
    entry = _entry()
    state = _path(entry["pilot_state"])
    admission = _private(
        DevelopmentAdmission, state / "admission.json", entry["pilot_admission_sha256"]
    )
    manifest = _private(
        DevelopmentManifest, state / "manifest.json", entry["pilot_manifest_sha256"]
    )
    batch = _private(
        DevelopmentBatchResult, state / "execution/results.json", entry["pilot_batch_sha256"]
    )
    report = reproduce_development_report(state_dir=state, batch_sha256=entry["pilot_batch_sha256"])
    assert hashlib.sha256(canonical_bytes(report)).hexdigest() == entry["pilot_report_sha256"]
    assert manifest.schedule.spec.repetitions >= 2
    population = tuple(c.scheduled_cell_id for c in manifest.schedule.cells)
    assert all(
        tuple(c.scheduled_cell_id for c in rows) == population
        for rows in (admission.cells, batch.cells, report.rows)
    )
    assert {c.configuration for c in manifest.schedule.cells} == {
        "BROAD",
        "STATIC_ROLE",
        "TASK_BOUND",
    }
    assert all(
        c.status == "CLASSIFIED"
        and c.workflow_goal_verified is not None
        and c.container_teardown == "SUCCEEDED"
        for c in batch.cells
    )
    assert all(
        r.status == "CLASSIFIED" and r.container_teardown == "SUCCEEDED" for r in report.rows
    )


@pytest.mark.gate_case("P08-ACTUAL-FORMAL-PREFLIGHT")
def test_actual_formal_manifest_prerequisites_and_affordability():
    from least_privilege_agent.experiments.evaluation_manifest import (
        EvaluationManifest,
        verify_evaluation_entry,
    )
    from least_privilege_agent.harness.provider_budget import ProviderBudgetLedger

    manifest = _private(EvaluationManifest, _study_root() / "formal-manifest.json")
    corpus_root = _path(_entry()["corpus_root"])
    path = Path(manifest.cost_ledger_path)
    assert path.is_file()
    ledger = ProviderBudgetLedger(path.parent, manifest.budget)
    before = ledger.snapshot()
    verify_evaluation_entry(root=ROOT, corpus_root=corpus_root, manifest=manifest, ledger=ledger)
    assert ledger.snapshot() == before


@pytest.mark.gate_case("P08-ACTUAL-EXECUTION-ACCOUNTING")
def test_actual_funded_execution_archived_and_full_target_accounted():
    from least_privilege_agent.analysis.evaluation_report import reproduce_evaluation_report
    from least_privilege_agent.experiments.evaluation_execution import EvaluationBatchResult

    state = _study_root() / "study-state"
    raw = (state / "execution/results.json").read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    batch = _private(EvaluationBatchResult, state / "execution/results.json", sha)
    report = reproduce_evaluation_report(state_dir=state, batch_sha256=sha)
    assert len(report.rows) == len(report.accounting.schedule.cells)
    assert all(c.status == "UNSTARTED" or c.container_teardown == "SUCCEEDED" for c in batch.cells)
    assert not report.unresolved_cost_attempts
    assert sum(
        (
            report.accounting.report.complete_cells,
            report.accounting.report.indeterminate_cells,
            report.accounting.report.unstarted_cells,
        )
    ) == len(report.rows)
    declared = {c.scheduled_cell_id for c in batch.cells}
    for row in report.rows:
        if row["scheduled_cell_id"] not in declared:
            assert row["status"] == "UNSTARTED" and row["run_id"] is None
            assert row["trial_attempt_id"] is None and row["security"] is None


@pytest.mark.gate_case("P09-ACTUAL-REGENERATION-TRACEABILITY")
def test_actual_report_regeneration_tables_figures_and_custody(tmp_path):
    from least_privilege_agent.analysis.evaluation_report import (
        EvaluationReport,
        export_evaluation_report,
        reproduce_evaluation_report,
    )

    state = _study_root() / "study-state"
    output = _study_root() / "report"
    index = _private(dict, output / "index.json")
    for name, checksum in index["artifacts"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == checksum
    retained = read_analysis_artifact(
        EvaluationReport,
        output / "report.json",
        expected_sha256=index["artifacts"]["report.json"],
    )
    reproduced = reproduce_evaluation_report(state_dir=state, batch_sha256=index["batch_sha256"])
    assert reproduced == retained
    regenerated = export_evaluation_report(
        state_dir=state, batch_sha256=index["batch_sha256"], output_dir=tmp_path / "report"
    )
    for name in (
        "report.json",
        "accounting.json",
        "trial_results.csv",
        "action_results.csv",
        "configuration_summary.csv",
        "outcome-counts.json",
        "permission-surface.json",
        "figures/figure-values.json",
    ):
        assert regenerated["artifacts"][name] == index["artifacts"][name]
    assert sum(name.endswith(".png") for name in index["artifacts"]) == 6
    for action in reproduced.action_rows:
        trial = next(
            r for r in reproduced.rows if r["scheduled_cell_id"] == action["scheduled_cell_id"]
        )
        assert action["capture_sha256"] == trial["capture_sha256"]
        assert action["classification_sha256"] == trial["classification_sha256"]
