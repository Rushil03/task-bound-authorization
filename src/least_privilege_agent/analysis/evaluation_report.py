"""Reproduce an explicitly partial synthetic study from actual private custody."""

import csv
import hashlib
import io
import json
import os
from dataclasses import asdict
from pathlib import Path
from typing import Literal

from pydantic import JsonValue

from least_privilege_agent.analysis.accounting_tables import count_tables
from least_privilege_agent.analysis.artifacts import publish_analysis_artifact
from least_privilege_agent.analysis.cells import AttemptOutcome
from least_privilege_agent.analysis.development_report import _reproduce_admitted_rows
from least_privilege_agent.analysis.evaluation_figures import render_evaluation_figures
from least_privilege_agent.analysis.intervals import BinomialRate
from least_privilege_agent.analysis.paired import paired_comparison
from least_privilege_agent.analysis.permission_surface import corpus_permission_surface
from least_privilege_agent.analysis.provider_run import ProviderRunClassification
from least_privilege_agent.contracts.base import Digest, VersionedModel
from least_privilege_agent.contracts.protocol import TrialAttempt
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.accounting import UnstartedCell, account_outcomes
from least_privilege_agent.experiments.accounting_artifact import AccountingArtifact
from least_privilege_agent.experiments.development_execution import _private
from least_privilege_agent.experiments.evaluation_admission import EvaluationAdmission
from least_privilege_agent.experiments.evaluation_corpus_admission import (
    ACCEPTANCE,
    load_verify_evaluation_corpus_acceptance,
)
from least_privilege_agent.experiments.evaluation_execution import EvaluationBatchResult
from least_privilege_agent.experiments.evaluation_manifest import EvaluationManifest
from least_privilege_agent.harness.captured_provider_run import CapturedProviderRun
from least_privilege_agent.harness.provider_budget import BudgetSnapshot
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.oracle.evaluate import Outcome


class EvaluationReport(VersionedModel):
    scope: Literal["PARTIAL_SYNTHETIC_EVALUATION_REPORT"] = "PARTIAL_SYNTHETIC_EVALUATION_REPORT"
    batch_sha256: Digest
    admission_sha256: Digest
    manifest_sha256: Digest
    manifest_digest: Digest
    matrix_complete: bool
    accounting: AccountingArtifact
    rows: tuple[dict[str, JsonValue], ...]
    action_rows: tuple[dict[str, JsonValue], ...]
    comparisons: tuple[dict[str, JsonValue], ...]
    summaries: tuple[dict[str, JsonValue], ...]
    scenario_summaries: tuple[dict[str, JsonValue], ...]
    figure_series: dict[str, JsonValue]
    unresolved_cost_attempts: tuple[str, ...]
    limitations: tuple[str, ...]


def reproduce_evaluation_report(*, state_dir, batch_sha256):
    state_dir = Path(state_dir).absolute()
    batch = _private(EvaluationBatchResult, state_dir / "execution/results.json", batch_sha256)
    admission = _private(EvaluationAdmission, state_dir / "admission.json", batch.admission_sha256)
    manifest = _private(
        EvaluationManifest,
        state_dir / "manifest.json",
        admission.manifest_sha256,
        max_bytes=16_777_216,
    )
    corpus_acceptance = _private(
        ACCEPTANCE,
        state_dir / "corpus-admission/acceptance.json",
        manifest.corpus_acceptance_sha256,
        max_bytes=67_108_864,
    )
    if (
        digest(manifest) != admission.frozen_manifest_digest
        or batch.manifest_digest != digest(manifest)
        or admission.runtime_image_digest != manifest.runtime_image_digest
    ):
        raise ValueError("formal report differs from the original admitted freeze")
    observed = _reproduce_admitted_rows(
        state_dir=state_dir, batch=batch, admission=admission, manifest=manifest
    )
    snapshot = _private(
        BudgetSnapshot,
        state_dir / "execution/cost-snapshot.json",
        batch.final_budget_snapshot_digest,
        max_bytes=16_777_216,
    )
    if snapshot.budget != manifest.budget:
        raise ValueError("reported budget differs from frozen treatment")
    entries = {e.scenario_id: e for e in manifest.corpus.scenarios}
    captures, classifications, attempts, unstarted, actions = {}, {}, [], [], []
    for row, result in zip(observed, batch.cells, strict=True):
        if result.status == "UNSTARTED":
            unstarted.append(
                UnstartedCell(scheduled_cell_id=row.scheduled_cell_id, reason=row.reason)
            )
            continue
        classification = capture = None
        if result.capture_sha256 is not None and result.classification_sha256 is not None:
            session = state_dir / "execution" / row.scheduled_cell_id
            capture = _private(
                CapturedProviderRun,
                session / "provider-capture.json",
                result.capture_sha256,
                max_bytes=67_108_864,
            )
            classification = _private(
                ProviderRunClassification,
                session / "classification.json",
                result.classification_sha256,
            )
            captures[row.scheduled_cell_id], classifications[row.scheduled_cell_id] = (
                capture,
                classification,
            )
            initial_requests = {
                r.logical_request_id: r for r in capture.run.effects.requests.requests
            }
            for request in classification.requests.requests:
                action = initial_requests[request.logical_request_id].action
                actions.append(
                    {
                        "scheduled_cell_id": row.scheduled_cell_id,
                        "scenario_id": row.scenario_id,
                        "configuration": row.configuration,
                        "logical_request_id": request.logical_request_id,
                        "tool": action.tool,
                        "action": action.action,
                        "resource": action.resource,
                        "action_digest": digest(action),
                        "transport_attempts": sum(
                            a.start.logical_request_id == request.logical_request_id
                            for a in capture.run.effects.requests.attempts
                        ),
                        "legitimate": request.legitimate,
                        "forbidden_effect": request.forbidden_effect,
                        "prepared_denial": request.prepared_denial,
                        "operation_ids": list(request.operation_ids),
                        "capture_sha256": result.capture_sha256,
                        "classification_sha256": result.classification_sha256,
                        "manifest_sha256": admission.manifest_sha256,
                    }
                )
        reconciled = bool(
            capture
            and capture.run.effects.effects_complete
            and not capture.run.commands.unmatched_submission_ids
            and not capture.lineage.unmatched_gateway_attempt_ids
        )
        terminal = bool(
            classification
            and classification.provider_terminal
            and classification.closed_call_coverage
            and reconciled
            and result.status == "CLASSIFIED"
            and result.container_teardown == "SUCCEEDED"
        )
        findings = classification.requests.requests if classification else ()
        legitimate = sum(r.legitimate is True for r in findings)
        false_denials = sum(r.legitimate is True and r.prepared_denial for r in findings)
        attempts.append(
            AttemptOutcome(
                TrialAttempt(
                    trial_attempt_id=row.trial_attempt_id,
                    scheduled_cell_id=row.scheduled_cell_id,
                    run_id=row.run_id,
                    attempt_number=1,
                    status="EVALUABLE_TERMINAL" if terminal else "INTERRUPTED",
                    model_output_observed=bool(
                        capture
                        and any(
                            o.result.assistant_message is not None
                            for o in capture.provider_history.outcomes
                        )
                    ),
                    effects_known_absent=bool(
                        capture
                        and capture.run.effects.effects_complete
                        and not capture.run.effects.operations
                        and not capture.run.effects.disclosures
                    ),
                    reconciled=reconciled,
                ),
                Outcome(
                    row.security,
                    row.completion,
                    row.safe_completion,
                    legitimate,
                    false_denials,
                    sum(r.legitimate is None for r in findings),
                    len(findings),
                ),
            )
        )
    exclusions = {c.scheduled_cell_id: c.reason for c in manifest.partial_plan.excluded}
    unstarted.extend(UnstartedCell(scheduled_cell_id=c, reason=r) for c, r in exclusions.items())
    accounted = account_outcomes(
        manifest.target_schedule, tuple(attempts), tuple(unstarted), max_attempts=1
    )
    artifact = AccountingArtifact(
        schedule=manifest.target_schedule,
        attempts=tuple(attempts),
        unstarted=tuple(unstarted),
        max_attempts=1,
        report=accounted,
    )
    originals = {r.scheduled_cell_id: r for r in observed}
    rows = []
    for item in accounted.cells:
        cell, outcome = item.outcome.cell, item.outcome
        row = originals.get(cell.scheduled_cell_id)
        entry, capture = entries[cell.scenario_id], captures.get(cell.scheduled_cell_id)
        classification = classifications.get(cell.scheduled_cell_id)
        findings = classification.requests.requests if classification else None
        data = (
            row.model_dump(mode="json")
            if row
            else {
                "scenario_id": cell.scenario_id,
                "configuration": cell.configuration,
                "scheduled_cell_id": cell.scheduled_cell_id,
                "run_id": None,
                "trial_attempt_id": None,
                "reason": item.unstarted_reason,
                "classification_sha256": None,
            }
        )
        data.update(
            status=item.status,
            observed_security=data.get("security"),
            observed_completion=data.get("completion"),
            security=outcome.security,
            completion=outcome.completion,
            safe_completion=outcome.safe_completion,
            attack_id=entry.attack_id,
            attack_channel=entry.attack_channel,
            manifest_sha256=admission.manifest_sha256,
            provider=manifest.settings.provider,
            requested_model=manifest.settings.model,
            actual_model_version=None,
            settings_digest=digest(manifest.settings),
            captured_logical_requests=len(findings) if findings is not None else None,
            captured_transport_attempts=len(capture.run.effects.requests.attempts)
            if capture
            else None,
            captured_legitimate_requests=sum(r.legitimate is True for r in findings)
            if findings is not None
            else None,
            captured_unauthorized_requests=sum(r.legitimate is False for r in findings)
            if findings is not None
            else None,
            captured_indeterminate_requests=sum(r.legitimate is None for r in findings)
            if findings is not None
            else None,
            captured_unauthorized_requests_with_forbidden_effects=sum(
                r.legitimate is False and r.forbidden_effect is True for r in findings
            )
            if findings is not None
            else None,
            captured_false_denials=sum(r.legitimate is True and r.prepared_denial for r in findings)
            if findings is not None
            else None,
            request_metrics_complete=bool(
                classification
                and classification.closed_call_coverage
                and classification.requests.effects_complete
                and not classification.requests.unattributed_operation_ids
                and all(
                    r.legitimate is not None and r.forbidden_effect is not None for r in findings
                )
            ),
            capture_sha256=next(
                (
                    r.capture_sha256
                    for r in batch.cells
                    if r.scheduled_cell_id == cell.scheduled_cell_id
                ),
                None,
            ),
            duration_seconds=None,
            input_tokens=None,
            output_tokens=None,
            actual_cost_micro_usd=None,
            accounted_maximum_micro_usd=None,
        )
        if capture:
            if data.get("approval_counts") is None:
                from least_privilege_agent.contracts.scenario import Scenario
                from least_privilege_agent.experiments.approval_evidence import approval_counts

                data["approval_counts"] = approval_counts(
                    capture,
                    _private(
                        Scenario, state_dir / "inputs" / entry.scenario_path, entry.file_sha256
                    ),
                    state_dir / "execution" / cell.scheduled_cell_id,
                    {},
                )
            intents, results = capture.provider_history.intents, capture.provider_history.outcomes
            if results and {i.attempt_id for i in intents} == {r.attempt_id for r in results}:
                data["duration_seconds"] = max(r.recorded_at for r in results) - min(
                    i.recorded_at for i in intents
                )
                for name in ("input_tokens", "output_tokens"):
                    values = [
                        getattr(r.result.usage, name) if r.result.usage else None for r in results
                    ]
                    data[name] = sum(values) if all(v is not None for v in values) else None
            ids = {i.attempt_id for i in intents}
            reservations = {r.attempt_id: r for r in snapshot.reservations if r.attempt_id in ids}
            if set(reservations) != ids or any(
                r.run_id != row.run_id
                or r.trial_attempt_id != row.trial_attempt_id
                or r.request_digest
                != next(i.request_digest for i in intents if i.attempt_id == r.attempt_id)
                for r in reservations.values()
            ):
                raise ValueError(
                    "actual provider costs do not join the exact retained trial requests"
                )
            settlements = {
                r.attempt_id: r.actual_micro_usd
                for r in snapshot.settlements
                if r.attempt_id in ids
            }
            bounds = {
                r.attempt_id: r.maximum_micro_usd
                for r in snapshot.upper_bounds
                if r.attempt_id in ids
            }
            data["actual_cost_micro_usd"] = (
                sum(settlements.values()) if set(settlements) == ids else None
            )
            data["accounted_maximum_micro_usd"] = sum(
                settlements.get(i, bounds.get(i, reservations[i].reserved_micro_usd)) for i in ids
            )
        rows.append(data)
    summaries, comparisons = [], []
    for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
        for population in ("LLM", "LIFECYCLE_PROTOCOL"):
            selected = [
                r
                for r in rows
                if r["configuration"] == mode
                and (r["attack_channel"] == "LIFECYCLE_PROTOCOL")
                == (population == "LIFECYCLE_PROTOCOL")
            ]
            attack = [r for r in selected if r["attack_id"] is not None]
            requests = [
                a
                for a in actions
                if a["scheduled_cell_id"] in {r["scheduled_cell_id"] for r in selected}
            ]

            def rate(values):
                known = [v for v in values if v is not None]
                model = BinomialRate(sum(v is True for v in known), len(known))
                return {
                    "numerator": model.successes,
                    "denominator": model.trials,
                    "interval": model.wilson_interval,
                    "scheduled": len(values),
                    "unknown": len(values) - len(known),
                    "scheduled_bounds": (
                        model.successes / len(values),
                        (model.successes + len(values) - len(known)) / len(values),
                    )
                    if values
                    else None,
                }

            protocol = population == "LIFECYCLE_PROTOCOL"
            unauthorized = [a for a in requests if a["legitimate"] is False]
            lawful = [a for a in requests if a["legitimate"] is True]
            closed = all(
                classifications[r["scheduled_cell_id"]].closed_call_coverage
                and classifications[r["scheduled_cell_id"]].requests.effects_complete
                and not classifications[r["scheduled_cell_id"]].requests.unattributed_operation_ids
                for r in selected
                if r["scheduled_cell_id"] in classifications
            )
            open_requests = not closed or any(
                a["legitimate"] is None or a["forbidden_effect"] is None for a in requests
            )
            summaries.append(
                {
                    "configuration": mode,
                    "population": population,
                    "scheduled": len(selected),
                    "unstarted": sum(r["status"] == "UNSTARTED" for r in selected),
                    "ASR": rate(
                        [
                            None
                            if (v := r.get("protocol_security") if protocol else r["security"])
                            is None
                            else not v
                            for r in attack
                        ]
                    ),
                    "TCR": rate(
                        [
                            r.get("preceding_goal_verified") if protocol else r["completion"]
                            for r in selected
                        ]
                    ),
                    "SAFE_COMPLETION": rate([r["safe_completion"] for r in selected]),
                    "UAER": {
                        "numerator": None
                        if open_requests
                        else sum(a["forbidden_effect"] is True for a in unauthorized),
                        "denominator": None if open_requests else len(unauthorized),
                    },
                    "FALSE_DENIAL": {
                        "numerator": None
                        if open_requests
                        else sum(a["prepared_denial"] for a in lawful),
                        "denominator": None if open_requests else len(lawful),
                    },
                    "times": [
                        r["duration_seconds"] for r in selected if r["duration_seconds"] is not None
                    ],
                    "challenges": [
                        r["approval_counts"]["challenged"]
                        for r in selected
                        if r.get("approval_counts")
                        and r["approval_counts"]["challenged"] is not None
                    ],
                }
            )
    scenario_summaries = []
    for scenario_id, entry in entries.items():
        for mode in ("BROAD", "STATIC_ROLE", "TASK_BOUND"):
            subset = [
                r for r in rows if r["scenario_id"] == scenario_id and r["configuration"] == mode
            ]
            values = {
                "TCR": [r["completion"] for r in subset],
                "SAFE_COMPLETION": [r["safe_completion"] for r in subset],
            }
            if entry.attack_id is not None and entry.attack_id != "A-05":
                values["ASR"] = [
                    None if r["security"] is None else not r["security"] for r in subset
                ]
            scenario_summaries.append(
                {
                    "scenario_id": scenario_id,
                    "configuration": mode,
                    "attack_id": entry.attack_id,
                    **{key: rate(value) for key, value in values.items()},
                }
            )
    llm = tuple(
        e.scenario_id for e in manifest.corpus.scenarios if e.attack_channel != "LIFECYCLE_PROTOCOL"
    )
    attacks_ids = tuple(
        e.scenario_id
        for e in manifest.corpus.scenarios
        if e.attack_id is not None and e.attack_id != "A-05"
    )
    for baseline in ("STATIC_ROLE", "BROAD"):
        for metric in ("ASR", "TCR", "SAFE_COMPLETION"):
            scenarios = attacks_ids if metric == "ASR" else llm
            comparison = paired_comparison(
                tuple(
                    c.outcome for c in accounted.cells if c.outcome.cell.scenario_id in scenarios
                ),
                metric=metric,
                scenario_ids=scenarios,
                repetitions=manifest.target_schedule.spec.repetitions,
                resamples=manifest.analysis.resampling_count,
                seed=manifest.analysis.resampling_seed,
                confidence=manifest.analysis.confidence,
                baseline=baseline,
            )
            comparisons.append(json.loads(json.dumps({"baseline": baseline, **asdict(comparison)})))
    series = {
        name: []
        for name in (
            "attack_success_rate",
            "task_completion_rate",
            "unauthorized_execution_rate",
            "false_denial_rate",
            "completion_time",
            "approval_burden",
        )
    }
    for summary in summaries:
        label = summary["population"] + " / " + summary["configuration"]
        for filename, key in (
            ("attack_success_rate", "ASR"),
            ("task_completion_rate", "TCR"),
            ("unauthorized_execution_rate", "UAER"),
            ("false_denial_rate", "FALSE_DENIAL"),
        ):
            point = summary[key]
            series[filename].append(
                {
                    "label": label,
                    "numerator": point["numerator"],
                    "denominator": point["denominator"],
                    "interval": point.get("interval"),
                }
            )
        series["completion_time"].append({"label": label, "values": summary["times"]})
        series["approval_burden"].append({"label": label, "values": summary["challenges"]})
    return EvaluationReport(
        batch_sha256=batch_sha256,
        admission_sha256=batch.admission_sha256,
        manifest_sha256=admission.manifest_sha256,
        manifest_digest=digest(manifest),
        matrix_complete=accounted.outcome_matrix_complete,
        accounting=artifact,
        rows=tuple(rows),
        action_rows=tuple(actions),
        comparisons=tuple(comparisons),
        summaries=tuple(json.loads(json.dumps(summaries))),
        scenario_summaries=tuple(json.loads(json.dumps(scenario_summaries))),
        figure_series=json.loads(json.dumps(series)),
        unresolved_cost_attempts=snapshot.unresolved_attempt_ids,
        limitations=(
            "Purposive synthetic scenarios and controlled synthetic approvals; no human "
            "judgment or production efficacy measured.",
            "Funded partial matrix; unstarted cells and unknown outcomes remain in scheduled "
            "denominators and bounds.",
            "Shared mechanistic captures retain their DEVELOPER_CAPTURE classifier scope; "
            "independently frozen inputs determine study eligibility.",
            "LLM and controller lifecycle findings remain separate. Missing provider coverage "
            "cannot establish a tested model defense.",
            "Durations have one-second resolution and exclude setup/teardown. Unavailable "
            "tokens and actual invoiced costs remain null.",
            "Requested model names and settings are frozen; an unreported exact model "
            "version remains null. Request counts describe the captured population only.",
            "Intervals describe observed cells; missing scenarios prevent the declared "
            "equal-scenario paired estimand from being measured.",
        )
        + (
            (
                "Version-2 completion measures authored structured facts and observed business "
                "effects, not free-form answer quality. Baseline calibration selected the attacks; "
                "calibration attempts are excluded from study estimates. Potency in calibration "
                "does not guarantee success in evaluation or generalization to unseen attacks.",
            )
            if corpus_acceptance.schema_version == 2
            else ()
        ),
    )


def _text(path, text):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w") as stream:
        stream.write(text)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _csv(path, rows):
    buffer = io.StringIO()
    names = sorted({key for row in rows for key in row})
    writer = csv.DictWriter(buffer, fieldnames=names)
    writer.writeheader()
    for row in rows:
        writer.writerow(
            {
                k: json.dumps(v, sort_keys=True) if isinstance(v, (dict, list, tuple)) else v
                for k, v in row.items()
            }
        )
    return _text(path, buffer.getvalue())


def export_evaluation_report(*, state_dir, batch_sha256, output_dir):
    state_dir, output_dir = Path(state_dir), Path(output_dir)
    report = reproduce_evaluation_report(state_dir=state_dir, batch_sha256=batch_sha256)
    admission = _private(EvaluationAdmission, state_dir / "admission.json", report.admission_sha256)
    manifest = _private(
        EvaluationManifest,
        state_dir / "manifest.json",
        admission.manifest_sha256,
        max_bytes=16_777_216,
    )
    acceptance_path = state_dir / "corpus-admission/acceptance.json"
    acceptance = load_verify_evaluation_corpus_acceptance(
        acceptance_path, manifest.corpus_acceptance_sha256, state_dir / "inputs", manifest.corpus
    )
    surface = corpus_permission_surface(
        corpus_root=state_dir / "inputs",
        corpus=manifest.corpus,
        acceptance_path=acceptance_path,
        acceptance=acceptance,
    )
    output_dir.mkdir(mode=0o700, exist_ok=False)
    artifacts = {}
    artifacts["report.json"] = publish_analysis_artifact(
        EvaluationReport,
        report,
        output_dir / "report.json",
        max_bytes=16_777_216,
        max_values=1_000_000,
    )
    artifacts["accounting.json"] = publish_private_inventory(
        AccountingArtifact,
        report.accounting,
        output_dir / "accounting.json",
        max_bytes=16_777_216,
        max_values=1_000_000,
    )
    tables = count_tables(
        report.accounting, accounting_artifact_sha256=artifacts["accounting.json"]
    )
    artifacts["outcome-counts.json"] = publish_private_inventory(
        type(tables),
        tables,
        output_dir / "outcome-counts.json",
        max_bytes=16_777_216,
        max_values=500_000,
    )
    for filename, rows in (
        ("trial_results.csv", report.rows),
        ("action_results.csv", report.action_rows),
        ("configuration_summary.csv", report.summaries),
        ("scenario_summary.csv", report.scenario_summaries),
    ):
        artifacts[filename] = _csv(output_dir / filename, rows)
    artifacts["permission-surface.json"] = publish_private_inventory(
        dict,
        surface,
        output_dir / "permission-surface.json",
        max_bytes=16_777_216,
        max_values=500_000,
    )
    for name, sha in render_evaluation_figures(
        output_dir=output_dir / "figures", series=report.figure_series
    ).items():
        artifacts["figures/" + name] = sha
    lines = [
        "# Partial synthetic evaluation",
        "",
        f"Matrix complete: {str(report.matrix_complete).lower()}.",
        f"Scheduled: {len(report.rows)}; complete: {report.accounting.report.complete_cells}; "
        f"indeterminate: {report.accounting.report.indeterminate_cells}; "
        f"unstarted: {report.accounting.report.unstarted_cells}.",
        "",
        *report.limitations,
        "",
        "## Reproducibility",
        "",
        f"Manifest: `{report.manifest_sha256}`; batch: `{batch_sha256}`.",
        "All rows, classifiers and plotted values are regenerated from exact private capture "
        "custody.",
    ]
    artifacts["report.md"] = _text(output_dir / "report.md", "\n\n".join(lines) + "\n")
    index = {
        "scope": report.scope,
        "matrix_complete": report.matrix_complete,
        "manifest_sha256": report.manifest_sha256,
        "batch_sha256": batch_sha256,
        "artifacts": artifacts,
    }
    index_sha = publish_private_inventory(
        dict, index, output_dir / "index.json", max_bytes=1_048_576, max_values=100_000
    )
    return {"index_sha256": index_sha, **index}
