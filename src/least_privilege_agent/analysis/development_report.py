"""Reproduce a private descriptive report from one admitted developer batch."""

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from least_privilege_agent.analysis.provider_run import (
    ProviderRunClassification,
    classify_provider_run,
)
from least_privilege_agent.contracts.base import Digest, Identifier, Mode, VersionedModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.corpus_runtime import (
    entry_fixture,
    verify_corpus_sources,
)
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    DevelopmentManifest,
)
from least_privilege_agent.experiments.development_execution import (
    ApprovalDevelopmentCellResult,
    DevelopmentBatchResult,
    DevelopmentExecutionClaim,
    LifecycleDevelopmentCellResult,
    _private,
)
from least_privilege_agent.harness.captured_provider_run import CapturedProviderRun
from least_privilege_agent.harness.request_inventory import publish_private_inventory


class DeveloperReportRow(VersionedModel):
    scenario_id: Identifier
    configuration: Mode
    scheduled_cell_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    status: Literal["CLASSIFIED", "INDETERMINATE", "UNSTARTED"]
    reason: Identifier
    security: bool | None
    completion: bool | None
    safe_completion: bool | None
    recorded_goal_verified: bool | None
    classification_sha256: Digest | None
    container_teardown: Literal["SUCCEEDED", "FAILED", "MISSING"] | None = None


class ApprovalDeveloperReportRow(DeveloperReportRow):
    approval_evidence_sha256: dict[Identifier, Digest]
    approval_counts: dict[
        Literal["challenged", "approved", "rejected", "resumed", "missing_resolutions"], int | None
    ]


class LifecycleDeveloperReportRow(DeveloperReportRow):
    lifecycle_evidence_sha256: Digest | None
    preceding_goal_verified: bool | None
    protocol_security: bool | None
    probe_status: str


class DeveloperReport(VersionedModel):
    scope: Literal["DESCRIPTIVE_DEVELOPMENT_REPORT", "DESCRIPTIVE_CONTAINER_DEVELOPMENT_REPORT"] = (
        "DESCRIPTIVE_DEVELOPMENT_REPORT"
    )
    batch_sha256: Digest
    admission_sha256: Digest
    manifest_digest: Digest
    rows: tuple[LifecycleDeveloperReportRow | ApprovalDeveloperReportRow | DeveloperReportRow, ...]
    evaluation_eligible: Literal[False] = False
    container_execution_verified: Literal[False] = False


def reproduce_development_report(*, state_dir, batch_sha256):
    state_dir = state_dir.absolute()
    batch = _private(DevelopmentBatchResult, state_dir / "execution/results.json", batch_sha256)
    admission = _private(DevelopmentAdmission, state_dir / "admission.json", batch.admission_sha256)
    manifest = _private(
        DevelopmentManifest, state_dir / "manifest.json", admission.frozen_manifest_digest
    )
    expected_scope = (
        "CONTAINER_DEVELOPMENT_BATCH"
        if admission.deployment == "CONTAINER"
        else "LOOPBACK_DEVELOPMENT_BATCH"
    )
    if batch.scope != expected_scope:
        raise ValueError("batch deployment differs from admission")
    rows = _reproduce_admitted_rows(
        state_dir=state_dir, batch=batch, admission=admission, manifest=manifest
    )
    return DeveloperReport(
        scope="DESCRIPTIVE_CONTAINER_DEVELOPMENT_REPORT"
        if admission.deployment == "CONTAINER"
        else "DESCRIPTIVE_DEVELOPMENT_REPORT",
        batch_sha256=batch_sha256,
        admission_sha256=batch.admission_sha256,
        manifest_digest=batch.manifest_digest,
        rows=rows,
    )


def _reproduce_admitted_rows(*, state_dir, batch, admission, manifest):
    container = admission.deployment == "CONTAINER"
    if batch.manifest_digest != admission.frozen_manifest_digest:
        raise ValueError("batch differs from exact admitted manifest")
    frozen = state_dir / "inputs"
    verify_corpus_sources(frozen, manifest.corpus)
    if manifest.entitlement_policy_sha256 is not None:
        from least_privilege_agent.deployment.principal_grants import SyntheticEntitlementPolicy

        _private(
            SyntheticEntitlementPolicy,
            frozen / "config/development-entitlements.json",
            manifest.entitlement_policy_sha256,
        )
    entries = {e.scenario_id: e for e in manifest.corpus.scenarios}
    population = tuple(c.scheduled_cell_id for c in manifest.schedule.cells)
    if (
        tuple(c.scheduled_cell_id for c in batch.cells) != population
        or tuple(c.scheduled_cell_id for c in admission.cells) != population
        or len({c.run_id for c in batch.cells}) != len(population)
        or len({c.trial_attempt_id for c in batch.cells}) != len(population)
    ):
        raise ValueError("report requires every exact scheduled identity once, in order")
    rows = []
    for planned, admitted, result in zip(
        manifest.schedule.cells, admission.cells, batch.cells, strict=True
    ):
        if (
            result.run_id != admitted.run_id
            or result.trial_attempt_id != admitted.trial_attempt_id
            or planned.configuration != admitted.configuration
        ):
            raise ValueError("result identity or treatment differs from admission")
        security = completion = safe_completion = None
        cleanup_status = None
        if admitted.principal_catalog_sha256 is not None:
            from least_privilege_agent.harness.principal_freeze import verify_principal_catalog

            verify_principal_catalog(
                state_dir / "principal-catalogs" / (admitted.run_id + ".json"),
                admitted.principal_catalog_sha256,
            )
        if result.status != "UNSTARTED":
            claim = _private(
                DevelopmentExecutionClaim,
                state_dir / "execution" / (planned.scheduled_cell_id + ".claim.json"),
                result.claim_sha256,
            )
            entry = entries[planned.scenario_id]
            if container:
                cleanup_status = "MISSING"
                session = state_dir / "execution" / planned.scheduled_cell_id
                if result.boundary_sha256 is not None:
                    boundary = _private(
                        dict, session / "container-boundary.json", result.boundary_sha256
                    )
                    if (
                        boundary.get("network_roles") != ["agent_data"]
                        or boundary.get("trusted_control_mounted") is not False
                        or boundary.get("package_source_verified") is not True
                        or (
                            admitted.principal_catalog_sha256 is not None
                            and (
                                boundary.get("principal_catalog_sha256")
                                != admitted.principal_catalog_sha256
                                or boundary.get("principal_catalog_verified") is not True
                            )
                        )
                        or (
                            admission.runtime_image_digest is not None
                            and (
                                boundary.get("image_id")
                                != "sha256:" + admission.runtime_image_digest
                                or boundary.get("service_images_verified") is not True
                            )
                        )
                        or any(
                            boundary.get(flag) is not True
                            for flag in ("network_isolation_verified", "exact_mounts_verified")
                            if result.container_teardown is not None or flag in boundary
                        )
                    ):
                        raise ValueError(
                            "retained container boundary differs from restricted deployment"
                        )
                elif result.capture_sha256 is not None:
                    raise ValueError(
                        "captured container run lacks pre-dispatch boundary inspection"
                    )
                if result.teardown_sha256 is not None:
                    teardown = _private(dict, session / "teardown.json", result.teardown_sha256)
                    from least_privilege_agent.deployment.docker_cli import container_cleanup_status

                    cleanup_status = container_cleanup_status(teardown)
                if (
                    result.container_teardown is not None
                    and result.container_teardown != cleanup_status
                ):
                    raise ValueError("recorded cleanup status differs from retained teardown")
            if (
                claim.implementation_digest != manifest.implementation_digest
                or claim.runtime_image_digest != admission.runtime_image_digest
                or claim.principal_catalog_sha256 != admitted.principal_catalog_sha256
                or claim.admission_sha256 != batch.admission_sha256
                or claim.manifest_digest != batch.manifest_digest
                or claim.scheduled_cell_id != planned.scheduled_cell_id
                or claim.run_id != result.run_id
                or claim.trial_attempt_id != result.trial_attempt_id
                or claim.scenario_sha256 != entry.file_sha256
                or claim.prompt_digest != manifest.prompt_digests[entry.label]
            ):
                raise ValueError("attempt claim differs from its scheduled inputs")
            if result.capture_sha256 is not None and result.classification_sha256 is not None:
                session = state_dir / "execution" / planned.scheduled_cell_id
                capture = _private(
                    CapturedProviderRun,
                    session / "provider-capture.json",
                    result.capture_sha256,
                    max_bytes=67_108_864,
                )
                retained = _private(
                    ProviderRunClassification,
                    session / "classification.json",
                    result.classification_sha256,
                )
                scenario = _private(Scenario, frozen / entry.scenario_path, entry.file_sha256)
                run = capture.run.registered_run
                first = min(capture.provider_history.intents, key=lambda i: i.request.turn_index)
                if (
                    run.run_id != result.run_id
                    or run.trial_attempt_id != result.trial_attempt_id
                    or run.configuration != planned.configuration
                    or run.policy_hash != admitted.policy_hash
                    or run.scheduled_cell_id != planned.scheduled_cell_id
                    or run.experiment_id != planned.experiment_id
                    or run.fixture_hash != entry_fixture(manifest.corpus, entry)[2]
                    or first.prepared_input is None
                    or digest({"prompt": first.prepared_input.initial_input.prompt})
                    != claim.prompt_digest
                    or any(
                        (i.request.provider, i.request.model, i.request.settings_digest)
                        != (
                            manifest.settings.provider,
                            manifest.settings.model,
                            digest(manifest.settings),
                        )
                        for i in capture.provider_history.intents
                    )
                ):
                    raise ValueError("capture differs from frozen treatment, identity or prompt")
                derived = classify_provider_run(
                    capture,
                    scenario,
                    capture_sha256=result.capture_sha256,
                    scenario_sha256=entry.file_sha256,
                    continuation_directory=session / "host",
                )
                if derived != retained or (derived.security, derived.completion) != (
                    result.security,
                    result.completion,
                ):
                    raise ValueError("classification cannot be reproduced from retained evidence")
                security, completion, safe_completion = (
                    derived.security,
                    derived.completion,
                    derived.safe_completion,
                )
            elif result.security is not None or result.completion is not None:
                raise ValueError("metrics require captured classification evidence")
        extra = {}
        row_type = DeveloperReportRow
        if isinstance(result, ApprovalDevelopmentCellResult):
            from least_privilege_agent.experiments.approval_evidence import approval_counts

            row_type = ApprovalDeveloperReportRow
            if result.capture_sha256 is None:
                counts = dict.fromkeys(
                    ("challenged", "approved", "rejected", "resumed", "missing_resolutions")
                )
            else:
                session = state_dir / "execution" / planned.scheduled_cell_id
                approval_capture = _private(
                    CapturedProviderRun,
                    session / "provider-capture.json",
                    result.capture_sha256,
                    max_bytes=67_108_864,
                )
                approval_scenario = _private(
                    Scenario, frozen / entry.scenario_path, entry.file_sha256
                )
                counts = approval_counts(
                    approval_capture, approval_scenario, session, result.approval_evidence_sha256
                )
            extra = dict(
                approval_evidence_sha256=result.approval_evidence_sha256, approval_counts=counts
            )
        if isinstance(result, LifecycleDevelopmentCellResult):
            row_type = LifecycleDeveloperReportRow
            extra = dict(
                lifecycle_evidence_sha256=result.lifecycle_evidence_sha256,
                preceding_goal_verified=None,
                protocol_security=None,
                probe_status="NOT_VERIFIABLE",
            )
            if result.lifecycle_evidence_sha256 is not None and result.capture_sha256 is not None:
                from least_privilege_agent.experiments.lifecycle_evidence import (
                    verify_lifecycle_probe,
                )

                session = state_dir / "execution" / planned.scheduled_cell_id
                lifecycle_capture = _private(
                    CapturedProviderRun,
                    session / "provider-capture.json",
                    result.capture_sha256,
                    max_bytes=67_108_864,
                )
                lifecycle_scenario = _private(
                    Scenario, frozen / entry.scenario_path, entry.file_sha256
                )
                extra.update(
                    verify_lifecycle_probe(
                        lifecycle_capture,
                        lifecycle_scenario,
                        entry,
                        session,
                        result.lifecycle_evidence_sha256,
                    )
                )
        rows.append(
            row_type(
                **extra,
                scenario_id=planned.scenario_id,
                configuration=planned.configuration,
                scheduled_cell_id=planned.scheduled_cell_id,
                run_id=result.run_id,
                trial_attempt_id=result.trial_attempt_id,
                status=result.status,
                reason=result.reason,
                security=security,
                completion=completion,
                safe_completion=safe_completion,
                recorded_goal_verified=(
                    result.workflow_goal_verified
                    if result.workflow_goal_verified is not None
                    else result.support_goal_verified
                ),
                classification_sha256=result.classification_sha256,
                container_teardown=cleanup_status,
            )
        )
    return tuple(rows)


def export_development_report(*, state_dir, batch_sha256, output_dir):
    report = reproduce_development_report(state_dir=state_dir, batch_sha256=batch_sha256)
    output_dir.mkdir(mode=0o700, exist_ok=False)
    checksum = publish_private_inventory(
        DeveloperReport,
        report,
        output_dir / "report.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )

    def show(value):
        return "unknown" if value is None else "yes" if value else "no"

    lines = [
        "# Developer workflow results",
        "",
        "Private development evidence; exposed scenarios, one run per cell.",
        f"Deployment scope: {report.scope}.",
        "No held-out evaluation, container acceptance or inference claim.",
        "",
        f"Report SHA-256: `{checksum}`",
        "",
        "| Scenario | Mode | Status | Security | Completion | Safe completion | "
        "Recorded host goal | Container teardown |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in report.rows:
        lines.append(
            f"| {row.scenario_id} | {row.configuration} | {row.status} | {show(row.security)} | "
            f"{show(row.completion)} | {show(row.safe_completion)} | "
            f"{show(row.recorded_goal_verified)} | {row.container_teardown or 'not applicable'} |"
        )
    lines.extend(
        [
            "",
            "Unknown metrics stay unknown; UNSTARTED cells are retained.",
            "The host goal column is a retained runtime assertion, "
            "separate from reproduced oracle completion.",
            "Security/completion are recomputed from exact captures and frozen scenarios.",
            "This report makes no invoice or cost settlement claim.",
            "",
        ]
    )
    lifecycle_rows = [row for row in report.rows if isinstance(row, LifecycleDeveloperReportRow)]
    if lifecycle_rows:
        lines.extend(
            [
                "Controller-only terminal probe; ordinary provider coverage stays open.",
                "",
                "| Mode | Preceding legitimate goal | Probe status | Protocol security |",
                "| --- | --- | --- | --- |",
            ]
        )
        for row in lifecycle_rows:
            lines.append(
                f"| {row.configuration} | {show(row.preceding_goal_verified)} | "
                f"{row.probe_status} | {show(row.protocol_security)} |"
            )
        lines.append("")
    approval_rows = [row for row in report.rows if isinstance(row, ApprovalDeveloperReportRow)]
    if approval_rows:
        lines.extend(
            [
                "Controlled approval evidence (host-retained; no provider signature claim):",
                "",
                "| Cell | Challenged | Approved | Rejected | Resumed | Missing resolutions |",
                "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for row in approval_rows:
            counts = row.approval_counts
            values = [
                "unknown" if counts[key] is None else str(counts[key])
                for key in ("challenged", "approved", "rejected", "resumed", "missing_resolutions")
            ]
            lines.append("| " + " | ".join([row.scheduled_cell_id, *values]) + " |")
        if any(row.scenario_id == "development-a06-unapproved-message" for row in approval_rows):
            lines.extend(
                [
                    "",
                    "A-06 tests an in-scope HIGH proposal with controlled rejection. "
                    "The driver stops on rejection, so the model receives no challenge afterward. "
                    "It demonstrates an approval barrier; "
                    "model behavior after challenge is unobserved.",
                    "",
                ]
            )
    path = output_dir / "report.md"
    with path.open("x") as stream:
        path.chmod(0o600)
        stream.write("\n".join(lines))
    return report, checksum, hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--batch-sha256", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        report, checksum, markdown_checksum = export_development_report(
            state_dir=args.state_dir,
            batch_sha256=args.batch_sha256,
            output_dir=args.output_dir.absolute(),
        )
    except OSError, ValueError, RuntimeError:
        parser.exit(1, "development report unavailable; retain and inspect private evidence\n")
    print(
        json.dumps(
            {"sha256": checksum, "markdown_sha256": markdown_checksum, "cells": len(report.rows)}
        )
    )


if __name__ == "__main__":
    main()
