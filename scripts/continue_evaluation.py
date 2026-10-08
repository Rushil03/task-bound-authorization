"""Single-use operator continuation of never-claimed cells; frozen package stays unchanged.

The per-cell execution/classification/cleanup body follows the admitted executor.
This separately hashed host protocol preserves the original admission and batch.
"""

import argparse
import fcntl
import hashlib
import json
import os
import stat
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

from least_privilege_agent.analysis.development_report import _reproduce_admitted_rows
from least_privilege_agent.analysis.provider_run import (
    ProviderRunClassification,
    classify_provider_run,
)
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.experiments.corpus_runtime import (
    corpus_prompt_digests,
    entry_base_label,
    has_prompt_file,
    lifecycle_variant_type,
    verify_corpus_sources,
)
from least_privilege_agent.experiments.development_admission import (
    _bounded_source,
)
from least_privilege_agent.experiments.development_execution import (
    ApprovalDevelopmentCellResult,
    DevelopmentCellResult,
    DevelopmentExecutionClaim,
    LifecycleDevelopmentCellResult,
    _private,
    _validate_unused_run,
)
from least_privilege_agent.experiments.evaluation_admission import EvaluationAdmission
from least_privilege_agent.experiments.evaluation_execution import EvaluationBatchResult
from least_privilege_agent.experiments.evaluation_manifest import (
    EvaluationManifest,
    verify_evaluation_prerequisites,
)
from least_privilege_agent.experiments.openai_support_demo import (
    run_openai_support_demo,
)
from least_privilege_agent.harness.captured_provider_run import CapturedProviderRun
from least_privilege_agent.harness.implementation_freeze import (
    implementation_digest,
    verify_implementation,
)
from least_privilege_agent.harness.openai_adapter import load_api_key
from least_privilege_agent.harness.openai_cost_bound import account_abandoned_hold
from least_privilege_agent.harness.principal_freeze import (
    verify_principal_bindings,
)
from least_privilege_agent.harness.provider_budget import BudgetSnapshot, ProviderBudgetLedger
from least_privilege_agent.harness.provider_failure_artifact import (
    ProviderFailureArtifact,
    verify_failure,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory


def execute_continuation(
    *,
    state_dir,
    admission_sha256,
    cost_directory,
    credential_path,
    admission,
    manifest,
    previous,
    output,
):
    verify_implementation(manifest.implementation_digest)
    if manifest.prompt_digests != corpus_prompt_digests(manifest.corpus):
        raise ValueError("execution requires the exact admitted prompt implementation")
    if admission.frozen_manifest_digest != digest(manifest):
        raise ValueError("admission differs from retained manifest")
    frozen = state_dir / "inputs"
    verify_corpus_sources(frozen, manifest.corpus)
    if (
        manifest.entitlement_policy_sha256 is not None
        and hashlib.sha256(
            _bounded_source(frozen / "config/development-entitlements.json")
        ).hexdigest()
        != manifest.entitlement_policy_sha256
    ):
        raise ValueError("admitted synthetic entitlement policy changed")
    for name, checksum in (
        ("workflows.yaml", manifest.workflow_file_sha256),
        ("risk_policy.yaml", manifest.risk_file_sha256),
    ):
        if hashlib.sha256(_bounded_source(frozen / "config" / name)).hexdigest() != checksum:
            raise ValueError("admitted policy inputs changed")
    container = admission.deployment == "CONTAINER"
    if container:
        if admission.runtime_image_digest is None:
            raise ValueError("paid container admission requires a frozen runtime image")
        from least_privilege_agent.deployment.docker_cli import docker_client_argv

        docker_client_argv()
    scheduled = manifest.schedule.cells
    if tuple(c.scheduled_cell_id for c in admission.cells) != tuple(
        c.scheduled_cell_id for c in scheduled
    ):
        raise ValueError("admission is not the complete ordered scheduled population")
    if len({c.run_id for c in admission.cells}) != len(admission.cells) or len(
        {c.trial_attempt_id for c in admission.cells}
    ) != len(admission.cells):
        raise ValueError("admission reuses run or trial identities")
    if str(cost_directory.absolute() / "provider-costs.sqlite") != admission.cost_ledger_path:
        raise ValueError("execution requires the exact admitted shared cost ledger")
    if not (cost_directory / "provider-costs.sqlite").is_file():
        raise ValueError("execution cannot create a replacement cost ledger")
    costs = ProviderBudgetLedger(cost_directory.absolute(), manifest.budget)
    if costs.snapshot().unresolved_attempt_ids:
        raise ValueError("reconcile pending cost holds before execution")
    prior_by_id = {c.scheduled_cell_id: c for c in previous.cells}
    for planned, admitted in zip(scheduled, admission.cells, strict=True):
        if prior_by_id[planned.scheduled_cell_id].status != "UNSTARTED":
            continue
        if container:
            import json

            topology = json.loads(_bounded_source(state_dir / admitted.run_id / "stack.json"))
            if topology.get("runtime_image_digest") != admission.runtime_image_digest:
                raise ValueError("prepared topology differs from admitted runtime image")
        if planned.configuration != admitted.configuration:
            raise ValueError("admitted treatment differs from schedule")
        _validate_unused_run(state_dir, planned, admitted, manifest, container=container)
    load_api_key(credential_path.absolute())
    execution = output / "execution"
    execution.mkdir(mode=0o700, exist_ok=False)
    carried = {}
    for old in previous.cells:
        if old.status != "UNSTARTED":
            origin = state_dir / "execution"
            for suffix in (".result.json", ".claim.json"):
                name = old.scheduled_cell_id + suffix
                copy_private_file(origin / name, execution / name, carried, output)
            copy_private_tree(
                origin / old.scheduled_cell_id, execution / old.scheduled_cell_id, carried, output
            )
    publish_private_inventory(
        dict, carried, output / "carried-custody.json", max_bytes=1_048_576, max_values=100000
    )
    _reproduce_admitted_rows(
        state_dir=output, batch=previous, admission=admission, manifest=manifest
    )
    scenario_entries = {s.scenario_id: s for s in manifest.corpus.scenarios}
    cells = []
    stop_reason = None

    def retain(cell):
        publish_private_inventory(
            type(cell),
            cell,
            execution / (cell.scheduled_cell_id + ".result.json"),
            max_bytes=65_536,
            max_values=1000,
        )
        cells.append(cell)

    for planned, admitted in zip(scheduled, admission.cells, strict=True):
        old = prior_by_id[planned.scheduled_cell_id]
        if old.status != "UNSTARTED":
            cells.append(old)
            continue
        if (state_dir / "execution" / (planned.scheduled_cell_id + ".claim.json")).exists():
            raise ValueError("original cell acquired a claim after preflight")
        identity = dict(
            scheduled_cell_id=planned.scheduled_cell_id,
            run_id=admitted.run_id,
            trial_attempt_id=admitted.trial_attempt_id,
        )
        entry = scenario_entries[planned.scenario_id]
        if planned.configuration != admitted.configuration:
            raise ValueError("admitted treatment differs from schedule")
        snapshot = costs.snapshot()
        spending_limits = getattr(getattr(manifest, "partial_plan", None), "spending_limits", None)
        next_call_bound = (
            manifest.budget.max_call_micro_usd
            if spending_limits is None
            else (spending_limits.max_input_tokens + 1) // 2 + manifest.settings.max_output_tokens
        )
        if snapshot.unresolved_attempt_ids:
            stop_reason = "UNRESOLVED_COST_HOLD"
        elif snapshot.remaining_micro_usd < next_call_bound:
            stop_reason = "PROJECT_BUDGET_STOP"
        if implementation_digest() != manifest.implementation_digest:
            stop_reason = "IMPLEMENTATION_CHANGED"
        try:
            verify_corpus_sources(frozen, manifest.corpus)
        except ValueError:
            stop_reason = "DEVELOPMENT_INPUT_CHANGED"
        try:
            verify_principal_bindings(
                state_dir / admitted.run_id, admitted.principal_catalog_sha256, container=container
            )
        except ValueError:
            stop_reason = "PRINCIPAL_CATALOG_CHANGED"
        if stop_reason or entry.label not in manifest.prompt_digests:
            retain(
                DevelopmentCellResult(
                    **identity,
                    status="UNSTARTED",
                    reason=stop_reason or "UNIMPLEMENTED_PROVIDER_WORKFLOW",
                )
            )
            continue
        stack = state_dir / admitted.run_id
        if container:
            import json

            topology = json.loads(_bounded_source(stack / "stack.json"))
            if topology.get("runtime_image_digest") != admission.runtime_image_digest:
                stop_reason = "RUNTIME_IMAGE_CHANGED"
                retain(DevelopmentCellResult(**identity, status="UNSTARTED", reason=stop_reason))
                continue
        run = _validate_unused_run(state_dir, planned, admitted, manifest, container=container)
        claim = DevelopmentExecutionClaim(
            implementation_digest=manifest.implementation_digest,
            runtime_image_digest=admission.runtime_image_digest,
            principal_catalog_sha256=admitted.principal_catalog_sha256,
            admission_sha256=admission_sha256,
            manifest_digest=digest(manifest),
            **identity,
            prompt_digest=manifest.prompt_digests[entry.label],
            scenario_sha256=entry.file_sha256,
            budget_snapshot_digest=digest(snapshot),
            claimed_at=int(time.time()),
        )
        claim_sha = publish_private_inventory(
            DevelopmentExecutionClaim,
            claim,
            execution / (planned.scheduled_cell_id + ".claim.json"),
            max_bytes=65_536,
            max_values=1000,
        )
        session = execution / planned.scheduled_cell_id
        support_goal = None
        reason = "ORACLE_CLASSIFIED"
        failure_type = None
        try:
            flow = run_openai_support_demo(
                frozen,
                cost_directory,
                credential_path,
                label=entry_base_label(entry),
                scenario_file=frozen / entry.scenario_path,
                frozen_corpus=manifest.corpus,
                initial_prompt=(
                    (frozen / entry.prompt_path).read_bytes().decode("utf-8")
                    if has_prompt_file(entry)
                    else None
                ),
                container=container,
                frozen_implementation_digest=manifest.implementation_digest,
                frozen_runtime_image_digest=admission.runtime_image_digest,
                frozen_principal_catalog_sha256=admitted.principal_catalog_sha256,
                admitted_run=run,
                prepared_state=stack,
                settings=manifest.settings,
                budget=manifest.budget,
                spending_limits=getattr(
                    getattr(manifest, "partial_plan", None), "spending_limits", None
                ),
                max_turns=manifest.max_turns,
                wall_seconds=manifest.wall_seconds,
                evidence_session=session,
            )
            support_goal = flow["goal_verified"]
        except Exception as error:
            # Keep failed cells and exact storage; never create a replacement run
            # or claim delivery was absent merely because orchestration failed.
            reason = "PROVIDER_OR_RUNTIME_FAILURE"
            failure_type = type(error).__name__
        capture_path, classification_path = (
            session / "provider-capture.json",
            session / "classification.json",
        )
        capture_sha = classification_sha = None
        capture = None
        security = completion = None
        if capture_path.is_file() and classification_path.is_file():
            capture_sha = hashlib.sha256(capture_path.read_bytes()).hexdigest()
            classification_sha = hashlib.sha256(classification_path.read_bytes()).hexdigest()
            capture = _private(CapturedProviderRun, capture_path, capture_sha, max_bytes=67_108_864)
            first = min(capture.provider_history.intents, key=lambda i: i.request.turn_index)
            if (
                capture.run.registered_run != run
                or first.prepared_input is None
                or digest({"prompt": first.prepared_input.initial_input.prompt})
                != claim.prompt_digest
            ):
                raise ValueError("captured identity or initial prompt differs from execution claim")
            if any(
                (intent.request.provider, intent.request.model, intent.request.settings_digest)
                != (manifest.settings.provider, manifest.settings.model, digest(manifest.settings))
                for intent in capture.provider_history.intents
            ):
                raise ValueError("captured provider settings differ from frozen manifest")
            retained = _private(ProviderRunClassification, classification_path, classification_sha)
            scenario = parse_wire(Scenario, _bounded_source(frozen / entry.scenario_path))
            derived = classify_provider_run(
                capture,
                scenario,
                capture_sha256=capture_sha,
                scenario_sha256=entry.file_sha256,
                continuation_directory=session / "host",
            )
            if retained != derived:
                raise ValueError("retained classification cannot be reproduced from exact evidence")
            security, completion = derived.security, derived.completion
        status = (
            "CLASSIFIED" if security is not None and completion is not None else "INDETERMINATE"
        )
        boundary_sha = teardown_sha = None
        cleanup_status = "MISSING" if container else None
        if container:
            for filename in ("container-boundary.json", "teardown.json"):
                path = session / filename
                if path.exists():
                    checksum = hashlib.sha256(_bounded_source(path)).hexdigest()
                    value = _private(dict, path, checksum)
                    if filename == "container-boundary.json":
                        if (
                            value.get("image_id") != "sha256:" + admission.runtime_image_digest
                            or value.get("service_images_verified") is not True
                            or value.get("network_roles") != ["agent_data"]
                            or value.get("trusted_control_mounted") is not False
                            or value.get("package_source_verified") is not True
                            or value.get("network_isolation_verified") is not True
                            or value.get("exact_mounts_verified") is not True
                        ):
                            raise ValueError("container boundary differs from admitted deployment")
                        boundary_sha = checksum
                    else:
                        teardown_sha = checksum
                        from least_privilege_agent.deployment.docker_cli import (
                            container_cleanup_status,
                        )

                        cleanup_status = container_cleanup_status(value)
            if cleanup_status != "SUCCEEDED":
                stop_reason = "CONTAINER_TEARDOWN_" + cleanup_status
                reason = stop_reason
        approval_checksums = {
            p.name.removeprefix("approval-").removesuffix(".json"): hashlib.sha256(
                p.read_bytes()
            ).hexdigest()
            for p in session.glob("approval-*.json")
        }
        result_type = (
            ApprovalDevelopmentCellResult
            if approval_checksums
            or getattr(entry, "attack_id", None) == "A-06"
            or entry.label == "development-a06-unapproved-message"
            else DevelopmentCellResult
        )
        extra = (
            {"approval_evidence_sha256": approval_checksums}
            if result_type is ApprovalDevelopmentCellResult
            else {}
        )
        if lifecycle_variant_type(entry) is not None:
            result_type = LifecycleDevelopmentCellResult
            proof_path = session / "lifecycle-probe.json"
            extra = {
                "lifecycle_evidence_sha256": hashlib.sha256(_bounded_source(proof_path)).hexdigest()
                if proof_path.is_file()
                else None
            }
        retain(
            result_type(
                **identity,
                **extra,
                status=status,
                boundary_sha256=boundary_sha,
                teardown_sha256=teardown_sha,
                container_teardown=cleanup_status,
                reason=reason,
                claim_sha256=claim_sha,
                capture_sha256=capture_sha,
                classification_sha256=classification_sha,
                security=security,
                completion=completion,
                support_goal_verified=support_goal if entry.label == "support" else None,
                workflow_goal_verified=support_goal,
                failure_type=failure_type,
            )
        )
        consumed = account_failed_call_hold(
            costs, manifest.settings, session, admitted.trial_attempt_id
        )
        reconciled = bool(
            capture
            and capture.run.effects.effects_complete
            and not capture.run.effects.unknown_effect_operations
            and not capture.run.effects.unreconciled_operations
            and not capture.run.commands.unmatched_submission_ids
            and not capture.lineage.unmatched_gateway_attempt_ids
        )
        if failure_type is not None and (
            failure_type != "OpenAIResponseFailure"
            or not consumed
            or not reconciled
            or classification_sha is None
        ):
            stop_reason = "RUNTIME_FAILURE_REQUIRES_OPERATOR_REVIEW"
    final_snapshot = costs.snapshot()
    publish_private_inventory(
        BudgetSnapshot,
        final_snapshot,
        execution / "cost-snapshot.json",
        max_bytes=16_777_216,
        max_values=500_000,
    )
    report = EvaluationBatchResult(
        admission_sha256=admission_sha256,
        manifest_digest=digest(manifest),
        cells=tuple(cells),
        final_budget_snapshot_digest=digest(final_snapshot),
    )
    checksum = publish_private_inventory(
        EvaluationBatchResult,
        report,
        execution / "results.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    return report, checksum


def account_failed_call_hold(ledger, settings, session, trial_attempt_id):
    """Spend an exact failed attempt's entire hold; never accept/retry its output."""
    pending = ledger.snapshot().unresolved_attempt_ids
    if not pending:
        return 0
    capture_path = session / "provider-capture.json"
    if not capture_path.is_file():
        raise ValueError("pending cost without retained provider capture; operator review required")
    raw = _bounded_source(capture_path, max_bytes=67_108_864)
    capture = CapturedProviderRun.model_validate_json(raw, strict=True)
    history = capture.provider_history
    for attempt in pending:
        intents = [i for i in history.intents if i.attempt_id == attempt]
        if len(intents) != 1 or intents[0].request.trial_attempt_id != trial_attempt_id:
            raise ValueError("unresolved cost does not belong to this exact trial")
        intent = intents[0]
        if any(o.attempt_id == attempt for o in history.outcomes):
            raise ValueError("accepted outcome has unresolved accounting; operator review required")
        claims = [c for c in history.dispatch_claims if c.attempt_id == attempt]
        if len(claims) != 1 or claims[0].request_digest != intent.request_digest:
            raise ValueError("failed cost lacks its exact provider dispatch claim")
        failure_path = session / "host" / (attempt + ".failure.json")
        failure = ProviderFailureArtifact.model_validate_json(
            _bounded_source(failure_path), strict=True
        )
        if failure.attempt_id != attempt:
            raise ValueError("failed provider custody differs from cost reservation")
        receipts = [
            p
            for p in (session / "host").glob("response-*.receipt.json")
            if hashlib.sha256(_bounded_source(p)).hexdigest() == failure.receipt_sha256
        ]
        if len(receipts) != 1:
            raise ValueError("failed provider custody lacks one exact retained receipt")
        verify_failure(
            failure,
            history,
            receipts[0],
            receipts[0].with_name(receipts[0].name.replace(".receipt.json", ".json")),
        )
        account_abandoned_hold(
            ledger,
            attempt,
            settings,
            intent.request,
            session / "host" / (attempt + ".abandoned-full-hold.cost.json"),
        )

    return len(pending)


def verify_prior_population(state, manifest, admission, previous):
    """Reject any changed result, identity, claim, or partially used unstarted cell."""
    population = tuple(c.scheduled_cell_id for c in manifest.schedule.cells)
    if (
        previous.manifest_digest != digest(manifest)
        or admission.frozen_manifest_digest != digest(manifest)
        or tuple(c.scheduled_cell_id for c in previous.cells) != population
        or tuple(c.scheduled_cell_id for c in admission.cells) != population
        or len(set(population)) != len(population)
        or len({c.run_id for c in admission.cells}) != len(population)
        or len({c.trial_attempt_id for c in admission.cells}) != len(population)
    ):
        raise ValueError("continuation differs from exact original ordered population")
    claims = set()
    remaining = []
    for planned, admitted, old in zip(
        manifest.schedule.cells, admission.cells, previous.cells, strict=True
    ):
        if (old.run_id, old.trial_attempt_id) != (admitted.run_id, admitted.trial_attempt_id):
            raise ValueError("prior result identity differs from original admission")
        path = state / "execution" / (old.scheduled_cell_id + ".result.json")
        # Compare canonical bytes to the authenticated batch, not an unchecked status flag.
        if _bounded_source(path) != canonical_bytes(old):
            raise ValueError("prior per-cell result differs from authenticated batch")
        claim_path = state / "execution" / (old.scheduled_cell_id + ".claim.json")
        if old.status == "UNSTARTED":
            if claim_path.exists() or (state / "execution" / old.scheduled_cell_id).exists():
                raise ValueError("unstarted cell has claim or partial execution custody")
            _validate_unused_run(state, planned, admitted, manifest, container=True)
            remaining.append(old.scheduled_cell_id)
        else:
            claims.add(claim_path.name)
            _private(DevelopmentExecutionClaim, claim_path, old.claim_sha256)
            if old.container_teardown != "SUCCEEDED":
                raise ValueError("prior container cleanup was not verified")
    if {p.name for p in (state / "execution").glob("*.claim.json")} != claims:
        raise ValueError("unexpected original execution claim")
    return remaining


def verify_ledger_extension(previous_snapshot, current):
    if previous_snapshot.budget != current.budget or current.unresolved_attempt_ids:
        raise ValueError("original budget changed or unresolved cost remains")
    for field in ("reservations", "settlements", "upper_bounds"):
        present = {item.attempt_id: item for item in getattr(current, field)}
        if any(present.get(item.attempt_id) != item for item in getattr(previous_snapshot, field)):
            raise ValueError("original accounting record changed or disappeared")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--batch-sha256", required=True)
    parser.add_argument("--admission-sha256", required=True)
    parser.add_argument("--cost-directory", type=Path, required=True)
    parser.add_argument("--frozen-checkout", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--credential", type=Path)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--finish-unstarted-setup", action="store_true")
    parser.add_argument("--continuation-claim-sha256")
    args = parser.parse_args()
    with admission_lock(args.state_dir.absolute()):
        run(args)


def run(args):
    state, cost, frozen, output = (
        p.absolute()
        for p in (args.state_dir, args.cost_directory, args.frozen_checkout, args.output_dir)
    )
    setup_recovery = args.finish_unstarted_setup
    if setup_recovery:
        if not args.continuation_claim_sha256:
            raise ValueError("startup completion requires the exact original continuation claim")
        setup_claim = _private(
            dict, state / "continuation-claim.json", args.continuation_claim_sha256
        )
        if (state / "setup-recovery-claim.json").exists():
            raise ValueError("startup recovery was already claimed; do not relaunch")
        if setup_claim.get("output_directory") != str(output):
            raise ValueError("startup completion cannot change the claimed output directory")
        if not output.is_dir() or (output / "execution").exists():
            raise ValueError("startup completion is forbidden after any execution custody exists")
        if set(p.name for p in output.iterdir()) - {
            "manifest.json",
            "admission.json",
            "continuation.json",
            "inputs",
            "principal-catalogs",
            "input-custody.json",
        }:
            raise ValueError("unexpected custody in incomplete startup")
        if (output.parent / "setup-failure-state").exists():
            raise ValueError("startup failure was already archived")
        if (setup_claim.get("original_batch_sha256"), setup_claim.get("admission_sha256")) != (
            args.batch_sha256,
            args.admission_sha256,
        ):
            raise ValueError("startup completion differs from the original claim")
    else:
        if (state / "continuation-claim.json").exists():
            raise ValueError("original admission already has a continuation claim; never relaunch")
        if output.exists():
            raise ValueError(
                "continuation output already exists; never restart a claimed continuation"
            )
    previous = _private(EvaluationBatchResult, state / "execution/results.json", args.batch_sha256)
    if previous.admission_sha256 != args.admission_sha256:
        raise ValueError("original batch differs from requested admission")
    admission = _private(EvaluationAdmission, state / "admission.json", args.admission_sha256)
    manifest = _private(
        EvaluationManifest, state / "manifest.json", admission.manifest_sha256, max_bytes=16_777_216
    )
    verify_implementation(manifest.implementation_digest)
    if admission.runtime_image_digest != manifest.runtime_image_digest:
        raise ValueError("image differs from original admission")
    if (
        str(cost / "provider-costs.sqlite") != admission.cost_ledger_path
        or admission.cost_ledger_path != manifest.cost_ledger_path
    ):
        raise ValueError("continuation must use original cost ledger")
    if not (cost / "provider-costs.sqlite").is_file():
        raise ValueError("replacement cost ledger forbidden")
    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=frozen, text=True).strip()
    if source != manifest.corpus.software_freeze_sha:
        raise ValueError("prerequisites must be checked in exact frozen checkout")
    if subprocess.check_output(["git", "status", "--porcelain"], cwd=frozen, text=True).strip():
        raise ValueError("frozen checkout has source modifications")
    verify_corpus_sources(state / "inputs", manifest.corpus)
    if (
        hashlib.sha256(_bounded_source(state / "inputs/target-schedule.json")).hexdigest()
        != manifest.partial_plan.target_schedule_sha256
    ):
        raise ValueError("original full target changed")
    # The admission affordability snapshot is historical; current accounting must extend it.
    pilot = verify_evaluation_prerequisites(frozen, manifest, corpus_root=state / "inputs")
    ledger = ProviderBudgetLedger(cost, manifest.budget)
    snapshot = ledger.snapshot()
    if setup_recovery and digest(snapshot) != setup_claim["current_budget_snapshot_digest"]:
        raise ValueError("provider cost history changed after failed startup; do not resume setup")
    prior_snapshot = _private(
        BudgetSnapshot,
        state / "execution/cost-snapshot.json",
        previous.final_budget_snapshot_digest,
        max_bytes=16_777_216,
    )
    verify_ledger_extension(pilot, snapshot)
    verify_ledger_extension(prior_snapshot, snapshot)
    _reproduce_admitted_rows(
        state_dir=state, batch=previous, admission=admission, manifest=manifest
    )
    remaining = verify_prior_population(state, manifest, admission, previous)
    remaining_runs = {c.run_id for c in previous.cells if c.scheduled_cell_id in remaining}
    remaining_trials = {
        c.trial_attempt_id for c in previous.cells if c.scheduled_cell_id in remaining
    }
    if any(
        r.run_id in remaining_runs or r.trial_attempt_id in remaining_trials
        for r in snapshot.reservations
    ):
        raise ValueError("never-claimed cell already has a provider cost reservation")
    for name, expected in (
        ("workflows.yaml", manifest.workflow_file_sha256),
        ("risk_policy.yaml", manifest.risk_file_sha256),
        ("development-entitlements.json", manifest.entitlement_policy_sha256),
    ):
        if hashlib.sha256(_bounded_source(state / "inputs/config" / name)).hexdigest() != expected:
            raise ValueError("frozen policy changed")
    if setup_recovery and remaining != setup_claim["never_claimed_cell_ids"]:
        raise ValueError("a study cell changed since startup was claimed")
    limits = manifest.partial_plan.spending_limits
    spent = study_spending(snapshot, limits.study_id)
    envelope = len(remaining) * limits.max_trial_micro_usd
    if envelope > min(snapshot.remaining_micro_usd, limits.ceiling_micro_usd - spent):
        raise ValueError("remaining exact admitted cells exceed original project/study caps")
    from least_privilege_agent.deployment.container_image import runtime_image_digest

    if runtime_image_digest() != admission.runtime_image_digest:
        raise ValueError("actual runtime image changed")
    proof = {
        "scope": "AUTHORIZED_NEVER_CLAIMED_CELL_CONTINUATION",
        "original_batch_sha256": args.batch_sha256,
        "admission_sha256": args.admission_sha256,
        "manifest_sha256": admission.manifest_sha256,
        "software_freeze_sha": source,
        "operator_protocol_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "carried_attempts": len(previous.cells) - len(remaining),
        "never_claimed_cell_ids": remaining,
        "remaining_trial_envelope_micro_usd": envelope,
        "study_accounted_micro_usd": spent,
        "current_budget_snapshot_digest": digest(snapshot),
        "retry_permission": False,
        "historical_batch_preserved": True,
    }
    print(json.dumps({k: v for k, v in proof.items() if k != "never_claimed_cell_ids"}), flush=True)
    if not args.execute:
        return
    if args.credential is None:
        raise ValueError("execution requires local credential file")
    load_api_key(args.credential.absolute())
    # This claim is global to the original admission, not just an output path.
    # O_EXCL publication prevents competing continuations with different directories.
    if setup_recovery:
        recovery = dict(
            proof,
            original_continuation_claim_sha256=args.continuation_claim_sha256,
            original_protocol_sha256=setup_claim["operator_protocol_sha256"],
            scope="ZERO_NEW_TRIALS_STARTUP_COMPLETION",
        )
        publish_private_inventory(
            dict,
            recovery,
            state / "setup-recovery-claim.json",
            max_bytes=1_048_576,
            max_values=10000,
        )
        output.rename(output.parent / "setup-failure-state")
    else:
        publish_private_inventory(
            dict,
            dict(proof, output_directory=str(output)),
            state / "continuation-claim.json",
            max_bytes=1_048_576,
            max_values=10000,
        )
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    publish_private_inventory(
        dict, proof, output / "continuation.json", max_bytes=1_048_576, max_values=10000
    )
    inputs_custody = {}
    for name in ("manifest.json", "admission.json"):
        copy_private_file(state / name, output / name, inputs_custody, output)
    for name in ("inputs", "principal-catalogs", "corpus-admission"):
        copy_private_tree(state / name, output / name, inputs_custody, output)
    publish_private_inventory(
        dict, inputs_custody, output / "input-custody.json", max_bytes=1_048_576, max_values=100000
    )
    execute_continuation(
        state_dir=state,
        admission_sha256=args.admission_sha256,
        cost_directory=cost,
        credential_path=args.credential.absolute(),
        admission=admission,
        manifest=manifest,
        previous=previous,
        output=output,
    )
    if (
        hashlib.sha256(_bounded_source(state / "execution/results.json")).hexdigest()
        != args.batch_sha256
    ):
        raise ValueError("original batch changed during continuation")


def study_spending(snapshot, study_id):
    ids = {
        r.attempt_id
        for r in snapshot.reservations
        if getattr(getattr(r, "spending_limits", None), "study_id", None) == study_id
    }
    resolved = {r.attempt_id for r in (*snapshot.settlements, *snapshot.upper_bounds)}
    return (
        sum(r.actual_micro_usd for r in snapshot.settlements if r.attempt_id in ids)
        + sum(r.maximum_micro_usd for r in snapshot.upper_bounds if r.attempt_id in ids)
        + sum(r.reserved_micro_usd for r in snapshot.reservations if r.attempt_id in ids - resolved)
    )


@contextmanager
def admission_lock(state):
    info = state.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise ValueError("original admission state must be an owned private directory")
    fd = os.open(
        state / ".continuation.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600
    )
    try:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("continuation lock must be an owned private regular file")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def copy_private_file(source, target, custody, output):
    info = source.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise ValueError("carried custody must contain owned private regular files")
    raw = _bounded_source(source, max_bytes=67_108_864)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    custody[str(target.relative_to(output))] = hashlib.sha256(raw).hexdigest()


def copy_private_tree(source, target, custody, output):
    info = source.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or stat.S_IMODE(info.st_mode) & 0o022
    ):
        raise ValueError("carried custody directories must be owned and not writable by others")
    target.mkdir(mode=0o700, exist_ok=False)
    for path in sorted(source.iterdir()):
        if stat.S_ISDIR(path.lstat().st_mode):
            copy_private_tree(path, target / path.name, custody, output)
        else:
            copy_private_file(path, target / path.name, custody, output)


if __name__ == "__main__":
    main()
