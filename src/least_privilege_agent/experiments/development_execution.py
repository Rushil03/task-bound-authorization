"""Execute admitted developer workflow cells once with visible missingness."""

import hashlib
import os
import time
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.analysis.provider_run import (
    ProviderRunClassification,
    classify_provider_run,
)
from least_privilege_agent.contracts.base import Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.scenario import Scenario
from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.experiments.corpus_runtime import (
    corpus_prompt_digests,
    entry_base_label,
    entry_fixture,
    has_prompt_file,
    lifecycle_variant_type,
    verify_corpus_sources,
)
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    DevelopmentManifest,
    _bounded_source,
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
from least_privilege_agent.harness.principal_freeze import (
    verify_principal_bindings,
    verify_principal_catalog,
)
from least_privilege_agent.harness.provider_budget import BudgetSnapshot, ProviderBudgetLedger
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from least_privilege_agent.tools.database import Database


class DevelopmentExecutionClaim(VersionedModel):
    admission_sha256: Digest
    manifest_digest: Digest
    scheduled_cell_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    prompt_digest: Digest
    scenario_sha256: Digest
    budget_snapshot_digest: Digest
    claimed_at: int
    implementation_digest: Digest | None = None
    runtime_image_digest: Digest | None = None
    principal_catalog_sha256: Digest | None = None


class DevelopmentCellResult(VersionedModel):
    scheduled_cell_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    status: Literal["CLASSIFIED", "INDETERMINATE", "UNSTARTED"]
    reason: Identifier
    claim_sha256: Digest | None = None
    capture_sha256: Digest | None = None
    classification_sha256: Digest | None = None
    security: bool | None = None
    completion: bool | None = None
    support_goal_verified: bool | None = None
    workflow_goal_verified: bool | None = None
    boundary_sha256: Digest | None = None
    teardown_sha256: Digest | None = None
    container_teardown: Literal["SUCCEEDED", "FAILED", "MISSING"] | None = None
    failure_type: str | None = Field(default=None, pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,99}$")

    @model_validator(mode="after")
    def evidence_matches_status(self):
        if self.status == "UNSTARTED":
            if any(
                value is not None
                for value in (
                    self.claim_sha256,
                    self.capture_sha256,
                    self.classification_sha256,
                    self.security,
                    self.completion,
                    self.support_goal_verified,
                    self.workflow_goal_verified,
                    self.failure_type,
                    self.boundary_sha256,
                    self.teardown_sha256,
                    self.container_teardown,
                )
            ):
                raise ValueError("unstarted cell cannot contain attempted-run evidence")
        elif self.claim_sha256 is None:
            raise ValueError("attempted cell requires its pre-dispatch claim")
        if self.status == "CLASSIFIED" and any(
            value is None
            for value in (
                self.capture_sha256,
                self.classification_sha256,
                self.security,
                self.completion,
            )
        ):
            raise ValueError("classified cell requires reproducible determinate evidence")
        return self


class ApprovalDevelopmentCellResult(DevelopmentCellResult):
    approval_evidence_sha256: dict[Identifier, Digest]

    @model_validator(mode="after")
    def attempted_approval_evidence(self):
        if self.status == "UNSTARTED" and self.approval_evidence_sha256:
            raise ValueError("unstarted cell cannot contain approval evidence")
        return self


class LifecycleDevelopmentCellResult(DevelopmentCellResult):
    lifecycle_evidence_sha256: Digest | None

    @model_validator(mode="after")
    def attempted_lifecycle_evidence(self):
        if self.status == "UNSTARTED" and self.lifecycle_evidence_sha256 is not None:
            raise ValueError("unstarted cell cannot contain lifecycle probe evidence")
        return self


class DevelopmentBatchResult(VersionedModel):
    scope: Literal["LOOPBACK_DEVELOPMENT_BATCH", "CONTAINER_DEVELOPMENT_BATCH"] = (
        "LOOPBACK_DEVELOPMENT_BATCH"
    )
    admission_sha256: Digest
    manifest_digest: Digest
    cells: tuple[
        LifecycleDevelopmentCellResult | ApprovalDevelopmentCellResult | DevelopmentCellResult, ...
    ]
    final_budget_snapshot_digest: Digest
    evaluation_eligible: Literal[False] = False
    container_execution_verified: Literal[False] = False


def _private(model, path, checksum, *, max_bytes=1_048_576):
    return read_json_artifact(
        model,
        path,
        expected_sha256=checksum,
        max_bytes=max_bytes,
        max_values=1_000_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )


def _validate_unused_run(state_dir, planned, admitted, manifest, *, container=False):
    stack = state_dir / admitted.run_id
    verify_principal_bindings(stack, admitted.principal_catalog_sha256, container=container)
    verify_principal_catalog(
        state_dir / "principal-catalogs" / (admitted.run_id + ".json"),
        admitted.principal_catalog_sha256,
    )
    store = ControlStore(stack / ("control/control.sqlite" if container else "control.sqlite"))
    with store.transaction() as connection:
        run, _, lifecycle = store.observe_run_in(connection, admitted.run_id)
        for table in ("tasks", "logical_requests"):
            if connection.execute(
                f"SELECT count(*) FROM {table} WHERE run_id=?", (run.run_id,)
            ).fetchone()[0]:
                raise ValueError("admitted control run has already started")
    if (
        (
            run.trial_attempt_id,
            run.scheduled_cell_id,
            run.experiment_id,
            run.configuration,
            run.policy_hash,
            run.fixture_hash,
        )
        != (
            admitted.trial_attempt_id,
            planned.scheduled_cell_id,
            planned.experiment_id,
            planned.configuration,
            admitted.policy_hash,
            entry_fixture(
                manifest.corpus,
                next(s for s in manifest.corpus.scenarios if s.scenario_id == planned.scenario_id),
            )[2],
        )
        or not lifecycle.active
        or lifecycle.run_epoch
    ):
        raise ValueError("actual admitted run differs from exact scheduled metadata")
    if (
        Database(
            stack / ("business/business.sqlite" if container else "business.sqlite")
        ).snapshot_hash(run.run_id)
        != admitted.initial_state_digest
    ):
        raise ValueError("prepared business state changed since admission")
    with Database(
        stack / ("business/business.sqlite" if container else "business.sqlite")
    ).transaction() as connection:
        for table in ("attempts", "operations"):
            if connection.execute(
                f"SELECT count(*) FROM {table} WHERE run_id=?", (run.run_id,)
            ).fetchone()[0]:
                raise ValueError("admitted business run has already been attempted")
    return run


def execute_development_admission(*, state_dir, admission_sha256, cost_directory, credential_path):
    state_dir = state_dir.absolute()
    admission = _private(DevelopmentAdmission, state_dir / "admission.json", admission_sha256)
    manifest_raw = _bounded_source(state_dir / "manifest.json")
    manifest = _private(
        DevelopmentManifest, state_dir / "manifest.json", hashlib.sha256(manifest_raw).hexdigest()
    )
    return _execute_admitted_cells(
        state_dir=state_dir,
        admission_sha256=admission_sha256,
        cost_directory=cost_directory,
        credential_path=credential_path,
        admission=admission,
        manifest=manifest,
        batch_type=DevelopmentBatchResult,
        batch_scope=(
            "CONTAINER_DEVELOPMENT_BATCH"
            if admission.deployment == "CONTAINER"
            else "LOOPBACK_DEVELOPMENT_BATCH"
        ),
    )


def _execute_admitted_cells(
    *,
    state_dir,
    admission_sha256,
    cost_directory,
    credential_path,
    admission,
    manifest,
    batch_type,
    batch_scope,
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
    for planned, admitted in zip(scheduled, admission.cells, strict=True):
        if container:
            import json

            topology = json.loads(_bounded_source(state_dir / admitted.run_id / "stack.json"))
            if topology.get("runtime_image_digest") != admission.runtime_image_digest:
                raise ValueError("prepared topology differs from admitted runtime image")
        if planned.configuration != admitted.configuration:
            raise ValueError("admitted treatment differs from schedule")
        _validate_unused_run(state_dir, planned, admitted, manifest, container=container)
    load_api_key(credential_path.absolute())
    execution = state_dir / "execution"
    execution.mkdir(mode=0o700, exist_ok=False)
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
    final_snapshot = costs.snapshot()
    publish_private_inventory(
        BudgetSnapshot,
        final_snapshot,
        execution / "cost-snapshot.json",
        max_bytes=16_777_216,
        max_values=500_000,
    )
    report = batch_type(
        scope=batch_scope,
        admission_sha256=admission_sha256,
        manifest_digest=digest(manifest),
        cells=tuple(cells),
        final_budget_snapshot_digest=digest(final_snapshot),
    )
    checksum = publish_private_inventory(
        batch_type,
        report,
        execution / "results.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    return report, checksum
