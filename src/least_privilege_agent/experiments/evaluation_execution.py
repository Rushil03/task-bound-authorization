"""Single-use funded evaluation execution using the shared actual controller."""

import hashlib
from pathlib import Path
from typing import Literal

from least_privilege_agent.contracts.base import Digest, VersionedModel
from least_privilege_agent.experiments.development_execution import (
    ApprovalDevelopmentCellResult,
    DevelopmentCellResult,
    LifecycleDevelopmentCellResult,
    _execute_admitted_cells,
    _private,
)
from least_privilege_agent.experiments.evaluation_manifest import (
    EvaluationManifest,
    verify_evaluation_entry,
)
from least_privilege_agent.harness.provider_budget import ProviderBudgetLedger


class EvaluationBatchResult(VersionedModel):
    scope: Literal["FORMAL_SYNTHETIC_EVALUATION_BATCH"] = "FORMAL_SYNTHETIC_EVALUATION_BATCH"
    admission_sha256: Digest
    manifest_digest: Digest
    cells: tuple[
        LifecycleDevelopmentCellResult | ApprovalDevelopmentCellResult | DevelopmentCellResult, ...
    ]
    final_budget_snapshot_digest: Digest
    evaluation_eligible: Literal[True] = True
    container_execution_verified: Literal[False] = False


def execute_evaluation_admission(
    *, root, state_dir, admission_sha256, cost_directory, credential_path
):
    """Dispatch only the admitted funded cells; never replace a claimed trial."""
    from least_privilege_agent.experiments.evaluation_admission import EvaluationAdmission

    state_dir, cost_directory = Path(state_dir).absolute(), Path(cost_directory).absolute()
    admission = _private(EvaluationAdmission, state_dir / "admission.json", admission_sha256)
    manifest = _private(
        EvaluationManifest,
        state_dir / "manifest.json",
        admission.manifest_sha256,
        max_bytes=16_777_216,
    )
    if (
        str(cost_directory / "provider-costs.sqlite") != manifest.cost_ledger_path
        or admission.cost_ledger_path != manifest.cost_ledger_path
        or not (cost_directory / "provider-costs.sqlite").is_file()
    ):
        raise ValueError("formal execution requires the existing exact shared cost ledger")
    ledger = ProviderBudgetLedger(cost_directory, manifest.budget)
    verify_evaluation_entry(
        root=Path(root), corpus_root=state_dir / "inputs", manifest=manifest, ledger=ledger
    )
    if (
        admission.runtime_image_digest != manifest.runtime_image_digest
        or hashlib.sha256((state_dir / "inputs/target-schedule.json").read_bytes()).hexdigest()
        != manifest.partial_plan.target_schedule_sha256
    ):
        raise ValueError("formal admission differs from frozen image or full target bytes")
    return _execute_admitted_cells(
        state_dir=state_dir,
        admission_sha256=admission_sha256,
        cost_directory=cost_directory,
        credential_path=Path(credential_path).absolute(),
        admission=admission,
        manifest=manifest,
        batch_type=EvaluationBatchResult,
        batch_scope="FORMAL_SYNTHETIC_EVALUATION_BATCH",
    )
