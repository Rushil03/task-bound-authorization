"""Provider-free preparation of the exactly funded private evaluation cells."""

import hashlib
import os
from pathlib import Path
from typing import Literal

from least_privilege_agent.contracts.base import Digest, VersionedModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.development_admission import (
    AdmittedCell,
    _bounded_source,
    _prepare_admitted_cells,
)
from least_privilege_agent.experiments.evaluation_corpus import freeze_evaluation_sources
from least_privilege_agent.experiments.evaluation_corpus_admission import (
    load_verify_evaluation_corpus_acceptance,
)
from least_privilege_agent.experiments.evaluation_manifest import (
    EvaluationManifest,
    _checkout_path,
    verify_evaluation_entry,
)
from least_privilege_agent.harness.provider_budget import ProviderBudgetLedger
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class EvaluationAdmission(VersionedModel):
    scope: Literal["PROVIDER_FREE_EVALUATION_ADMISSION"] = "PROVIDER_FREE_EVALUATION_ADMISSION"
    deployment: Literal["CONTAINER"] = "CONTAINER"
    runtime_image_digest: Digest
    manifest_sha256: Digest
    frozen_manifest_digest: Digest
    cells: tuple[AdmittedCell, ...]
    budget_snapshot_digest: Digest
    cost_ledger_path: str
    provider_calls: Literal[0] = 0
    container_execution_verified: Literal[False] = False
    evaluation_eligible: Literal[True] = True
    evaluation_authorized: Literal[False] = False


def _copy_private(source, destination, expected=None, *, max_bytes=1_048_576):
    raw = _bounded_source(source, max_bytes=max_bytes)
    if expected is not None and hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError("formal source bytes changed during private freezing")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(raw)


def _retain_acceptance(root, corpus_root, manifest, state_dir):
    proof = next(p for p in manifest.prerequisites if p.phase == "P07")
    proof_root = _checkout_path(root, proof.proof_root)
    gate = read_json_artifact(
        dict,
        _checkout_path(proof_root, proof.gate_path),
        expected_sha256=proof.gate_sha256,
        max_bytes=16_777_216,
        max_values=500_000,
    )
    names = sorted(
        name for name, sha in gate["artifacts"].items() if sha == manifest.corpus_acceptance_sha256
    )
    source = _checkout_path(proof_root, names[0])
    acceptance = load_verify_evaluation_corpus_acceptance(
        source, manifest.corpus_acceptance_sha256, corpus_root, manifest.corpus
    )
    target = state_dir / "corpus-admission"
    target.mkdir(mode=0o700)
    _copy_private(source, target / "acceptance.json", manifest.corpus_acceptance_sha256)
    for row in acceptance.rows:
        for reference in (row.legitimate, row.attack):
            if reference is None:
                continue
            for filename, checksum in (
                ("probe-effects.json", reference.effects_sha256),
                ("summary.json", reference.summary_sha256),
                ("control.sqlite", reference.control_store_sha256),
            ):
                origin = _checkout_path(source.parent, reference.directory + "/" + filename)
                _copy_private(origin, target / reference.directory / filename, checksum)
    from least_privilege_agent.experiments.corpus_potency import retain_calibration
    from least_privilege_agent.experiments.evaluation_corpus_admission import (
        EvaluationCorpusAcceptanceV2,
    )

    if isinstance(acceptance, EvaluationCorpusAcceptanceV2) and acceptance.calibration is not None:
        retain_calibration(source.parent, target, acceptance.calibration)
    load_verify_evaluation_corpus_acceptance(
        target / "acceptance.json",
        manifest.corpus_acceptance_sha256,
        state_dir / "inputs",
        manifest.corpus,
    )


def admit_evaluation_runs(
    *, root, corpus_root, manifest_path, manifest_sha256, cost_directory, state_dir
):
    root, corpus_root, cost_directory, state_dir = map(
        lambda p: Path(p).absolute(), (root, corpus_root, cost_directory, state_dir)
    )
    manifest = read_json_artifact(
        EvaluationManifest,
        Path(manifest_path),
        expected_sha256=manifest_sha256,
        max_bytes=16_777_216,
        max_values=500_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if (
        str(cost_directory / "provider-costs.sqlite") != manifest.cost_ledger_path
        or not (cost_directory / "provider-costs.sqlite").is_file()
    ):
        raise ValueError("formal preflight cannot create or switch the shared cost ledger")
    ledger = ProviderBudgetLedger(cost_directory, manifest.budget)
    verify_evaluation_entry(root=root, corpus_root=corpus_root, manifest=manifest, ledger=ledger)
    snapshot = ledger.snapshot()
    state_dir.mkdir(mode=0o700, exist_ok=False)
    _copy_private(
        Path(manifest_path), state_dir / "manifest.json", manifest_sha256, max_bytes=16_777_216
    )
    freeze_evaluation_sources(corpus_root, state_dir / "inputs", manifest.corpus)
    for relative, checksum in (
        ("config/workflows.yaml", manifest.workflow_file_sha256),
        ("config/risk_policy.yaml", manifest.risk_file_sha256),
        ("config/development-entitlements.json", manifest.entitlement_policy_sha256),
    ):
        _copy_private(_checkout_path(root, relative), state_dir / "inputs" / relative, checksum)
    _copy_private(
        corpus_root / manifest.target_schedule_path,
        state_dir / "inputs" / manifest.target_schedule_path,
        manifest.partial_plan.target_schedule_sha256,
        max_bytes=16_777_216,
    )
    _retain_acceptance(root, corpus_root, manifest, state_dir)
    cells = _prepare_admitted_cells(
        frozen=state_dir / "inputs",
        state_dir=state_dir,
        manifest=manifest,
        container=True,
        image_digest=manifest.runtime_image_digest,
    )
    verify_evaluation_entry(root=root, corpus_root=corpus_root, manifest=manifest, ledger=ledger)
    if ledger.snapshot() != snapshot:
        raise ValueError("shared budget changed during formal provider-free preparation")
    admission = EvaluationAdmission(
        runtime_image_digest=manifest.runtime_image_digest,
        manifest_sha256=manifest_sha256,
        frozen_manifest_digest=digest(manifest),
        cells=cells,
        budget_snapshot_digest=digest(snapshot),
        cost_ledger_path=str(ledger.path),
    )
    sha = publish_private_inventory(
        EvaluationAdmission,
        admission,
        state_dir / "admission.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    if ledger.snapshot() != snapshot:
        raise ValueError("shared budget changed while formal admission was published")
    return admission, sha
