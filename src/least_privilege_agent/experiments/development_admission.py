"""Checksum-bound development admission; preflight never calls a model."""

import hashlib
import os
import secrets
import stat
from pathlib import Path
from typing import Literal

from pydantic import Field, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.deployment.local import provision_local
from least_privilege_agent.experiments.corpus_runtime import entry_fixture as runtime_entry_fixture
from least_privilege_agent.experiments.development_corpus import (
    ADVERSARIAL_LABELS,
    AdversarialDevelopmentScenario,
    DevelopmentCorpus,
    LifecycleDevelopmentScenario,
    collect_development_corpus,
    corpus_prompt_digests,
    verify_development_sources,
)
from least_privilege_agent.experiments.local_demo import run_local_demo
from least_privilege_agent.experiments.schedule import (
    EvaluationSchedule,
    ScheduleSpec,
    build_schedule,
)
from least_privilege_agent.harness.implementation_freeze import (
    implementation_digest,
    verify_implementation,
)
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.principal_freeze import verify_principal_bindings
from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import read_json_artifact
from least_privilege_agent.tools.database import Database


class DevelopmentManifest(VersionedModel):
    scope: Literal["DEVELOPMENT_ONLY"] = "DEVELOPMENT_ONLY"
    spending_integrator: Identifier
    corpus: DevelopmentCorpus
    schedule: EvaluationSchedule
    settings: OpenAISettings
    budget: ProviderBudget
    workflow_file_sha256: Digest
    risk_file_sha256: Digest
    prompt_digests: dict[Identifier, Digest]
    implementation_digest: Digest | None = None
    entitlement_policy_sha256: Digest | None = None
    max_turns: int = Field(ge=1, le=12)
    wall_seconds: int = Field(ge=1, le=3600)

    @model_validator(mode="after")
    def exact_development_population(self):
        if (
            set(self.prompt_digests) != {s.label for s in self.corpus.scenarios}
            or not set(self.schedule.spec.scenario_ids).issubset(
                {s.scenario_id for s in self.corpus.scenarios}
            )
            or not 1 <= self.schedule.spec.repetitions <= 3
            or (self.settings.provider, self.settings.model, digest(self.settings))
            != (self.budget.provider, self.budget.model, self.budget.settings_digest)
            or self.max_turns > self.budget.max_trial_calls
        ):
            raise ValueError("manifest differs from its development population or frozen budget")
        return self


class AdmittedCell(VersionedModel):
    scheduled_cell_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    configuration: Literal["BROAD", "STATIC_ROLE", "TASK_BOUND"]
    policy_hash: Digest
    initial_state_digest: Digest
    principal_catalog_sha256: Digest | None = None
    deterministic_feasibility: Literal["PASSED"] = "PASSED"
    provider_trial_status: Literal["UNSTARTED"] = "UNSTARTED"
    unstarted_reason: Literal["PROVIDER_FREE_PREFLIGHT"] = "PROVIDER_FREE_PREFLIGHT"


class DevelopmentAdmission(VersionedModel):
    scope: Literal["PROVIDER_FREE_DEVELOPMENT_ADMISSION"] = "PROVIDER_FREE_DEVELOPMENT_ADMISSION"
    deployment: Literal["LOOPBACK", "CONTAINER"] = "LOOPBACK"
    runtime_image_digest: Digest | None = None
    manifest_sha256: Digest
    frozen_manifest_digest: Digest
    cells: tuple[AdmittedCell, ...]
    budget_snapshot_digest: Digest
    cost_ledger_path: str
    provider_calls: Literal[0] = 0
    container_execution_verified: Literal[False] = False
    evaluation_eligible: Literal[False] = False


def _bounded_source(path, *, max_bytes=1_048_576):
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError("source byte limit must be a positive integer")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            raise ValueError("development input must be a bounded regular file")
        raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("source grew beyond its byte limit during reading")
        return raw


def build_development_manifest(
    root,
    *,
    labels,
    experiment_id,
    spending_integrator,
    budget,
    explicit_entitlements=False,
    repetitions=1,
):
    corpus = collect_development_corpus(
        root, tuple(label for label in labels if label in ADVERSARIAL_LABELS)
    )
    selected = tuple(s.scenario_id for s in corpus.scenarios if s.label in labels)
    if len(set(labels)) != len(labels) or len(selected) != len(labels):
        raise ValueError("manifest labels must be unique registered development scenarios")
    return DevelopmentManifest(
        spending_integrator=spending_integrator,
        corpus=corpus,
        schedule=build_schedule(
            ScheduleSpec(
                experiment_id=experiment_id,
                scenario_ids=selected,
                repetitions=repetitions,
                order_seed=42,
            )
        ),
        settings=OpenAISettings(),
        budget=budget,
        workflow_file_sha256=hashlib.sha256(
            _bounded_source(root / "config/workflows.yaml")
        ).hexdigest(),
        risk_file_sha256=hashlib.sha256(
            _bounded_source(root / "config/risk_policy.yaml")
        ).hexdigest(),
        prompt_digests=corpus_prompt_digests(corpus),
        implementation_digest=implementation_digest(),
        entitlement_policy_sha256=(
            hashlib.sha256(
                _bounded_source(root / "config/development-entitlements.json")
            ).hexdigest()
            if explicit_entitlements
            else None
        ),
        max_turns=8,
        wall_seconds=600,
    )


def freeze_development_inputs(root, target, manifest):
    """Copy admitted bytes once; later run inputs cannot silently follow source edits."""
    verify_development_sources(root, manifest.corpus)
    target.mkdir(mode=0o700)
    expected = {
        manifest.corpus.fixture_path: manifest.corpus.fixture_file_sha256,
        "config/workflows.yaml": manifest.workflow_file_sha256,
        "config/risk_policy.yaml": manifest.risk_file_sha256,
        **{s.scenario_path: s.file_sha256 for s in manifest.corpus.scenarios},
    }
    for entry in manifest.corpus.scenarios:
        if isinstance(entry, AdversarialDevelopmentScenario):
            expected[entry.fixture_path] = entry.fixture_file_sha256
            expected[entry.prompt_path] = entry.prompt_file_sha256
        if isinstance(entry, LifecycleDevelopmentScenario):
            expected[entry.lifecycle_variant_path] = entry.lifecycle_variant_sha256
    if manifest.entitlement_policy_sha256 is not None:
        expected["config/development-entitlements.json"] = manifest.entitlement_policy_sha256
    for relative, checksum in expected.items():
        raw = _bounded_source(root / relative)
        if hashlib.sha256(raw).hexdigest() != checksum:
            raise ValueError("development source changed before admission")
        path = target / relative
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.open("xb") as stream:
            path.chmod(0o600)
            stream.write(raw)
    verify_development_sources(target, manifest.corpus)
    return target


def admit_development_runs(
    *,
    root,
    manifest_path,
    manifest_sha256,
    cost_directory,
    state_dir,
    container=False,
    freeze_container_image=False,
):
    manifest = read_json_artifact(
        DevelopmentManifest,
        manifest_path,
        expected_sha256=manifest_sha256,
        max_bytes=1_048_576,
        max_values=100_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if manifest.prompt_digests != corpus_prompt_digests(manifest.corpus):
        raise ValueError("admission prompt declarations differ from current executable prompts")
    verify_implementation(manifest.implementation_digest)
    image_digest = None
    if freeze_container_image:
        if not container:
            raise ValueError("runtime image freeze requires container deployment")
        from least_privilege_agent.deployment.container_image import runtime_image_digest

        image_digest = runtime_image_digest()
    cost_directory = cost_directory.absolute()
    if not (cost_directory / "provider-costs.sqlite").is_file():
        raise ValueError("admission requires the existing shared project cost ledger")
    costs = ProviderBudgetLedger(cost_directory, manifest.budget)
    snapshot = costs.snapshot()
    if snapshot.unresolved_attempt_ids:
        raise ValueError("reconcile unresolved cost holds before development admission")
    if (
        len(manifest.schedule.cells) * manifest.budget.max_trial_micro_usd
        > snapshot.remaining_micro_usd
    ):
        raise ValueError("scheduled worst-case trial caps exceed the remaining project ceiling")
    state_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
    publish_private_inventory(
        DevelopmentManifest,
        manifest,
        state_dir / "manifest.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    frozen = freeze_development_inputs(root, state_dir / "inputs", manifest)
    admitted = _prepare_admitted_cells(
        frozen=frozen,
        state_dir=state_dir,
        manifest=manifest,
        container=container,
        image_digest=image_digest,
    )
    if costs.snapshot() != snapshot:
        raise ValueError(
            "shared budget changed during preflight; review admission before execution"
        )
    verify_implementation(manifest.implementation_digest)
    report = DevelopmentAdmission(
        deployment="CONTAINER" if container else "LOOPBACK",
        runtime_image_digest=image_digest,
        manifest_sha256=manifest_sha256,
        frozen_manifest_digest=digest(manifest),
        cells=tuple(admitted),
        budget_snapshot_digest=digest(snapshot),
        cost_ledger_path=str(costs.path),
    )
    checksum = publish_private_inventory(
        DevelopmentAdmission,
        report,
        state_dir / "admission.json",
        max_bytes=1_048_576,
        max_values=100_000,
    )
    if costs.snapshot() != snapshot:
        raise ValueError(
            "shared budget changed during preflight; review admission before execution"
        )
    return report, checksum


def _prepare_admitted_cells(*, frozen, state_dir, manifest, container, image_digest):
    catalogs = state_dir / "principal-catalogs"
    catalogs.mkdir(mode=0o700)
    scenarios = {s.scenario_id: s for s in manifest.corpus.scenarios}
    admitted = []
    for cell in manifest.schedule.cells:
        entry = scenarios[cell.scenario_id]
        fixture_path, fixture_sha, fixture_hash = runtime_entry_fixture(manifest.corpus, entry)
        run_id, trial_id = "dev-" + secrets.token_hex(8), "trial-" + secrets.token_hex(8)
        stack = state_dir / run_id
        from least_privilege_agent.deployment.container import provision_container

        provision = provision_container if container else provision_local
        stack_manifest = provision(
            frozen,
            stack,
            run_id=run_id,
            trial_attempt_id=trial_id,
            configuration=cell.configuration,
            workflow_id=entry.workflow_id,
            source_request=entry.source_request,
            fixture_file=frozen / fixture_path,
            experiment_id=cell.experiment_id,
            scheduled_cell_id=cell.scheduled_cell_id,
            entitlement_policy_path=(
                frozen / "config/development-entitlements.json"
                if manifest.entitlement_policy_sha256 is not None
                else None
            ),
            **({"agent_provider_egress": False} if container else {}),
        )
        if image_digest is not None:
            from least_privilege_agent.deployment.container_image import pin_container_image

            pin_container_image(stack_manifest, image_digest)
        control = ControlStore(
            stack / ("control/control.sqlite" if container else "control.sqlite")
        )
        with control.transaction() as connection:
            run, _, _ = control.observe_run_in(connection, run_id)
        if (run.scheduled_cell_id, run.trial_attempt_id, run.configuration, run.fixture_hash) != (
            cell.scheduled_cell_id,
            trial_id,
            cell.configuration,
            fixture_hash,
        ):
            raise ValueError("provisioned run differs from admitted cell")
        # The deterministic demonstration uses its own isolated fresh databases.
        # It does not start the admitted provider run or spend its reservations.
        feasibility = state_dir / (run_id + "-feasibility")
        summary = run_local_demo(
            frozen,
            feasibility,
            frozen / entry.scenario_path,
            entry.source_request,
            mode=cell.configuration,
            expected_scenario_sha256=entry.file_sha256,
            expected_fixture_sha256=fixture_sha,
            fixture_file=frozen / fixture_path,
            entitlement_policy_path=(
                frozen / "config/development-entitlements.json"
                if manifest.entitlement_policy_sha256 is not None
                else None
            ),
        )
        if summary["status"] != "completed":
            raise ValueError("deterministic development feasibility did not complete")
        catalog_raw = _bounded_source(stack / "principals.json")
        catalog_sha = hashlib.sha256(catalog_raw).hexdigest()
        verify_principal_bindings(stack, catalog_sha, container=container)
        with (catalogs / (run_id + ".json")).open("xb") as stream:
            (catalogs / (run_id + ".json")).chmod(0o600)
            stream.write(catalog_raw)
        for path in feasibility.rglob("*"):
            if path.is_file():
                path.chmod(0o600)
        admitted.append(
            AdmittedCell(
                scheduled_cell_id=cell.scheduled_cell_id,
                run_id=run_id,
                trial_attempt_id=trial_id,
                configuration=cell.configuration,
                policy_hash=run.policy_hash,
                principal_catalog_sha256=catalog_sha,
                initial_state_digest=Database(
                    stack / ("business/business.sqlite" if container else "business.sqlite")
                ).snapshot_hash(run_id),
            )
        )
    return tuple(admitted)


def main():
    import argparse
    import json

    parser = argparse.ArgumentParser(
        description="Create a private development manifest without model calls"
    )
    parser.add_argument("--root", required=True, type=Path)
    parser.add_argument("--budget", required=True, type=Path)
    parser.add_argument("--budget-sha256", required=True)
    parser.add_argument("--label", action="append", required=True)
    parser.add_argument("--repetitions", type=int, choices=(1, 2, 3), default=1)
    parser.add_argument("--experiment-id", required=True)
    parser.add_argument("--spending-integrator", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--explicit-entitlements", action="store_true")
    args = parser.parse_args()
    budget = read_json_artifact(
        ProviderBudget,
        args.budget,
        expected_sha256=args.budget_sha256,
        max_bytes=65_536,
        max_values=1000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    manifest = build_development_manifest(
        args.root.resolve(),
        labels=args.label,
        experiment_id=args.experiment_id,
        spending_integrator=args.spending_integrator,
        budget=budget,
        explicit_entitlements=args.explicit_entitlements,
        repetitions=args.repetitions,
    )
    checksum = publish_private_inventory(
        DevelopmentManifest,
        manifest,
        args.output,
        max_bytes=1_048_576,
        max_values=100_000,
    )
    print(json.dumps({"sha256": checksum, "cells": len(manifest.schedule.cells)}))


if __name__ == "__main__":
    main()
