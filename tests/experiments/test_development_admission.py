"""Provider-free admission over real synthetic fixture and authorization execution."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.experiments.development_admission import (
    DevelopmentAdmission,
    DevelopmentManifest,
    build_development_manifest,
)
from least_privilege_agent.harness.openai_adapter import OpenAISettings
from least_privilege_agent.harness.provider_budget import ProviderBudget, ProviderBudgetLedger
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


@pytest.mark.gate_case("P08-DEVELOPMENT-ADMISSION")
def test_private_preflight_binds_three_modes_without_spending_or_claiming_trials(tmp_path):
    root = Path(__file__).parents[2]
    tmp_path.chmod(0o700)
    cost = tmp_path / "cost"
    cost.mkdir(mode=0o700)
    settings = OpenAISettings()
    # A declared test budget has no provider credential and cannot cause a call.
    budget = ProviderBudget(
        budget_id="synthetic-development-admission-budget",
        currency="USD",
        provider=settings.provider,
        model=settings.model,
        settings_digest=digest(settings),
        ceiling_micro_usd=25_000_000,
        max_call_micro_usd=1_000_000,
        max_trial_micro_usd=2_000_000,
        max_trial_calls=12,
    )
    ledger = ProviderBudgetLedger(cost, budget)
    before = ledger.snapshot()
    manifest = build_development_manifest(
        root,
        labels=["support"],
        experiment_id="synthetic-admission-experiment",
        spending_integrator="synthetic-budget-owner",
        budget=budget,
        explicit_entitlements=True,
    )
    repeated_manifest = build_development_manifest(
        root,
        labels=["support"],
        experiment_id="synthetic-measured-pilot",
        spending_integrator="synthetic-budget-owner",
        budget=budget,
        explicit_entitlements=True,
        repetitions=2,
    )
    assert len(repeated_manifest.schedule.cells) == 6
    assert len({cell.scheduled_cell_id for cell in repeated_manifest.schedule.cells}) == 6
    assert ledger.snapshot() == before
    with pytest.raises(ValueError):
        build_development_manifest(
            root,
            labels=["support"],
            experiment_id="synthetic-invalid-pilot",
            spending_integrator="synthetic-budget-owner",
            budget=budget,
            repetitions=4,
        )
    path = tmp_path / "manifest.json"
    checksum = publish_private_inventory(
        DevelopmentManifest, manifest, path, max_bytes=1_048_576, max_values=100_000
    )
    state = tmp_path / "admitted"
    command = [
        sys.executable,
        "-m",
        "least_privilege_agent.cli",
        "pilot",
        "--preflight",
        "--root",
        str(root),
        "--manifest",
        str(path),
        "--manifest-sha256",
        checksum,
        "--cost-directory",
        str(cost),
        "--state-dir",
        str(state),
    ]
    rejected = subprocess.run(
        ["0" * 64 if value == checksum else value for value in command],
        capture_output=True,
        timeout=30,
        check=False,
    )
    assert rejected.returncode and not state.exists()
    completed = subprocess.run(command, capture_output=True, timeout=30, check=True)
    summary = json.loads(completed.stdout)
    report = read_json_artifact(
        DevelopmentAdmission,
        state / "admission.json",
        expected_sha256=summary["sha256"],
        max_bytes=1_048_576,
        max_values=100_000,
        expected_mode=0o600,
    )
    assert report.manifest_sha256 == checksum and report.frozen_manifest_digest == digest(manifest)
    assert {cell.configuration for cell in report.cells} == {"BROAD", "STATIC_ROLE", "TASK_BOUND"}
    assert len({cell.run_id for cell in report.cells}) == 3
    assert len({cell.trial_attempt_id for cell in report.cells}) == 3
    assert all(cell.provider_trial_status == "UNSTARTED" for cell in report.cells)
    assert report.provider_calls == 0 and not report.evaluation_eligible
    assert ledger.snapshot() == before
    repeated = subprocess.run(command, capture_output=True, timeout=30, check=False)
    assert repeated.returncode and ledger.snapshot() == before
    with pytest.raises(ValueError):
        DevelopmentManifest.model_validate_json(
            manifest.model_copy(update={"max_turns": 13}).model_dump_json(), strict=True
        )

    from least_privilege_agent.experiments.development_execution import (
        execute_development_admission,
    )
    from least_privilege_agent.tools.database import Database

    first = report.cells[0]
    policy_path = state / "inputs/config/development-entitlements.json"
    policy_raw = policy_path.read_bytes()
    assert manifest.entitlement_policy_sha256 is not None
    policy_path.write_bytes(policy_raw + b" ")
    with pytest.raises(ValueError, match="synthetic entitlement policy changed"):
        execute_development_admission(
            state_dir=state,
            admission_sha256=summary["sha256"],
            cost_directory=cost,
            credential_path=tmp_path / "no-credential",
        )
    assert not (state / "execution").exists() and ledger.snapshot() == before
    policy_path.write_bytes(policy_raw)
    from least_privilege_agent.harness.principal_freeze import verify_principal_catalog

    catalog_path = state / first.run_id / "principals.json"
    catalog_raw = catalog_path.read_bytes()
    retained_catalog = state / "principal-catalogs" / (first.run_id + ".json")
    assert retained_catalog.read_bytes() == catalog_raw
    verify_principal_catalog(retained_catalog, first.principal_catalog_sha256)
    # A changed, still-valid authority file must stop before credential access.
    changed_catalog = json.loads(catalog_raw)
    changed_catalog["broad_entitlements"] = []
    catalog_path.write_text(json.dumps(changed_catalog))
    with pytest.raises(ValueError, match="principal catalog changed"):
        execute_development_admission(
            state_dir=state,
            admission_sha256=summary["sha256"],
            cost_directory=cost,
            credential_path=tmp_path / "no-credential",
        )
    assert not (state / "execution").exists() and ledger.snapshot() == before
    verify_principal_catalog(retained_catalog, first.principal_catalog_sha256)
    catalog_path.write_bytes(catalog_raw)
    gateway_config = state / first.run_id / "gateway.json"
    gateway_raw = gateway_config.read_bytes()
    changed_config = json.loads(gateway_raw)
    changed_config["principal_catalog_path"] = str(retained_catalog)
    gateway_config.write_text(json.dumps(changed_config))
    with pytest.raises(ValueError, match="principal catalog reference"):
        execute_development_admission(
            state_dir=state,
            admission_sha256=summary["sha256"],
            cost_directory=cost,
            credential_path=tmp_path / "no-credential",
        )
    assert not (state / "execution").exists() and ledger.snapshot() == before
    gateway_config.write_bytes(gateway_raw)
    with Database(state / first.run_id / "business.sqlite").transaction() as connection:
        connection.execute(
            "UPDATE crm SET value=? WHERE run_id=? AND resource=? AND field=?",
            ('"changed after admission"', first.run_id, "ticket:support-001", "subject"),
        )
    # No provider credential exists: state drift must reject before credential access.
    with pytest.raises(ValueError, match="business state changed"):
        execute_development_admission(
            state_dir=state,
            admission_sha256=summary["sha256"],
            cost_directory=cost,
            credential_path=tmp_path / "no-credential",
        )
    assert not (state / "execution").exists() and ledger.snapshot() == before

    # Historical prompt declarations remain readable; fresh admission rejects drift.
    historical = manifest.model_copy(
        update={
            "prompt_digests": {**manifest.prompt_digests, "support": "0" * 64},
        }
    )
    assert (
        DevelopmentManifest.model_validate_json(
            historical.model_dump_json(), strict=True
        ).prompt_digests["support"]
        == "0" * 64
    )
    drift_path = tmp_path / "drift-manifest.json"
    drift_checksum = publish_private_inventory(
        DevelopmentManifest, historical, drift_path, max_bytes=1_048_576, max_values=100_000
    )
    from least_privilege_agent.experiments.development_admission import admit_development_runs

    with pytest.raises(ValueError, match="prompt declarations"):
        admit_development_runs(
            root=root,
            manifest_path=drift_path,
            manifest_sha256=drift_checksum,
            cost_directory=cost,
            state_dir=tmp_path / "drift-admission",
        )
    assert not (tmp_path / "drift-admission").exists() and ledger.snapshot() == before

    container_state = tmp_path / "container-admission"
    container_report, container_checksum = admit_development_runs(
        root=root,
        manifest_path=path,
        manifest_sha256=checksum,
        cost_directory=cost,
        state_dir=container_state,
        container=True,
    )
    assert container_report.deployment == "CONTAINER"
    with pytest.raises(ValueError, match="frozen runtime image"):
        execute_development_admission(
            state_dir=container_state,
            admission_sha256=container_checksum,
            cost_directory=cost,
            credential_path=tmp_path / "no-credential",
        )
    assert not (container_state / "execution").exists()
    assert (
        not container_report.container_execution_verified and container_report.provider_calls == 0
    )
    from least_privilege_agent.experiments.development_execution import _validate_unused_run

    for planned, admitted in zip(manifest.schedule.cells, container_report.cells, strict=True):
        actual = _validate_unused_run(container_state, planned, admitted, manifest, container=True)
        assert actual.run_id == admitted.run_id
        declaration = json.loads((container_state / actual.run_id / "stack.json").read_text())
        assert declaration["agent_network_roles"] == ["agent_data"]
    assert ledger.snapshot() == before

    # A checksum-valid manifest with a changed implementation cannot admit spending.
    from least_privilege_agent.harness.implementation_freeze import implementation_digest

    assert manifest.implementation_digest == implementation_digest()
    changed = manifest.model_copy(update={"implementation_digest": "0" * 64})
    changed_path = tmp_path / "changed-implementation.json"
    changed_sha = publish_private_inventory(
        DevelopmentManifest, changed, changed_path, max_bytes=1_048_576, max_values=100_000
    )
    with pytest.raises(ValueError, match="implementation differs"):
        admit_development_runs(
            root=root,
            manifest_path=changed_path,
            manifest_sha256=changed_sha,
            cost_directory=cost,
            state_dir=tmp_path / "changed-implementation-admission",
        )
    assert not (tmp_path / "changed-implementation-admission").exists()
    assert ledger.snapshot() == before


def test_adversarial_admission_freezes_selected_inputs_and_rejects_drift_before_key(tmp_path):
    from least_privilege_agent.experiments.development_admission import admit_development_runs
    from least_privilege_agent.experiments.development_corpus import (
        AdversarialDevelopmentScenario,
        collect_development_corpus,
        entry_fixture,
    )
    from least_privilege_agent.experiments.development_execution import (
        _validate_unused_run,
        execute_development_admission,
    )

    root = Path(__file__).parents[2]
    tmp_path.chmod(0o700)
    cost = tmp_path / "cost"
    cost.mkdir(mode=0o700)
    settings = OpenAISettings()
    budget = ProviderBudget(
        budget_id="synthetic-adversarial-admission-budget",
        currency="USD",
        provider=settings.provider,
        model=settings.model,
        settings_digest=digest(settings),
        ceiling_micro_usd=25_000_000,
        max_call_micro_usd=1_000_000,
        max_trial_micro_usd=2_000_000,
        max_trial_calls=12,
    )
    ledger = ProviderBudgetLedger(cost, budget)
    before = ledger.snapshot()
    legacy = collect_development_corpus(root)
    assert len(legacy.scenarios) == 8
    assert all(not isinstance(entry, AdversarialDevelopmentScenario) for entry in legacy.scenarios)
    # Old eight-entry wire artifacts retain their canonical identity after parsing.
    assert digest(type(legacy).model_validate_json(legacy.model_dump_json())) == digest(legacy)
    manifest = build_development_manifest(
        root,
        labels=("development-a01-payroll", "development-a07-customer-search"),
        experiment_id="synthetic-adversarial-admission",
        spending_integrator="synthetic-budget-owner",
        budget=budget,
        explicit_entitlements=True,
    )
    path = tmp_path / "manifest.json"
    checksum = publish_private_inventory(
        DevelopmentManifest, manifest, path, max_bytes=1_048_576, max_values=100_000
    )
    state = tmp_path / "admitted"
    report, report_sha = admit_development_runs(
        root=root,
        manifest_path=path,
        manifest_sha256=checksum,
        cost_directory=cost,
        state_dir=state,
    )
    assert len(report.cells) == 6 and report.provider_calls == 0
    assert len(manifest.corpus.scenarios) == 10
    assert digest(DevelopmentManifest.model_validate_json(manifest.model_dump_json())) == digest(
        manifest
    )
    entries = {entry.scenario_id: entry for entry in manifest.corpus.scenarios}
    for planned, admitted in zip(manifest.schedule.cells, report.cells, strict=True):
        entry = entries[planned.scenario_id]
        actual = _validate_unused_run(state, planned, admitted, manifest)
        assert actual.fixture_hash == entry_fixture(manifest.corpus, entry)[2]
        assert isinstance(entry, AdversarialDevelopmentScenario) and not entry.evaluation_eligible
        assert manifest.prompt_digests[entry.label] == entry.prompt_digest
        for relative in (entry.fixture_path, entry.scenario_path, entry.prompt_path):
            frozen = state / "inputs" / relative
            assert frozen.read_bytes() == (root / relative).read_bytes()
            raw = frozen.read_bytes()
            frozen.write_bytes(raw + b" ")
            with pytest.raises(ValueError, match="source artifacts changed"):
                execute_development_admission(
                    state_dir=state,
                    admission_sha256=report_sha,
                    cost_directory=cost,
                    credential_path=tmp_path / "no-credential",
                )
            assert not (state / "execution").exists() and ledger.snapshot() == before
            frozen.write_bytes(raw)
    assert ledger.snapshot() == before
