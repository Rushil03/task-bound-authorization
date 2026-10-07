"""Deliberately broken miniature repositories are synthetic test fixtures only."""

import shutil
import subprocess
from pathlib import Path

import pytest

from scripts.verify import (
    GateError,
    Registry,
    compatible_evidence,
    dependency_manifest,
    encoded,
    load_registry,
    offline_order,
    run_gate,
    run_offline,
    sha,
    validate_test_report,
)

pytestmark = pytest.mark.gate_case("P01-GATE-FAILURES")
ROOT = Path(__file__).parents[2]


def command(root, *args):
    return subprocess.run(args, cwd=root, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def miniature_repo(tmp_path):
    (tmp_path / ".gitignore").write_text("artifacts/\n.pytest_cache/\n__pycache__/\n")
    (tmp_path / "scripts").mkdir()
    shutil.copy(ROOT / "scripts/gate_plugin.py", tmp_path / "scripts/gate_plugin.py")
    (tmp_path / "scripts/__init__.py").write_text("")
    (tmp_path / "pyproject.toml").write_text(
        '[tool.pytest.ini_options]\nmarkers = ["gate_case(name): mandatory acceptance"]\n'
    )
    (tmp_path / "test_sample.py").write_text(
        'import pytest\n@pytest.mark.gate_case("FIXTURE")\ndef test_ok():\n    assert 2 + 2 == 4\n'
    )
    (tmp_path / "implementation.py").write_text("VALUE = 1\n")
    command(tmp_path, "git", "init", "-b", "main")
    command(tmp_path, "git", "add", ".")
    command(
        tmp_path,
        "git",
        "-c",
        "user.name=Fixture Author",
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "commit.gpgsign=false",
        "-c",
        "core.hooksPath=/dev/null",
        "commit",
        "-m",
        "Test fixture",
    )
    config = dict(
        schema_version=1,
        cases={
            "FIXTURE": {
                "selectors": ["test_sample.py"],
                "expected_nodes": ["test_sample.py::test_ok"],
            }
        },
        phases={
            "P01": {
                "full": {
                    "implemented": True,
                    "requires": [],
                    "cases": ["FIXTURE"],
                    "commands": [["{python}", "-c", "print('fixture prerequisite passed')"]],
                    "required_artifacts": [],
                }
            }
        },
    )
    return tmp_path, config


def run(fixture):
    root, config = fixture
    return run_gate(root, Registry.model_validate(config), "P01")


def test_real_passing_gate_records_commands_and_artifacts(miniature_repo):
    root, _ = miniature_repo
    result = run(miniature_repo)
    assert result["status"] == "PASS" and result["worktree_clean"]
    assert result["reviewer"] is None and result["phase_state"] == "READY_FOR_REVIEW"
    assert len(result["commands"]) == 2
    assert all(c["exit_code"] == 0 for c in result["commands"])
    assert result["case_counts"]["FIXTURE"]["passed"] == 1
    compatible_evidence(root, result, "P01", "full", dependency_manifest(root))


def test_long_phase_chain_preserves_transitive_evidence(miniature_repo):
    root, _ = miniature_repo
    manifest = dependency_manifest(root)
    parent = None
    for index in range(40):
        evidence = {
            "source_commit": "fixture-commit",
            "phase": "P01",
            "stage": "full",
            "run_id": f"fixture-{index}",
            "status": "PASS",
            "worktree_clean": True,
            "dependency_closure": manifest,
            "dependency_closure_hash": sha(encoded(manifest)),
            "artifacts": {},
            "prerequisites": [parent] if parent else [],
        }
        path = root / "artifacts/verification/fixture-commit/P01" / f"fixture-{index}/gate.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(encoded(evidence))
        parent = {
            "gate": str(path.relative_to(root)),
            "phase": "P01",
            "stage": "full",
            "sha256": sha(path.read_bytes()),
        }
    compatible_evidence(root, evidence, "P01", "full", manifest)


@pytest.mark.parametrize(
    "change",
    [
        "unimplemented",
        "missing_case",
        "empty_cases",
        "missing_command",
        "failing_command",
        "missing_artifact",
        "missing_prerequisite",
    ],
)
def test_broken_phase_cannot_pass(miniature_repo, change):
    _, config = miniature_repo
    spec = config["phases"]["P01"]["full"]
    if change == "unimplemented":
        spec["implemented"] = False
    elif change == "missing_case":
        spec["cases"] = ["NOT-IMPLEMENTED"]
    elif change == "empty_cases":
        spec["cases"] = []
    elif change == "missing_command":
        spec["commands"] = [["nonexistent-lpa-test-executable"]]
    elif change == "failing_command":
        spec["commands"] = [["{python}", "-c", "raise SystemExit(1)"]]
    elif change == "missing_artifact":
        spec["required_artifacts"] = ["artifacts/missing.json"]
    elif change == "missing_prerequisite":
        spec["requires"] = ["P02:full"]
    result = run(miniature_repo)
    assert result["status"] == "FAIL"
    assert result["unresolved_items"]


@pytest.mark.parametrize(
    "body",
    [
        "# no tests collected\n",
        'import pytest\npytest.skip("module unavailable", allow_module_level=True)\n',
        'import pytest\n@pytest.mark.gate_case("FIXTURE")\n'
        "@pytest.mark.skip\ndef test_ok(): pass\n",
        'import pytest\n@pytest.mark.gate_case("FIXTURE")\n'
        "@pytest.mark.xfail\ndef test_ok(): assert False\n",
        'import pytest\n@pytest.mark.gate_case("FIXTURE")\n'
        "@pytest.mark.xfail\ndef test_ok(): pass\n",
        'import pytest\n@pytest.mark.gate_case("FIXTURE")\ndef test_other(): pass\n',
        "def test_ok(): pass\n",
    ],
    ids=["empty", "module-skip", "skip", "xfail", "xpass", "replaced", "unmarked"],
)
def test_empty_skipped_xfailed_xpassed_or_replaced_tests_fail(miniature_repo, body):
    root, _ = miniature_repo
    (root / "test_sample.py").write_text(body)
    assert run(miniature_repo)["status"] == "FAIL"


@pytest.mark.parametrize("path", ["implementation.py", "test_sample.py", "scripts/gate_plugin.py"])
def test_changed_source_test_or_runner_invalidates_evidence(miniature_repo, path):
    root, _ = miniature_repo
    evidence = run(miniature_repo)
    with (root / path).open("a") as output:
        output.write("\n# changed dependency\n")
    with pytest.raises(GateError, match="stale dependency"):
        compatible_evidence(root, evidence, "P01", "full", dependency_manifest(root))


def test_missing_or_tampered_artifact_invalidates_prerequisite(miniature_repo):
    root, _ = miniature_repo
    evidence = run(miniature_repo)
    artifact = root / next(iter(evidence["artifacts"]))
    artifact.write_text("changed\n")
    with pytest.raises(GateError, match="changed evidence artifact"):
        compatible_evidence(root, evidence, "P01", "full", dependency_manifest(root))


def test_dirty_evidence_cannot_be_reused(miniature_repo):
    root, _ = miniature_repo
    (root / "implementation.py").write_text("VALUE = 2\n")
    evidence = run(miniature_repo)
    assert evidence["status"] == "PASS" and not evidence["worktree_clean"]
    assert evidence["phase_state"] == "IN_PROGRESS"
    with pytest.raises(GateError, match="dirty prerequisite"):
        compatible_evidence(root, evidence, "P01", "full", dependency_manifest(root))


def test_partial_execution_report_is_not_a_pass():
    report = {
        "collected": ["a", "b"],
        "exit_code": 0,
        "collection_errors": [],
        "reports": [{"nodeid": "a", "when": "call", "outcome": "passed", "xfail": False}],
    }
    with pytest.raises(GateError, match="did not all execute"):
        validate_test_report(report, ["a", "b"])


@pytest.mark.parametrize(
    "raw",
    [
        "schema_version: 1\nschema_version: 1",
        "a: &a [*a]",
        "schema_version: true\ncases: {}\nphases: {}",
    ],
)
def test_registry_rejects_duplicate_alias_and_coerced_version(tmp_path, raw):
    path = tmp_path / "phases.yaml"
    path.write_text(raw)
    with pytest.raises(ValueError):
        load_registry(path)


def test_implemented_phases_require_actual_acceptance_artifacts():
    registry = load_registry(ROOT / "verification/phases.yaml")
    for stages in registry.phases.values():
        for stage in stages.values():
            if stage.implemented:
                assert stage.cases and stage.commands
                assert all(case in registry.cases for case in stage.cases)
    assert registry.phases["P02"]["full"].implemented is True
    assert registry.phases["P02"]["full"].requires == ["P01:full"]
    assert registry.phases["P03"]["full"].implemented is True
    assert registry.phases["P03"]["full"].requires == ["P02:full"]
    assert registry.phases["P03"]["versions"].requires == ["P03:credentials"]
    assert registry.phases["P04"]["full"].implemented is True
    assert registry.phases["P04"]["full"].requires == [
        "P02:full",
        "P03:full",
        "P04:integrated-workflows",
    ]
    assert registry.phases["P05"]["full"].implemented is True
    assert registry.phases["P05"]["full"].requires == ["P05:full-workflows"]
    assert registry.phases["P06"]["full"].implemented is True
    assert "P06:container-stack" in registry.phases["P06"]["full"].requires
    for phase in [f"P{i:02}" for i in range(7, 10)]:
        assert registry.phases[phase]["full"].implemented is True
        assert registry.phases[phase]["full"].required_artifacts
        assert registry.phases[phase]["full"].cases
    assert {
        "P06:full",
        "P07:provider-call-lineage",
        "P07:provider-dispatch",
        "P07:provider-tool-dispatch",
        "P07:evaluation-goal",
    } <= set(registry.phases["P07"]["offline"].requires)
    assert registry.phases["P07"]["provider-call-submission"].requires == [
        "P07:provider-turn-ledger",
        "P07:host-submissions",
    ]
    assert registry.phases["P07"]["provider-call-lineage"].requires == [
        "P07:provider-call-submission",
        "P07:captured-run",
    ]
    assert {"P07:full", "P09:analysis-offline"} <= set(registry.phases["P08"]["preflight"].requires)
    assert registry.phases["P09"]["analysis-offline"].requires == ["P01:full"]


@pytest.mark.parametrize(
    "test_body,exit_code",
    [
        ("def test_offline_analysis(): assert False\n", 1),
        ("import pytest\n@pytest.mark.skip\ndef test_offline_analysis(): pass\n", 0),
    ],
    ids=["failure", "skip"],
)
def test_offline_target_runs_all_required_phases_and_additional_offline_tests(
    miniature_repo, test_body, exit_code
):
    root, config = miniature_repo
    for index in range(2, 7):
        config["phases"][f"P{index:02}"] = {
            "full": {
                "implemented": False,
                "requires": [],
                "cases": [f"P{index:02}-FUTURE"],
                "commands": [],
                "required_artifacts": [],
            }
        }
    extra = root / "tests/analysis"
    extra.mkdir(parents=True)
    (extra / "test_additional.py").write_text(test_body)
    results, extra_code = run_offline(root, Registry.model_validate(config))
    assert [r["phase"] for r in results] == [f"P{i:02}" for i in range(1, 7)]
    assert results[0]["status"] == "PASS"
    assert all(r["status"] == "FAIL" for r in results[1:])
    assert extra_code == 1
    import json

    report_path = next((root / "artifacts/verification").glob("*/OFFLINE-EXTRA/*/gate.json"))
    evidence = json.loads(report_path.read_text())
    assert evidence["status"] == "FAIL" and evidence["commands"][0]["exit_code"] == exit_code
    assert evidence["artifacts"]


def test_timeout_is_failure_and_records_attempted_command(miniature_repo):
    from scripts.verify import _execute

    root, _ = miniature_repo
    evidence = {"commands": []}
    with pytest.raises(GateError, match="timed out"):
        _execute(
            root,
            ["{python}", "-c", "import time; time.sleep(5)"],
            root / "timeout.log",
            evidence,
            timeout=0.02,
        )
    assert evidence["commands"][0]["exit_code"] is None
    assert (root / "timeout.log").is_file()


def test_source_change_during_verification_fails(miniature_repo):
    _, config = miniature_repo
    config["phases"]["P01"]["full"]["commands"] = [
        [
            "{python}",
            "-c",
            "from pathlib import Path; Path('implementation.py').write_text('VALUE = 9')",
        ]
    ]
    result = run(miniature_repo)
    assert result["status"] == "FAIL"
    assert "changed during verification" in result["unresolved_items"][0]


@pytest.mark.parametrize("damage", ["deleted_gate", "tampered_gate", "deleted_report"])
def test_transitive_prerequisite_evidence_is_verified(miniature_repo, damage):
    from scripts.verify import sha

    root, config = miniature_repo
    first = run(miniature_repo)
    config["phases"]["P02"] = {"full": dict(config["phases"]["P01"]["full"], requires=["P01:full"])}
    second = run_gate(root, Registry.model_validate(config), "P02")
    assert second["status"] == "PASS"
    prerequisite = second["prerequisites"][0]
    gate_path = root / prerequisite["gate"]
    assert sha(gate_path.read_bytes()) == prerequisite["sha256"]
    if damage == "deleted_gate":
        gate_path.unlink()
    elif damage == "tampered_gate":
        gate_path.write_text("{}")
    else:
        (root / next(iter(first["artifacts"]))).unlink()
    with pytest.raises(GateError, match="missing or changed"):
        compatible_evidence(root, second, "P02", "full", dependency_manifest(root))


def test_offline_graph_runs_shared_components_once_from_clean_checkout(miniature_repo):
    from copy import deepcopy

    root, config = miniature_repo
    component = deepcopy(config["phases"]["P01"]["full"])
    config["phases"]["P01"]["contracts"] = component
    for index in range(1, 7):
        phase = f"P{index:02}"
        stage = deepcopy(component)
        stage["requires"] = ["P01:contracts"]
        if index > 1:
            stage["requires"].append(f"P{index - 1:02}:full")
        config["phases"].setdefault(phase, {})["full"] = stage
    config["phases"]["P01"]["contracts"]["commands"].append(
        ["{python}", "-c", "from pathlib import Path; assert not Path('artifacts/fail').exists()"]
    )
    registry = Registry.model_validate(config)
    assert offline_order(registry) == [("P01", "contracts")] + [
        (f"P{index:02}", "full") for index in range(1, 7)
    ]
    results, extra_code = run_offline(root, registry)
    assert extra_code == 0 and all(result["status"] == "PASS" for result in results)
    assert len(list((root / "artifacts/verification").glob("*/*/*/gate.json"))) == 7
    compatible_evidence(root, results[-1], "P06", "full", dependency_manifest(root))
    (root / "artifacts/fail").touch()
    replay_results, replay_code = run_offline(root, registry)
    # Old valid evidence can satisfy full gates, but cannot erase a fresh component failure.
    assert all(result["status"] == "PASS" for result in replay_results)
    assert replay_code == 1
    config["phases"]["P01"]["contracts"]["requires"] = ["P06:full"]
    with pytest.raises(GateError, match="cyclic"):
        offline_order(Registry.model_validate(config))
    config["phases"]["P01"]["contracts"]["requires"] = ["P01:missing"]
    with pytest.raises(GateError, match="unknown"):
        offline_order(Registry.model_validate(config))


def test_full_isolation_rejects_missing_changed_incomplete_and_dirty_evidence(miniature_repo):
    import json
    from copy import deepcopy

    from scripts.verify_isolation import verify

    root, config = miniature_repo
    report_path = root / "artifacts/container/stack-probe.json"
    report_path.parent.mkdir(parents=True)
    # Test-only report fixture exercises acceptance logic; it is not Docker execution evidence.
    report = {
        "schema_version": 1,
        "boundary": "synthetic services and diagnostic agent-origin container; no model/provider",
        "status": "PASS",
        "runtime_image_id": "sha256:" + "1" * 64,
        "runtime_source": "installed-package-and-lock-verified",
        "network_bypass": "blocked",
        "host_bridge_service_ports": "blocked-tested-addresses",
        "credentialless_action": "blocked",
        "private_mounts": "absent",
        "credential_substitutions_blocked": 6,
        "service_containers": 5,
        "diagnostic_agent_containers": 1,
        "agent_network_boundary": "agent-data-only-host-provider-orchestration",
        "provider_driver_agent_boundary": {
            "container_id": "2" * 64,
            "image_id": "sha256:" + "1" * 64,
            "service_images_verified": False,
            "read_only_mount_targets": [
                "/projection/input.json",
                "/runtime/harness.json",
                "/transport/agent.token",
            ],
            "package_source_verified": True,
            "network_roles": ["agent_data"],
            "network_isolation_verified": True,
            "exact_mounts_verified": True,
            "trusted_control_mounted": False,
        },
        "harness_runtime": "production-gateway-executor",
        "projected_model_input": "verified-common-catalog-and-no-credentials",
        "actions": 4,
        "task_customer_search": "assigned-only-effects-and-output",
        "approvals": 1,
        "final_state": "verified",
        "duplicate_effects": 0,
        "published_service_ports": 0,
        "restart_replay": "verified",
        "unavailable_execution_recovery": "same-id-sealed-no-effect",
        "catalog_drift_admission": "blocked",
        "secret_redaction": "verified-service-logs-and-agent-responses",
    }
    original = json.dumps(report).encode()
    report_path.write_bytes(original)
    component = deepcopy(config["phases"]["P01"]["full"])
    component["requires"] = ["P01:full"]
    component["required_artifacts"] = ["artifacts/container/stack-probe.json"]
    config["phases"]["P06"] = {"container-stack": component}
    registry = Registry.model_validate(config)
    run_gate(root, registry, "P01")
    evidence = run_gate(root, registry, "P06", "container-stack")
    assert evidence["status"] == "PASS"
    verify(root)
    report_path.unlink()
    with pytest.raises(GateError, match="missing, stale, changed, or incomplete"):
        verify(root)
    report_path.write_bytes(original + b" ")
    with pytest.raises(GateError, match="missing, stale, changed, or incomplete"):
        verify(root)
    report["approvals"] = True
    report_path.write_text(json.dumps(report))
    evidence["artifacts"][str(report_path.relative_to(root))] = sha(report_path.read_bytes())
    gate = (
        root
        / "artifacts/verification"
        / evidence["source_commit"]
        / "P06"
        / evidence["run_id"]
        / "gate.json"
    )
    gate.write_text(json.dumps(evidence))
    with pytest.raises(GateError, match="missing, stale, changed, or incomplete"):
        verify(root)
    report["approvals"] = 1
    from scripts.verify_isolation import IsolationReport

    for field, invalid in (
        ("image_id", "sha256:" + "3" * 64),
        ("network_roles", ["agent_data", "provider"]),
        ("exact_mounts_verified", 1),
        ("trusted_control_mounted", True),
        ("read_only_mount_targets", ["/runtime/harness.json"] * 3),
    ):
        changed = deepcopy(report)
        changed["provider_driver_agent_boundary"][field] = invalid
        with pytest.raises(ValueError):
            IsolationReport.model_validate(changed)
    del report["runtime_source"]
    report_path.write_text(json.dumps(report))
    evidence["artifacts"][str(report_path.relative_to(root))] = sha(report_path.read_bytes())
    gate = (
        root
        / "artifacts/verification"
        / evidence["source_commit"]
        / "P06"
        / evidence["run_id"]
        / "gate.json"
    )
    gate.write_text(json.dumps(evidence))
    with pytest.raises(GateError, match="missing, stale, changed, or incomplete"):
        verify(root)
    (root / "implementation.py").write_text("VALUE = 2\n")
    with pytest.raises(GateError, match="clean checkout"):
        verify(root)
