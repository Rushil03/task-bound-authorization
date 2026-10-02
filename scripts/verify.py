"""Provider-free phase verification. PASS is test evidence, not reviewer acceptance."""

import argparse
import getpass
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field


class Case(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    selectors: list[str] = Field(min_length=1)
    expected_nodes: list[str] = Field(min_length=1)


class Stage(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    implemented: bool
    requires: list[str]
    cases: list[str]
    commands: list[list[str]]
    required_artifacts: list[str]


class Registry(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    schema_version: int
    cases: dict[str, Case]
    phases: dict[str, dict[str, Stage]]


class GateError(ValueError):
    pass


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in result:
                raise GateError("registry keys must be unique strings")
            result[key] = self.construct_object(value_node, deep=deep)
        return result


def load_registry(path):
    raw = path.read_text()
    if len(raw.encode()) > 1_000_000:
        raise GateError("registry too large")
    for event in yaml.parse(raw):
        if isinstance(event, yaml.AliasEvent) or getattr(event, "anchor", None):
            raise GateError("registry aliases/anchors are unsupported")
    registry = Registry.model_validate(yaml.load(raw, Loader=UniqueLoader))
    if registry.schema_version != 1:
        raise GateError("unsupported registry version")
    return registry


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


def git(root, *args):
    return subprocess.check_output(["git", *args], cwd=root).decode().strip()


def dependency_manifest(root):
    # Conservative closure: every tracked/unignored source, except the status-only ledger.
    paths = (
        subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=root
        )
        .decode()
        .split("\0")
    )
    files = {}
    for name in sorted(set(paths) - {"", "docs/DELIVERY-STATUS.md"}):
        path = root / name
        if path.is_symlink():
            raise GateError(f"dependency symlink unsupported: {name}")
        if not path.is_file():
            raise GateError(f"dependency missing: {name}")
        files[name] = sha(path.read_bytes())
    return files


def validate_test_report(report, expected):
    collected = report["collected"]
    if not collected or len(set(collected)) != len(collected) or set(collected) != set(expected):
        raise GateError("test collection differs from exact mandatory registry")
    if report["exit_code"] or report["collection_errors"]:
        raise GateError("pytest failed or skipped collection")
    passed = set()
    for event in report["reports"]:
        if event["outcome"] != "passed" or event["xfail"]:
            raise GateError("mandatory test failed, skipped or xfailed")
        if event["when"] == "call":
            passed.add(event["nodeid"])
    if passed != set(collected):
        raise GateError("mandatory tests did not all execute")
    return {"collected": len(collected), "passed": len(passed), "failed": 0, "skipped": 0}


def evidence_path(root, name):
    path = root / name
    if Path(name).is_absolute() or not path.resolve().is_relative_to(root.resolve()):
        raise GateError("evidence path escapes repository")
    if path.is_symlink():
        raise GateError("evidence symlink unsupported")
    return path


def verify_artifacts(root, evidence):
    for name, expected in evidence["artifacts"].items():
        path = evidence_path(root, name)
        if not path.is_file() or sha(path.read_bytes()) != expected:
            raise GateError(f"missing or changed evidence artifact: {name}")


MAX_PREREQUISITE_DEPTH = 128


def compatible_evidence(root, evidence, phase, stage, manifest, seen=None):
    seen = set() if seen is None else set(seen)
    identity = (evidence["source_commit"], evidence["phase"], evidence["stage"], evidence["run_id"])
    if identity in seen or len(seen) >= MAX_PREREQUISITE_DEPTH:
        raise GateError("cyclic or excessive prerequisite evidence")
    seen.add(identity)
    if evidence["phase"] != phase or evidence["stage"] != stage or evidence["status"] != "PASS":
        raise GateError("prerequisite phase/stage has not passed")
    if not evidence["worktree_clean"]:
        raise GateError("dirty prerequisite evidence")
    if evidence["dependency_closure"] != manifest:
        raise GateError("stale dependency evidence")
    if evidence["dependency_closure_hash"] != sha(encoded(manifest)):
        raise GateError("invalid dependency evidence hash")
    verify_artifacts(root, evidence)
    for prerequisite in evidence["prerequisites"]:
        path = evidence_path(root, prerequisite["gate"])
        if not path.is_file() or sha(path.read_bytes()) != prerequisite["sha256"]:
            raise GateError("missing or changed transitive prerequisite gate")
        parent = json.loads(path.read_text())
        compatible_evidence(
            root, parent, prerequisite["phase"], prerequisite["stage"], manifest, seen
        )


def _execute(root, args, output, evidence, extra_env=None, timeout=300):
    if not args:
        raise GateError("missing executable command")
    env = os.environ.copy()
    # Ambient pytest switches must never deselect mandatory cases or replace the evidence path.
    env.pop("PYTEST_ADDOPTS", None)
    env.pop("PYTEST_PLUGINS", None)
    env.pop("LPA_GATE_REPORT", None)
    env.pop("LPA_GATE_CASE", None)
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env.update(extra_env or {})
    command = [sys.executable if arg == "{python}" else arg for arg in args]
    entry = {"argv": command, "exit_code": None, "output": str(output.relative_to(root))}
    evidence["commands"].append(entry)
    try:
        result = subprocess.run(
            command, cwd=root, env=env, capture_output=True, timeout=timeout, text=True, check=False
        )
        output.write_text(result.stdout + result.stderr)
        entry["exit_code"] = result.returncode
    except (OSError, subprocess.TimeoutExpired) as exc:
        output.write_text(str(exc) + "\n")
        raise GateError(f"command unavailable or timed out: {command[0]}") from exc
    if result.returncode:
        raise GateError(f"command failed ({result.returncode}): {command[0]}")


def run_gate(root: Path, registry: Registry, phase: str, stage: str = "full"):
    root = root.resolve()
    if not re.fullmatch(r"P0[1-9]", phase) or not re.fullmatch(r"[a-z-]+", stage):
        raise GateError("invalid phase/stage")
    source_commit = git(root, "rev-parse", "HEAD")
    run_id = datetime.now(UTC).strftime("%Y%m%dT%H%M%S") + "-" + uuid4().hex[:8]
    out = root / "artifacts/verification" / source_commit / phase / run_id
    out.mkdir(parents=True)
    evidence = {
        "schema_version": 1,
        "phase": phase,
        "stage": stage,
        "run_id": run_id,
        "timestamp": datetime.now(UTC).isoformat(),
        "source_commit": source_commit,
        "worktree_clean": not git(root, "status", "--porcelain"),
        "runtime": {"python": platform.python_version(), "platform": platform.platform()},
        "dependency_lock_hash": None,
        "image_digests": [],
        "input_hashes": {},
        "dependency_closure": {},
        "dependency_closure_hash": None,
        "prerequisites": [],
        "commands": [],
        "case_counts": {},
        "artifacts": {},
        "status": "FAIL",
        "unresolved_items": [],
        "author": getpass.getuser(),
        "reviewer": None,
        "reviewed_commit": None,
        "phase_state": "IN_PROGRESS",
    }
    try:
        manifest = dependency_manifest(root)
        evidence["dependency_closure"] = manifest
        evidence["dependency_closure_hash"] = sha(encoded(manifest))
        evidence["dependency_lock_hash"] = manifest.get("uv.lock")
        for label, prefix in {
            "contracts": "src/least_privilege_agent/contracts/",
            "catalog": "src/least_privilege_agent/contracts/actions.py",
            "oracle": "src/least_privilege_agent/oracle/",
            "fixtures": "tests/fixtures/",
        }.items():
            subset = {p: h for p, h in manifest.items() if p.startswith(prefix)}
            evidence["input_hashes"][label] = sha(encoded(subset)) if subset else None
        spec = registry.phases.get(phase, {}).get(stage)
        if spec is None or not spec.implemented:
            raise GateError("phase/stage is not implemented")
        if not spec.cases or not spec.commands:
            raise GateError("phase/stage lacks mandatory tests or commands")
        for requirement in spec.requires:
            required_phase, required_stage = requirement.split(":", 1)
            valid = []
            for path in (root / "artifacts/verification").glob(f"*/{required_phase}/*/gate.json"):
                candidate = json.loads(path.read_text())
                try:
                    compatible_evidence(root, candidate, required_phase, required_stage, manifest)
                    valid.append((path, candidate))
                except GateError, KeyError:
                    continue
            if not valid:
                raise GateError(f"missing or stale prerequisite: {requirement}")
            path, candidate = sorted(valid, key=lambda item: item[1]["timestamp"])[-1]
            evidence["prerequisites"].append(
                {
                    "gate": str(path.relative_to(root)),
                    "phase": required_phase,
                    "stage": required_stage,
                    "sha256": sha(path.read_bytes()),
                    "compatible": True,
                }
            )
        for index, command in enumerate(spec.commands):
            _execute(root, command, out / f"command-{index}.log", evidence)
        for case_id in spec.cases:
            if case_id not in registry.cases:
                raise GateError(f"unimplemented mandatory case: {case_id}")
            case = registry.cases[case_id]
            report_path = out / f"{case_id}.json"
            _execute(
                root,
                ["{python}", "-m", "pytest", "-p", "scripts.gate_plugin", *case.selectors, "-q"],
                out / f"{case_id}.log",
                evidence,
                {"LPA_GATE_REPORT": str(report_path), "LPA_GATE_CASE": case_id},
            )
            if not report_path.is_file():
                raise GateError("pytest did not produce mandatory evidence")
            evidence["case_counts"][case_id] = validate_test_report(
                json.loads(report_path.read_text()), case.expected_nodes
            )
        for pattern in spec.required_artifacts:
            matches = list(root.glob(pattern))
            if not matches or any(not p.is_file() or p.stat().st_size == 0 for p in matches):
                raise GateError(f"missing/empty required artifact: {pattern}")
            for path in matches:
                evidence["artifacts"][str(path.relative_to(root))] = sha(path.read_bytes())
        if dependency_manifest(root) != manifest or git(root, "rev-parse", "HEAD") != source_commit:
            raise GateError("source/dependencies changed during verification")
        evidence["worktree_clean"] &= not git(root, "status", "--porcelain")
        evidence["status"] = "PASS"
        evidence["phase_state"] = (
            "READY_FOR_REVIEW" if evidence["worktree_clean"] else "IN_PROGRESS"
        )
        if not evidence["worktree_clean"]:
            evidence["unresolved_items"].append("dirty worktree: cannot close phase")
        evidence["unresolved_items"].append(
            "independent acceptance and merge not recorded by runner"
        )
    except (GateError, ValueError, KeyError, OSError) as exc:
        evidence["unresolved_items"].append(str(exc))
    for path in out.iterdir():
        if path.is_file() and path.name != "gate.json":
            evidence["artifacts"][str(path.relative_to(root))] = sha(path.read_bytes())
    (out / "gate.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(f"{phase}/{stage}: {evidence['status']} — {out.relative_to(root) / 'gate.json'}")
    for problem in evidence["unresolved_items"]:
        print(f"  {problem}")
    return evidence


def offline_order(registry):
    """Validate the required graph before executing each stage once."""
    ordered, visiting, visited = [], set(), set()

    def visit(phase, stage):
        key = (phase, stage)
        if key in visiting:
            raise GateError("cyclic offline prerequisite registry")
        if key in visited:
            return
        if len(visiting) + len(visited) >= MAX_PREREQUISITE_DEPTH:
            raise GateError("excessive offline prerequisite registry")
        spec = registry.phases.get(phase, {}).get(stage)
        if spec is None:
            raise GateError(f"unknown offline prerequisite: {phase}:{stage}")
        visiting.add(key)
        if spec.implemented:
            for requirement in spec.requires:
                if not re.fullmatch(r"P0[1-6]:[a-z-]+", requirement):
                    raise GateError("invalid or non-offline prerequisite")
                visit(*requirement.split(":", 1))
        visiting.remove(key)
        visited.add(key)
        ordered.append(key)

    for index in range(1, 7):
        visit(f"P{index:02}", "full")
    return ordered


def run_offline(root, registry):
    gates = {
        (phase, stage): run_gate(root, registry, phase, stage)
        for phase, stage in offline_order(registry)
    }
    results = [gates[(f"P{i:02}", "full")] for i in range(1, 7)]
    selectors = [
        str(p) for name in ("harness", "analysis") if (p := root / "tests" / name).exists()
    ]
    extra_code = int(any(gate["status"] != "PASS" for gate in gates.values()))
    if selectors:
        source_commit = git(root, "rev-parse", "HEAD")
        run_id = uuid4().hex
        out = root / "artifacts/verification" / source_commit / "OFFLINE-EXTRA" / run_id
        out.mkdir(parents=True)
        evidence = {
            "schema_version": 1,
            "source_commit": source_commit,
            "run_id": run_id,
            "scope": "additional provider-free harness and analysis tests",
            "worktree_clean": not git(root, "status", "--porcelain"),
            "dependency_closure": dependency_manifest(root),
            "commands": [],
            "case_counts": {},
            "artifacts": {},
            "status": "FAIL",
            "unresolved_items": [],
        }
        report_path = out / "pytest.json"
        try:
            _execute(
                root,
                ["{python}", "-m", "pytest", "-p", "scripts.gate_plugin", *selectors],
                out / "pytest.log",
                evidence,
                {"LPA_GATE_REPORT": str(report_path)},
            )
            report = json.loads(report_path.read_text())
            evidence["case_counts"] = validate_test_report(report, report["collected"])
            if dependency_manifest(root) != evidence["dependency_closure"]:
                raise GateError("additional-test dependencies changed during verification")
            evidence["status"] = "PASS"
        except (GateError, OSError, ValueError, KeyError) as exc:
            evidence["unresolved_items"].append(str(exc))
            extra_code = 1
        for path in out.iterdir():
            evidence["artifacts"][str(path.relative_to(root))] = sha(path.read_bytes())
        (out / "gate.json").write_text(json.dumps(evidence, indent=2) + "\n")
    return results, extra_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase")
    parser.add_argument("--stage", default="full")
    parser.add_argument("--all-offline", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    try:
        registry = load_registry(root / "verification/phases.yaml")
        if args.all_offline:
            if args.phase or args.stage != "full":
                parser.error("--all-offline cannot select a phase or partial stage")
            results, extra_code = run_offline(root, registry)
            return 0 if not extra_code and all(r["status"] == "PASS" for r in results) else 1
        if not args.phase:
            parser.error("--phase or --all-offline is required")
        result = run_gate(root, registry, args.phase, args.stage)
        return 0 if result["status"] == "PASS" else 1
    except (GateError, ValueError, OSError) as exc:
        print(f"verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
