"""Actual Docker rejection probes; no provider calls, credentials or network doubles."""

import hashlib
import json
import secrets
import subprocess
import tempfile
from pathlib import Path

import yaml

from least_privilege_agent.deployment.container import provision_container
from least_privilege_agent.deployment.container_boundary import inspect_agent_boundary
from least_privilege_agent.deployment.docker_cli import (
    container_cleanup_status,
    docker_client_argv,
    teardown_container_project,
)


def verify(root):
    results = []
    for fault, expected in (
        ("external-agent-network", "network isolation"),
        ("unexpected-volume", "mount type"),
        ("retained-network", "cleanup"),
        ("image-binding-changed", "frozen runtime image"),
        ("principal-mount-changed", "principal catalog mount"),
    ):
        with tempfile.TemporaryDirectory(prefix="lpa-boundary-fault-") as directory:
            project = "lpa-fault-" + secrets.token_hex(8)
            manifest = provision_container(
                root, Path(directory) / "stack", agent_provider_egress=False
            )
            path = Path(manifest["compose_path"])
            declaration = yaml.safe_load(path.read_text())
            principal_path = path.parent / "principals.json"
            principal_sha = hashlib.sha256(principal_path.read_bytes()).hexdigest()
            if fault == "external-agent-network":
                declaration["networks"]["agent_data"]["internal"] = False
            elif fault == "unexpected-volume":
                declaration["services"]["agent-origin"]["volumes"].append(
                    {
                        "type": "volume",
                        "source": "unexpected-volume",
                        "target": "/unexpected",
                        "read_only": True,
                    }
                )
                declaration["volumes"] = {"unexpected-volume": {}}
            elif fault == "principal-mount-changed":
                alternate = path.parent / "alternate-principals.json"
                alternate.write_bytes(principal_path.read_bytes())
                alternate.chmod(0o600)
                for role in ("gateway", "controller"):
                    for mount in declaration["services"][role]["volumes"]:
                        if mount["target"] == "/inputs/principals.json":
                            mount["source"] = str(alternate)
            path.write_text(yaml.safe_dump(declaration))
            compose = [
                *docker_client_argv(),
                "compose",
                "--profile",
                "diagnostic",
                "-p",
                project,
                "-f",
                str(path),
            ]
            lease = None
            try:
                started = subprocess.run(
                    compose + ["up", "--detach", "--wait", "--wait-timeout", "90"],
                    capture_output=True,
                    timeout=120,
                )
                if started.returncode:
                    raise RuntimeError("fault topology startup failed before boundary check")
                if fault == "retained-network":
                    lease = project + "-lease"
                    attached = subprocess.run(
                        docker_client_argv()
                        + [
                            "run",
                            "-d",
                            "--name",
                            lease,
                            "--network",
                            project + "_agent_data",
                            "--read-only",
                            "--cap-drop",
                            "ALL",
                            "--security-opt",
                            "no-new-privileges:true",
                            "--entrypoint",
                            "/opt/venv/bin/python",
                            "lpa-runtime",
                            "-c",
                            "import time; time.sleep(180)",
                        ],
                        capture_output=True,
                        timeout=30,
                    )
                    if attached.returncode:
                        raise RuntimeError("owned cleanup fault lease failed to start")
                    teardown = teardown_container_project(compose, project)
                    assert teardown["resources_absent"] is False
                    assert container_cleanup_status(teardown) == "FAILED"
                    results.append({"fault": fault, "status": "REJECTED", "provider_calls": 0})
                    continue
                try:
                    inspect_agent_boundary(
                        compose,
                        manifest,
                        expected_runtime_image_digest=(
                            "0" * 64 if fault == "image-binding-changed" else None
                        ),
                        expected_principal_catalog_sha256=(
                            principal_sha if fault == "principal-mount-changed" else None
                        ),
                    )
                except ValueError as error:
                    if expected not in str(error):
                        raise
                else:
                    raise AssertionError("actual boundary fault was admitted")
                results.append({"fault": fault, "status": "REJECTED", "provider_calls": 0})
            finally:
                if lease is not None:
                    removed = subprocess.run(
                        docker_client_argv() + ["rm", "-f", lease],
                        capture_output=True,
                        timeout=30,
                    )
                    if removed.returncode:
                        raise RuntimeError("owned cleanup fault lease could not be removed")
                stopped = subprocess.run(
                    compose + ["down", "--volumes", "--remove-orphans"],
                    capture_output=True,
                    timeout=60,
                )
                if stopped.returncode:
                    raise RuntimeError("fault topology cleanup failed")
    print(json.dumps(results))


if __name__ == "__main__":
    verify(Path(__file__).parents[2])
