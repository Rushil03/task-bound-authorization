"""Freeze an existing local runtime image without starting a container."""

import re
import subprocess
from pathlib import Path

import yaml

from least_privilege_agent.contracts.serialization import canonical_bytes
from least_privilege_agent.deployment.docker_cli import docker_client_argv


def runtime_image_digest():
    inspected = subprocess.run(
        [*docker_client_argv(), "image", "inspect", "--format", "{{.Id}}", "lpa-runtime"],
        capture_output=True,
        timeout=15,
        check=False,
    )
    identity = inspected.stdout.decode().strip()
    if inspected.returncode or re.fullmatch(r"sha256:[0-9a-f]{64}", identity) is None:
        raise RuntimeError("current local runtime image identity is unavailable")
    return identity.removeprefix("sha256:")


def pin_container_image(manifest, image_digest):
    if re.fullmatch(r"[0-9a-f]{64}", image_digest) is None:
        raise ValueError("runtime image must have an actual SHA-256 identity")
    path = Path(manifest["compose_path"])
    compose = yaml.safe_load(path.read_bytes())
    for service in compose["services"].values():
        service["image"] = "sha256:" + image_digest
    path.write_text(yaml.safe_dump(compose, sort_keys=False))
    manifest = {**manifest, "runtime_image_digest": image_digest}
    (path.parent / "stack.json").write_bytes(canonical_bytes(manifest))
    return manifest
