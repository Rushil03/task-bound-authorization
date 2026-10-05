"""Inspect an actual restricted agent container before provider dispatch."""

import hashlib
import json
import os
import subprocess
from pathlib import Path

import least_privilege_agent


def inspect_agent_boundary(
    compose_argv,
    manifest,
    *,
    expected_runtime_image_digest=None,
    expected_principal_catalog_sha256=None,
):
    def command(argv, *, payload=None):
        result = subprocess.run(argv, input=payload, capture_output=True, timeout=30, check=False)
        if result.returncode or len(result.stdout) > 4 * 1024 * 1024:
            raise RuntimeError("container boundary inspection unavailable")
        return result.stdout

    if (
        expected_runtime_image_digest is not None
        and manifest.get("runtime_image_digest") != expected_runtime_image_digest
    ):
        raise ValueError("topology differs from admitted frozen runtime image")
    identity = command([*compose_argv, "ps", "--quiet", "agent-origin"]).decode().strip()
    if not identity or "\n" in identity:
        raise ValueError("one running agent container required")
    docker_prefix = compose_argv[: compose_argv.index("compose")]
    inspected = json.loads(command([*docker_prefix, "inspect", identity]))
    if len(inspected) != 1:
        raise ValueError("ambiguous agent inspection")
    actual = inspected[0]
    images_verified = False
    if manifest.get("runtime_image_digest") is not None:
        expected_image = "sha256:" + (
            expected_runtime_image_digest or manifest["runtime_image_digest"]
        )
        service_ids = command([*compose_argv, "ps", "--all", "--quiet"]).decode().split()
        services = json.loads(command([*docker_prefix, "inspect", *service_ids]))
        if len(services) != len(manifest["configs"]) or any(
            service["Image"] != expected_image for service in services
        ):
            raise ValueError("actual service image differs from frozen runtime")
        images_verified = True
    host = actual["HostConfig"]
    mounts = {item["Destination"]: item for item in actual["Mounts"]}
    if len(mounts) != len(actual["Mounts"]) or any(
        item["Type"] != "bind" for item in mounts.values()
    ):
        raise ValueError("unexpected agent mount type or duplicate target")
    expected = {
        "/transport/agent.token": Path(manifest["compose_path"]).parent / "agent.token",
        "/runtime/harness.json": Path(manifest["configs"]["agent-origin"]),
        "/projection/input.json": Path(manifest["compose_path"]).parent / "projected-input.json",
    }
    labels = actual["Config"]["Labels"]
    project = labels["com.docker.compose.project"]
    if manifest["agent_network_roles"] not in (["agent_data"], ["agent_data", "provider"]):
        raise ValueError("unexpected agent network role")
    for role in manifest["agent_network_roles"]:
        network_name = project + "_" + role
        networks = json.loads(command([*docker_prefix, "network", "inspect", network_name]))
        if len(networks) != 1 or networks[0]["Internal"] is not (role != "provider"):
            raise ValueError("actual agent network isolation differs from declared role")
    if (
        set(mounts) != set(expected)
        or any(item["RW"] for item in mounts.values())
        or any(
            Path(mounts[target]["Source"]).resolve() != source.resolve()
            for target, source in expected.items()
        )
        or set(actual["NetworkSettings"]["Networks"])
        != {project + "_" + role for role in manifest["agent_network_roles"]}
        or actual["Config"]["User"] != f"{os.getuid()}:{os.getgid()}"
        or not host["ReadonlyRootfs"]
        or "ALL" not in host["CapDrop"]
        or "no-new-privileges:true" not in host["SecurityOpt"]
        or host["PortBindings"]
        or actual["Config"]["Cmd"][0] != "harness-worker"
    ):
        raise ValueError("actual agent boundary differs from restricted topology")
    package = Path(least_privilege_agent.__file__).parent
    expected_sources = {
        str(p.relative_to(package)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in package.rglob("*.py")
    }
    script = (
        "import hashlib,json;from pathlib import Path;import least_privilege_agent;"
        "p=Path(least_privilege_agent.__file__).parent;"
        "print(json.dumps({str(f.relative_to(p)):hashlib.sha256(f.read_bytes()).hexdigest() "
        "for f in p.rglob('*.py')}))"
    )
    actual_sources = json.loads(
        command([*compose_argv, "exec", "-T", "agent-origin", "/opt/venv/bin/python", "-c", script])
    )
    if actual_sources != expected_sources:
        raise ValueError("rebuild runtime image from the current package before provider dispatch")
    if expected_principal_catalog_sha256 is not None:
        state = Path(manifest["compose_path"]).parent
        from least_privilege_agent.harness.principal_freeze import verify_principal_bindings

        verify_principal_bindings(state, expected_principal_catalog_sha256, container=True)
        for role in ("gateway", "controller"):
            service_id = command([*compose_argv, "ps", "--quiet", role]).decode().strip()
            service = json.loads(command([*docker_prefix, "inspect", service_id]))[0]
            service_mounts = {item["Destination"]: item for item in service["Mounts"]}
            if (
                len(service_mounts) != len(service["Mounts"])
                or service["Config"]["Cmd"]
                != ["service", "--component", role, "--config", "/runtime/service.json"]
                or any(
                    target not in service_mounts
                    or service_mounts[target]["Type"] != "bind"
                    or service_mounts[target]["RW"] is not False
                    or Path(service_mounts[target]["Source"]) != source
                    for target, source in (
                        ("/inputs/principals.json", state / "principals.json"),
                        ("/runtime/service.json", state / ("container-" + role + ".json")),
                    )
                )
            ):
                raise ValueError("actual principal catalog mount or service command changed")
            script = (
                "import hashlib,json;from pathlib import Path;"
                "c=json.loads(Path('/runtime/service.json').read_bytes());"
                "print(json.dumps([c['principal_catalog_path'],"
                "hashlib.sha256(Path('/inputs/principals.json').read_bytes()).hexdigest()]))"
            )
            binding = json.loads(
                command([*compose_argv, "exec", "-T", role, "/opt/venv/bin/python", "-c", script])
            )
            if binding != ["/inputs/principals.json", expected_principal_catalog_sha256]:
                raise ValueError("actual principal catalog bytes or reference changed")
    return {
        "container_id": identity,
        "image_id": actual["Image"],
        "service_images_verified": images_verified,
        "read_only_mount_targets": sorted(mounts),
        "package_source_verified": True,
        "network_roles": manifest["agent_network_roles"],
        "network_isolation_verified": True,
        "exact_mounts_verified": True,
        "trusted_control_mounted": False,
        **(
            {
                "principal_catalog_sha256": expected_principal_catalog_sha256,
                "principal_catalog_verified": True,
            }
            if expected_principal_catalog_sha256 is not None
            else {}
        ),
    }
