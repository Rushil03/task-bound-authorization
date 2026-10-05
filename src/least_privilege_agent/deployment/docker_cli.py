"""Retain trusted Docker client selection across sanitized host worker launches."""

import os
import shutil


def docker_client_argv():
    executable = shutil.which("docker")
    if executable is None:
        raise RuntimeError("Docker client is unavailable")
    argv = [executable]
    # The worker drops inherited environment, including provider credentials.
    # Only operator-selected Docker connection/configuration options cross it.
    host = os.environ.get("DOCKER_HOST")
    context = os.environ.get("DOCKER_CONTEXT")
    if context:
        argv.extend(("--context", context))
    elif host:
        argv.extend(("--host", host))
    if configuration := os.environ.get("DOCKER_CONFIG"):
        argv.extend(("--config", configuration))
    return argv


def teardown_container_project(compose, project):
    """Require both Compose completion and actual removal of owned resources."""
    import subprocess

    stopped = subprocess.run(
        compose + ["down", "--volumes", "--remove-orphans"],
        capture_output=True,
        timeout=60,
        check=False,
    )
    docker = compose[: compose.index("compose")]
    inspections = [
        subprocess.run(
            docker + command + ["--filter", "label=com.docker.compose.project=" + project],
            capture_output=True,
            timeout=15,
            check=False,
        )
        for command in (["ps", "-aq"], ["network", "ls", "-q"], ["volume", "ls", "-q"])
    ]
    return {
        "exit_code": stopped.returncode,
        "resources_absent": (
            not any(item.stdout.strip() for item in inspections)
            if all(item.returncode == 0 for item in inspections)
            else None
        ),
        "resource_inspection_exit_codes": [item.returncode for item in inspections],
    }


def container_cleanup_status(record):
    """A successful command alone does not establish complete resource removal."""
    if type(record.get("exit_code")) is not int:
        raise ValueError("container teardown lacks an actual exit code")
    absent = record.get("resources_absent")
    if absent is not None and type(absent) is not bool:
        raise ValueError("container resource removal must be a nullable boolean")
    if record["exit_code"] != 0 or absent is False:
        return "FAILED"
    return "SUCCEEDED" if absent is True else "MISSING"
