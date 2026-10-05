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
