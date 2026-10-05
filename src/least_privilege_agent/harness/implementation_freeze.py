"""Bind development execution to observed package, interpreter and installed versions."""

import hashlib
import os
import stat
import sys
from importlib.metadata import distributions
from pathlib import Path

import least_privilege_agent
from least_privilege_agent.contracts.serialization import digest


def implementation_digest():
    package = Path(least_privilege_agent.__file__).parent
    sources = {}
    for path in sorted(package.rglob("*.py")):
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > 1_048_576:
                raise ValueError("implementation source must be a bounded regular file")
            raw = stream.read(1_048_577)
            if len(raw) > 1_048_576:
                raise ValueError("implementation source exceeded its byte limit")
            sources[str(path.relative_to(package))] = hashlib.sha256(raw).hexdigest()
    if not sources:
        raise ValueError("installed implementation sources are unavailable")
    versions = sorted([item.metadata["Name"], item.version] for item in distributions())
    return digest(
        {
            "algorithm": "development-implementation-v1",
            "package_sources": sources,
            "python": list(sys.version_info),
            "implementation": sys.implementation.name,
            "installed_distributions": versions,
        }
    )


def verify_implementation(expected):
    if expected is None or implementation_digest() != expected:
        raise ValueError("development implementation differs from its admitted freeze")
