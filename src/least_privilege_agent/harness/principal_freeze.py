"""Verify the exact private principal authority admitted for a developer run."""

import hashlib
import os
import stat

from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.raw_artifacts.json import read_json_artifact


def verify_principal_catalog(path, expected_sha256):
    if expected_sha256 is None:
        raise ValueError("paid execution requires an admitted principal catalog")
    try:
        return read_json_artifact(
            PrincipalCatalog,
            path,
            expected_sha256=expected_sha256,
            max_bytes=1_048_576,
            max_values=100_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
    except ValueError:
        raise ValueError("principal catalog changed or violates admitted custody") from None


def _private_json(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise ValueError("principal binding configuration unavailable") from None
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_size > 1_048_576
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
        ):
            raise ValueError("principal binding requires bounded private configuration")
        raw = stream.read(1_048_577)
    return read_json_artifact(
        dict,
        path,
        expected_sha256=hashlib.sha256(raw).hexdigest(),
        max_bytes=1_048_576,
        max_values=100_000,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )


def verify_principal_bindings(state, expected_sha256, *, container=False):
    """Require both trusted services to reference the exact admitted authority file."""
    state = state.absolute()
    verify_principal_catalog(state / "principals.json", expected_sha256)
    manifest = _private_json(state / "stack.json")
    configs = manifest.get("configs")
    if not isinstance(configs, dict):
        raise ValueError("principal service configuration missing")
    for role in ("gateway", "controller"):
        config_path = state / (("container-" if container else "") + role + ".json")
        if configs.get(role) != str(config_path):
            raise ValueError("principal service configuration differs from prepared namespace")
        config = _private_json(config_path)
        expected_path = "/inputs/principals.json" if container else str(state / "principals.json")
        if config.get("principal_catalog_path") != expected_path:
            raise ValueError("principal catalog reference differs from admitted authority")
