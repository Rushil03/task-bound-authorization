"""Verify the exact private principal authority admitted for a developer run."""

import os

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
