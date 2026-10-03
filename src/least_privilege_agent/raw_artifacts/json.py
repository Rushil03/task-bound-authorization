"""Read checksum-bound artifacts with explicit byte and structural limits."""

import hashlib
import os
import re
import stat
from pathlib import Path

from pydantic import TypeAdapter, ValidationError

from least_privilege_agent.contracts.serialization import (
    WireError,
    _decode_bounded_json,
    canonical_bytes,
)

# Implementation ceilings, not study settings; callers must supply tighter frozen limits.
MAX_ARTIFACT_BYTES = 64 * 1024 * 1024
MAX_ARTIFACT_VALUES = 1_000_000


class ArtifactError(ValueError):
    """Sanitized ingestion failure; raw evidence stays under operator custody."""


def read_json_artifact[T](
    schema: type[T] | TypeAdapter[T],
    path: Path,
    *,
    expected_sha256: str,
    max_bytes: int,
    max_values: int,
    expected_owner_uid: int | None = None,
    expected_mode: int | None = None,
) -> T:
    """Require a trusted checksum and limits; refuse partial or silently truncated evidence."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_ARTIFACT_BYTES:
        raise ArtifactError("invalid artifact byte limit")
    if type(max_values) is not int or not 1 <= max_values <= MAX_ARTIFACT_VALUES:
        raise ArtifactError("invalid artifact value limit")
    if expected_owner_uid is not None and (
        type(expected_owner_uid) is not int or expected_owner_uid < 0
    ):
        raise ArtifactError("invalid artifact owner requirement")
    if expected_mode is not None and (
        type(expected_mode) is not int or not 0 <= expected_mode <= 0o777
    ):
        raise ArtifactError("invalid artifact mode requirement")
    if type(expected_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise ArtifactError("invalid expected artifact checksum")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > max_bytes:
                raise ArtifactError("artifact must be a bounded regular file")
            if (
                expected_owner_uid is not None
                and metadata.st_uid != expected_owner_uid
                or expected_mode is not None
                and stat.S_IMODE(metadata.st_mode) != expected_mode
            ):
                raise ArtifactError("artifact owner or mode differs from its custody requirement")
            raw = stream.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ArtifactError("artifact byte limit exceeded")
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ArtifactError("artifact checksum mismatch")
        value = _decode_bounded_json(raw, max_bytes=max_bytes)
        pending, count = [value], 0
        while pending:
            current = pending.pop()
            count += 1
            if count > max_values:
                raise ArtifactError("artifact value limit exceeded")
            if isinstance(current, dict):
                pending.extend(current.keys())
                pending.extend(current.values())
            elif isinstance(current, list):
                pending.extend(current)
        adapter = schema if isinstance(schema, TypeAdapter) else TypeAdapter(schema)
        return adapter.validate_json(canonical_bytes(value), strict=True)
    except OSError:
        raise ArtifactError("artifact file unavailable") from None
    except WireError, ValidationError:
        raise ArtifactError("artifact violates strict JSON or schema") from None
