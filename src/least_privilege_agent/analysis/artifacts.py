"""Finite scientific JSON values, separate from the integer-only security wire."""

import hashlib
import json
import math
import os
import stat
from pathlib import Path
from uuid import uuid4

from pydantic import BaseModel, TypeAdapter

from least_privilege_agent.contracts.serialization import _pairs, _reject_number
from least_privilege_agent.raw_artifacts.json import ArtifactError


def _check(value, *, max_values, max_depth=32):
    pending, count = [(value, 0)], 0
    while pending:
        current, depth = pending.pop()
        count += 1
        if count > max_values or depth > max_depth:
            raise ArtifactError("analysis artifact structural bound exceeded")
        if isinstance(current, dict):
            if any(type(k) is not str for k in current):
                raise ArtifactError("analysis JSON keys must be strings")
            pending.extend((item, depth + 1) for pair in current.items() for item in pair)
        elif isinstance(current, list):
            pending.extend((item, depth + 1) for item in current)
        elif type(current) is float:
            if not math.isfinite(current):
                raise ArtifactError("analysis values must be finite")
        elif current is not None and type(current) not in (str, int, bool):
            raise ArtifactError("unsupported analysis JSON value")


def analysis_bytes(value):
    value = value.model_dump(mode="json") if isinstance(value, BaseModel) else value
    _check(value, max_values=1_000_000)
    return json.dumps(
        value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False
    ).encode("utf-8")


def read_analysis_artifact(
    schema, path, *, expected_sha256, max_bytes=16_777_216, max_values=1_000_000
):
    if not 1 <= max_bytes <= 67_108_864 or not 1 <= max_values <= 1_000_000:
        raise ArtifactError("invalid analysis artifact limits")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_size > max_bytes
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise ArtifactError("analysis artifact violates bounded private custody")
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes or hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ArtifactError("analysis artifact checksum or byte bound differs")
    try:
        data = json.loads(
            raw.decode("utf-8", errors="strict"),
            object_pairs_hook=_pairs,
            parse_constant=_reject_number,
        )
        _check(data, max_values=max_values)
        return TypeAdapter(schema).validate_json(raw, strict=True)
    except (UnicodeError, ValueError, RecursionError) as error:
        raise ArtifactError("analysis artifact violates finite JSON or schema") from error


def publish_analysis_artifact(schema, value, output, *, max_bytes=16_777_216, max_values=1_000_000):
    output = Path(output)
    metadata = output.parent.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise ArtifactError("analysis export parent must be an owned private directory")
    raw = analysis_bytes(value)
    if len(raw) > max_bytes:
        raise ArtifactError("analysis artifact byte bound exceeded")
    checksum = hashlib.sha256(raw).hexdigest()
    pending = output.parent / (".analysis-" + str(uuid4()) + ".pending")
    descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        read_analysis_artifact(
            schema, pending, expected_sha256=checksum, max_bytes=max_bytes, max_values=max_values
        )
        os.link(pending, output, follow_symlinks=False)
    finally:
        pending.unlink(missing_ok=True)
    return checksum
