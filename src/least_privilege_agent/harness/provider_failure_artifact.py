"""Checksum-bound evidence of rejected provider responses; never resend permission."""

import hashlib
import os
import stat
from pathlib import Path
from time import time
from typing import Literal

from least_privilege_agent.contracts.base import Digest, Epoch, Identifier, StrictModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.openai_adapter import (
    MAX_RESPONSE_BYTES,
    RawResponseReceipt,
    decode_response,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class ProviderFailureArtifact(StrictModel):
    attempt_id: Identifier
    request_digest: Digest
    dispatch_claim_digest: Digest
    receipt_sha256: Digest
    kind: Literal["HTTP_ERROR", "UNSUPPORTED_RESPONSE"]
    recorded_at: Epoch


def verify_failure(record, history, receipt_path: Path, response_path: Path):
    record = ProviderFailureArtifact.model_validate_json(record.model_dump_json(), strict=True)
    intents = {i.attempt_id: i for i in history.intents}
    claims = {c.attempt_id: c for c in history.dispatch_claims}
    intent, claim = intents.get(record.attempt_id), claims.get(record.attempt_id)
    if (
        intent is None
        or claim is None
        or record.request_digest != intent.request_digest
        or record.dispatch_claim_digest != digest(claim)
        or record.recorded_at < claim.claimed_at
        or intent.request.provider != "openai"
        or any(o.attempt_id == record.attempt_id for o in history.outcomes)
    ):
        raise ValueError("failure artifact lacks an exact unresolved claimed intent")
    receipt = read_json_artifact(
        RawResponseReceipt,
        receipt_path,
        expected_sha256=record.receipt_sha256,
        max_bytes=65_536,
        max_values=128,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if (
        receipt.request_digest != intent.request_digest
        or receipt.settings_digest != intent.request.settings_digest
        or (record.kind == "UNSUPPORTED_RESPONSE") != (receipt.http_status == 200)
    ):
        raise ValueError("failure receipt differs from the exact request or failure kind")
    fd = os.open(response_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > MAX_RESPONSE_BYTES
        ):
            raise ValueError("failure response must be a private bounded regular file")
        raw = stream.read(MAX_RESPONSE_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != receipt.response_sha256:
        raise ValueError("failure raw response checksum mismatch")
    if record.kind == "UNSUPPORTED_RESPONSE":
        try:
            decode_response(intent.request, raw)
        except ValueError, KeyError, TypeError, RecursionError, AttributeError:
            pass
        else:
            raise ValueError("dispatchable provider output cannot be classified as unsupported")
    return record


def publish_provider_failure(provider_ledger, attempt_id, failure, output_path):
    history = provider_ledger.verified_history()
    intent = next((i for i in history.intents if i.attempt_id == attempt_id), None)
    claim = next((c for c in history.dispatch_claims if c.attempt_id == attempt_id), None)
    if intent is None or claim is None:
        raise ValueError("provider failure lacks retained request and dispatch claim")
    record = ProviderFailureArtifact(
        attempt_id=attempt_id,
        request_digest=intent.request_digest,
        dispatch_claim_digest=digest(claim),
        receipt_sha256=failure.receipt_sha256,
        kind=failure.kind,
        recorded_at=int(time()),
    )
    verify_failure(record, history, failure.receipt_path, failure.response_path)
    checksum = publish_private_inventory(
        ProviderFailureArtifact,
        record,
        output_path,
        max_bytes=65_536,
        max_values=128,
    )
    return record, checksum
