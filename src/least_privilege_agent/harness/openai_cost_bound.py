"""Reviewed usage-based maximum charge accounting; not an invoice reconciliation."""

import hashlib
import os
import stat
from pathlib import Path
from time import time
from typing import Literal

from least_privilege_agent.contracts.base import Count, Digest, StrictModel
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.openai_adapter import (
    MAX_RESPONSE_BYTES,
    OpenAISettings,
    decode_response,
    responses_payload,
)
from least_privilege_agent.harness.provider import ProviderTurnRequest, ProviderTurnResult
from least_privilege_agent.harness.provider_budget import (
    BoundedCostReservation,
    CostUpperBound,
    ProviderBudgetLedger,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory

# Conservative declared bounds, deliberately above reviewed default-tier token prices.
RATE_BOUND = {
    "model": "gpt-6-luna",
    "currency": "USD",
    "reviewed_date": "2026-10-04",
    "input_micro_usd_per_million": 500_000,
    "output_micro_usd_per_million": 1_000_000,
    "source": "https://developers.openai.com/api/docs/pricing",
}


class OpenAICostProof(StrictModel):
    reservation_digest: Digest
    request_digest: Digest
    response_sha256: Digest
    rate_bound_digest: Digest
    input_tokens: Count
    output_tokens: Count
    maximum_micro_usd: Count


class AbandonedHoldProof(StrictModel):
    kind: Literal["ABANDONED_FULL_HOLD"] = "ABANDONED_FULL_HOLD"
    reservation_digest: Digest
    request_digest: Digest
    settings_digest: Digest
    rate_bound_digest: Digest
    maximum_model_charge_micro_usd: Count
    consumed_micro_usd: Count
    automatic_retry_allowed: Literal[False] = False


def account_abandoned_hold(ledger, attempt_id, settings, request, proof_path):
    """Operator abandonment spends the entire hold without asserting delivery or usage.

    Only the reviewed model's worst-case default-tier input/output token ceilings
    justify the cost bound. This cannot resolve or retry a provider dispatch claim.
    """
    responses_payload(settings, request)
    reservation = next(
        (r for r in ledger.snapshot().reservations if r.attempt_id == attempt_id), None
    )
    if reservation is None or reservation.request_digest != digest(request):
        raise ValueError("abandonment lacks the exact reserved request")
    numerator = (
        reservation.input_tokens if isinstance(reservation, BoundedCostReservation) else 1_050_000
    ) * RATE_BOUND["input_micro_usd_per_million"] + settings.max_output_tokens * RATE_BOUND[
        "output_micro_usd_per_million"
    ]
    maximum = (numerator + 999_999) // 1_000_000
    if maximum > reservation.reserved_micro_usd:
        raise ValueError("full hold cannot cover the reviewed model's worst-case charge")
    proof = AbandonedHoldProof(
        reservation_digest=digest(reservation),
        request_digest=digest(request),
        settings_digest=digest(settings),
        rate_bound_digest=digest(RATE_BOUND),
        maximum_model_charge_micro_usd=maximum,
        consumed_micro_usd=reservation.reserved_micro_usd,
    )
    checksum = publish_private_inventory(
        AbandonedHoldProof,
        proof,
        proof_path,
        max_bytes=65_536,
        max_values=128,
    )
    ledger.account_upper_bound(
        CostUpperBound(
            attempt_id=attempt_id,
            reservation_digest=digest(reservation),
            maximum_micro_usd=reservation.reserved_micro_usd,
            evidence_sha256=checksum,
            recorded_at=int(time()),
        )
    )
    return proof


def account_response_bound(
    ledger: ProviderBudgetLedger,
    attempt_id: str,
    settings: OpenAISettings,
    request: ProviderTurnRequest,
    response_path: Path,
    response_sha256: str,
    proof_path: Path,
    *,
    expected_result: ProviderTurnResult,
):
    """Account the trusted retained response; unknown usage keeps its cost hold."""
    responses_payload(settings, request)
    reservation = next(
        (r for r in ledger.snapshot().reservations if r.attempt_id == attempt_id), None
    )
    if reservation is None or reservation.request_digest != digest(request):
        raise ValueError("cost proof lacks the exact reserved request")
    fd = os.open(response_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > MAX_RESPONSE_BYTES
        ):
            raise ValueError("cost proof response must be a private bounded regular file")
        raw = stream.read(MAX_RESPONSE_BYTES + 1)
    if hashlib.sha256(raw).hexdigest() != response_sha256:
        raise ValueError("cost proof response checksum mismatch")
    result = decode_response(request, raw)
    if result != expected_result:
        raise ValueError("cost proof response differs from the retained provider outcome")
    # Parse the actual served tier separately; decoder has already rejected duplicate JSON keys.
    import json

    body = json.loads(raw)
    usage = result.usage
    if isinstance(reservation, BoundedCostReservation) and (
        usage is None
        or usage.input_tokens is None
        or usage.input_tokens > reservation.input_tokens
        or settings.max_output_tokens != reservation.max_output_tokens
    ):
        raise ValueError("served usage differs from bounded request reservation")
    if (
        body.get("service_tier") != "default"
        or usage is None
        or usage.input_tokens is None
        or usage.output_tokens is None
        or usage.input_tokens == 0
        or usage.input_tokens > 1_050_000
        or usage.output_tokens > settings.max_output_tokens
    ):
        raise ValueError("unknown tier/usage or exceeded model limits cannot release cost hold")
    numerator = (
        usage.input_tokens * RATE_BOUND["input_micro_usd_per_million"]
        + usage.output_tokens * RATE_BOUND["output_micro_usd_per_million"]
    )
    maximum = (numerator + 999_999) // 1_000_000
    if maximum > reservation.reserved_micro_usd:
        raise ValueError("maximum response charge exceeds reservation")
    proof = OpenAICostProof(
        reservation_digest=digest(reservation),
        request_digest=digest(request),
        response_sha256=response_sha256,
        rate_bound_digest=digest(RATE_BOUND),
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        maximum_micro_usd=maximum,
    )
    checksum = publish_private_inventory(
        OpenAICostProof, proof, proof_path, max_bytes=65_536, max_values=128
    )
    ledger.account_upper_bound(
        CostUpperBound(
            attempt_id=attempt_id,
            reservation_digest=digest(reservation),
            maximum_micro_usd=maximum,
            evidence_sha256=checksum,
            recorded_at=int(time()),
        )
    )
    return proof
