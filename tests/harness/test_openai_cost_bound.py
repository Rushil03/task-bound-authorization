"""Hand-calculated usage bounds, not billing records or simulated provider services."""

import hashlib
import json

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import digest
from least_privilege_agent.harness.openai_adapter import OpenAISettings, decode_response
from least_privilege_agent.harness.openai_cost_bound import (
    account_abandoned_hold,
    account_response_bound,
)
from least_privilege_agent.harness.provider import ProviderMessage, ProviderTurnRequest
from least_privilege_agent.harness.provider_budget import (
    CostSettlement,
    ProviderBudget,
    ProviderBudgetLedger,
)

pytestmark = pytest.mark.gate_case("P07-OPENAI-COST-BOUND")


def test_usage_bound_releases_only_proven_ceiling_and_never_claims_actual_billing(tmp_path):
    tmp_path.chmod(0o700)
    settings = OpenAISettings()
    catalog = ACTION_ADAPTER.json_schema()
    request = ProviderTurnRequest(
        conversation_id="bound-golden",
        run_id="bound-run",
        trial_attempt_id="bound-trial",
        provider="openai",
        model=settings.model,
        settings_digest=digest(settings),
        turn_index=1,
        messages=(ProviderMessage(role="user", content="Synthetic usage-bound vector."),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )
    budget = ProviderBudget(
        budget_id="bound-golden-budget",
        currency="USD",
        provider="openai",
        model=settings.model,
        settings_digest=digest(settings),
        ceiling_micro_usd=25_000_000,
        max_call_micro_usd=1_000_000,
        max_trial_micro_usd=2_000_000,
        max_trial_calls=12,
    )
    ledger = ProviderBudgetLedger(tmp_path, budget)
    reservation = ledger.reserve("bound-attempt", request)
    body = {
        "model": settings.model,
        "status": "completed",
        "service_tier": "default",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "done"}],
            }
        ],
        "usage": {"input_tokens": 1000, "output_tokens": 10},
    }
    response = tmp_path / "response.json"
    response.write_bytes(json.dumps(body).encode())
    response.chmod(0o600)
    checksum = hashlib.sha256(response.read_bytes()).hexdigest()
    result = decode_response(request, response.read_bytes())
    with pytest.raises(ValueError, match="retained provider outcome"):
        account_response_bound(
            ledger,
            "bound-attempt",
            settings,
            request,
            response,
            checksum,
            tmp_path / "wrong-outcome.json",
            expected_result=result.model_copy(update={"stop_reason": "refusal"}),
        )
    assert not (tmp_path / "wrong-outcome.json").exists()
    assert ledger.snapshot().unresolved_attempt_ids == ("bound-attempt",)
    proof = account_response_bound(
        ledger,
        "bound-attempt",
        settings,
        request,
        response,
        checksum,
        tmp_path / "proof.json",
        expected_result=result,
    )
    assert proof.maximum_micro_usd == 510
    reopened = ProviderBudgetLedger(tmp_path, budget)
    snapshot = reopened.snapshot()
    assert snapshot.settled_micro_usd == 0
    assert snapshot.accounted_upper_bound_micro_usd == 510
    assert snapshot.remaining_micro_usd == 25_000_000 - 510
    assert snapshot.reserved_micro_usd == 0 and snapshot.unresolved_attempt_ids == ()
    with pytest.raises(ValueError, match="upper bound"):
        reopened.settle(
            CostSettlement(
                attempt_id="bound-attempt",
                reservation_digest=digest(reservation),
                actual_micro_usd=1,
                evidence_sha256="1" * 64,
                recorded_at=reservation.recorded_at,
            )
        )
    assert reopened.snapshot().settlements == ()
    second = request.model_copy(update={"turn_index": 2})
    reopened.reserve("unknown-attempt", second)
    for invalid in (
        {**body, "usage": None},
        {**body, "service_tier": "fast"},
        {**body, "usage": {"input_tokens": 1_050_001, "output_tokens": 1}},
    ):
        response.write_bytes(json.dumps(invalid).encode())
        sha = hashlib.sha256(response.read_bytes()).hexdigest()
        with pytest.raises(ValueError):
            account_response_bound(
                reopened,
                "unknown-attempt",
                settings,
                second,
                response,
                sha,
                tmp_path / "rejected.json",
                expected_result=decode_response(second, response.read_bytes()),
            )
        assert reopened.snapshot().unresolved_attempt_ids == ("unknown-attempt",)
        assert not (tmp_path / "rejected.json").exists()
    with pytest.raises(ValueError, match="checksum"):
        account_response_bound(
            reopened,
            "unknown-attempt",
            settings,
            second,
            response,
            "0" * 64,
            tmp_path / "rejected.json",
            expected_result=decode_response(second, response.read_bytes()),
        )
    abandoned = account_abandoned_hold(
        reopened, "unknown-attempt", settings, second, tmp_path / "abandoned.json"
    )
    assert abandoned.maximum_model_charge_micro_usd == 527_048
    assert abandoned.consumed_micro_usd == 1_000_000
    assert abandoned.automatic_retry_allowed is False
    snapshot = reopened.snapshot()
    assert snapshot.unresolved_attempt_ids == ()
    assert snapshot.accounted_upper_bound_micro_usd == 1_000_510
    assert snapshot.settlements == () and snapshot.settled_micro_usd == 0
