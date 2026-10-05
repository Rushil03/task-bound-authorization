"""Local custody vectors, not simulated HTTP services or provider-run evidence."""

import hashlib
from time import time

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.conversation_input import (
    InitialModelInput,
    PreparedConversationInput,
)
from least_privilege_agent.harness.openai_adapter import (
    OpenAIResponseFailure,
    OpenAISettings,
    RawResponseReceipt,
)
from least_privilege_agent.harness.provider import initial_provider_request
from least_privilege_agent.harness.provider_failure_artifact import (
    publish_provider_failure,
    verify_failure,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.turn_ledger import ProviderTurnIntent, ProviderTurnLedger


@pytest.mark.gate_case("P07-PROVIDER-FAILURE-ARTIFACT")
def test_failure_artifact_requires_exact_claim_and_reproducibly_unsupported_private_response(
    tmp_path,
):
    tmp_path.chmod(0o700)
    settings = OpenAISettings()
    initial = InitialModelInput(
        prompt="Local custody vector.", tool_catalog=ACTION_ADAPTER.json_schema()
    )
    prepared = PreparedConversationInput(
        conversation_id="failure-vector",
        registered_run=RunRecord(
            run_id="failure-run",
            experiment_id="vector-experiment",
            scheduled_cell_id="vector-cell",
            trial_attempt_id="vector-trial",
            configuration="TASK_BOUND",
            user_id="vector-user",
            agent_id="vector-agent",
            policy_hash="1" * 64,
            fixture_hash="2" * 64,
            active=True,
            run_epoch=0,
        ),
        initial_input=initial,
        input_digest=digest(initial),
    )
    request = initial_provider_request(
        prepared, provider="openai", model=settings.model, settings_digest=digest(settings)
    )
    now = int(time())
    ledger = ProviderTurnLedger(tmp_path)
    intent = ProviderTurnIntent(
        attempt_id="failed-turn",
        request=request,
        request_digest=digest(request),
        prepared_input_digest=digest(prepared),
        prepared_input=prepared,
        recorded_at=now,
    )
    ledger._append_intent(intent)
    raw = tmp_path / "response.json"
    raw.write_bytes(b'{"output": []}')
    raw.chmod(0o600)
    receipt = RawResponseReceipt(
        request_digest=digest(request),
        settings_digest=digest(settings),
        response_sha256=hashlib.sha256(raw.read_bytes()).hexdigest(),
        http_status=200,
    )
    receipt_path = tmp_path / "receipt.json"
    sha = publish_private_inventory(
        RawResponseReceipt, receipt, receipt_path, max_bytes=65_536, max_values=128
    )
    failure = OpenAIResponseFailure("UNSUPPORTED_RESPONSE", raw, receipt_path, sha)
    output = tmp_path / "failure.json"
    with pytest.raises(ValueError, match="dispatch claim"):
        publish_provider_failure(ledger, "failed-turn", failure, output)
    assert not output.exists()
    ledger.claim_dispatch("failed-turn", now)
    record, checksum = publish_provider_failure(ledger, "failed-turn", failure, output)
    assert checksum == hashlib.sha256(output.read_bytes()).hexdigest()
    assert (
        verify_failure(record, ProviderTurnLedger(tmp_path).verified_history(), receipt_path, raw)
        == record
    )
    with pytest.raises(ValueError, match="unresolved claimed intent"):
        verify_failure(
            record.model_copy(update={"request_digest": "0" * 64}),
            ledger.verified_history(),
            receipt_path,
            raw,
        )
    raw.chmod(0o644)
    with pytest.raises(ValueError, match="private bounded"):
        verify_failure(record, ledger.verified_history(), receipt_path, raw)
    raw.chmod(0o600)
    raw.write_bytes(
        canonical_bytes(
            {
                "model": settings.model,
                "status": "completed",
                "output": [
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": "done"}],
                    }
                ],
                "usage": None,
            }
        )
    )
    with pytest.raises(ValueError, match="checksum"):
        verify_failure(record, ledger.verified_history(), receipt_path, raw)
    accepted_receipt = receipt.model_copy(
        update={"response_sha256": hashlib.sha256(raw.read_bytes()).hexdigest()}
    )
    accepted_path = tmp_path / "accepted-receipt.json"
    accepted_sha = publish_private_inventory(
        RawResponseReceipt, accepted_receipt, accepted_path, max_bytes=65_536, max_values=128
    )
    with pytest.raises(ValueError, match="dispatchable provider output"):
        verify_failure(
            record.model_copy(update={"receipt_sha256": accepted_sha}),
            ledger.verified_history(),
            accepted_path,
            raw,
        )
    assert ledger.verified_history().outcomes == ()
    with pytest.raises(ValueError, match="already claimed"):
        ledger.claim_dispatch("failed-turn", now)
