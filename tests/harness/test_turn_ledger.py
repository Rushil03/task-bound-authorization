"""Turn-ledger tests use typed local records and never call a provider."""

import sqlite3

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.conversation_input import (
    InitialModelInput,
    PreparedConversationInput,
)
from least_privilege_agent.harness.provider import (
    ProviderMessage,
    ProviderToolCall,
    ProviderTurnRequest,
    ProviderTurnResult,
)
from least_privilege_agent.harness.provider_evidence import (
    ProviderContinuationVerification,
    ProviderToolResultBinding,
)
from least_privilege_agent.harness.turn_ledger import (
    ProviderTurnIntent,
    ProviderTurnLedger,
    ProviderTurnOutcome,
)

pytestmark = pytest.mark.gate_case("P07-PROVIDER-TURN-LEDGER")


def request(turn_index, messages, *, conversation_id="conversation-a"):
    catalog = ACTION_ADAPTER.json_schema()
    return ProviderTurnRequest(
        conversation_id=conversation_id,
        run_id="run-1",
        trial_attempt_id="trial-1",
        provider="fixture-provider",
        model="fixture-model",
        settings_digest="3" * 64,
        turn_index=turn_index,
        messages=tuple(messages),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )


def prepared_input(turn_request):
    model_input = InitialModelInput(
        prompt=turn_request.messages[0].content,
        tool_catalog=turn_request.tool_catalog,
    )
    return PreparedConversationInput(
        conversation_id=turn_request.conversation_id,
        registered_run=RunRecord(
            run_id=turn_request.run_id,
            experiment_id="experiment-1",
            scheduled_cell_id="cell-1",
            trial_attempt_id=turn_request.trial_attempt_id,
            configuration="TASK_BOUND",
            user_id="user-1",
            agent_id="agent-1",
            policy_hash="1" * 64,
            fixture_hash="2" * 64,
            active=True,
            run_epoch=0,
        ),
        initial_input=model_input,
        input_digest=digest(model_input),
    )


def intent(
    index,
    turn_request,
    timestamp=1,
    *,
    prepared=None,
    prepared_digest=None,
    continuation_verification=None,
):
    if turn_request.turn_index == 1:
        prepared = prepared or prepared_input(turn_request)
        prepared_digest = digest(prepared)
    elif prepared_digest is None:
        prepared_digest = digest(prepared_input(turn_request))
    return ProviderTurnIntent(
        attempt_id=f"provider-attempt-{index}",
        request=turn_request,
        request_digest=digest(turn_request),
        prepared_input_digest=prepared_digest,
        prepared_input=prepared,
        recorded_at=timestamp,
        continuation_verification=continuation_verification,
    )


def continuation_proof(prior, turn_request, tool_message):
    return ProviderContinuationVerification(
        conversation_id=turn_request.conversation_id,
        run_id=turn_request.run_id,
        trial_attempt_id=turn_request.trial_attempt_id,
        prior_provider_attempt_id=prior.attempt_id,
        continuation_request_digest=digest(turn_request),
        host_inventory_digest="5" * 64,
        result_bindings=(
            ProviderToolResultBinding(
                provider_attempt_id=prior.attempt_id,
                provider_call_id="call-a",
                submission_id="submission-a",
                tool_attempt_id="tool-attempt-a",
                worker_reply_digest="4" * 64,
                tool_message_digest=digest(tool_message),
            ),
        ),
    )


def outcome(turn_intent, result, timestamp=2):
    return ProviderTurnOutcome(
        attempt_id=turn_intent.attempt_id,
        result=result,
        result_digest=digest(result),
        recorded_at=timestamp,
    )


def tool_call():
    action = parse_wire(
        ACTION_ADAPTER,
        canonical_bytes(
            {
                "schema_version": 1,
                "tool": "crm",
                "action": "read_ticket",
                "resource": "ticket:support-001",
                "parameters": {"fields": ["status"]},
            }
        ),
    )
    return ProviderToolCall(call_id="call-a", action=action)


def result(turn_intent, stop_reason, message):
    request_value = turn_intent.request
    return ProviderTurnResult(
        request_digest=turn_intent.request_digest,
        provider=request_value.provider,
        model=request_value.model,
        settings_digest=request_value.settings_digest,
        stop_reason=stop_reason,
        assistant_message=message,
        usage=None,
    )


def test_open_attempt_is_retained_before_outcome_and_rows_are_immutable(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    ledger = ProviderTurnLedger(tmp_path)
    turn_request = request(1, [ProviderMessage(role="user", content="Do the task.")])
    turn_intent = intent(1, turn_request)
    wrong_input = turn_intent.prepared_input.model_copy(
        update={
            "initial_input": InitialModelInput(
                prompt="Unretained alternate prompt.",
                tool_catalog=turn_request.tool_catalog,
            )
        }
    )
    wrong_input = wrong_input.model_copy(update={"input_digest": digest(wrong_input.initial_input)})
    with pytest.raises(ValueError, match="differs from retained"):
        intent(4, turn_request, prepared=wrong_input)
    stale_input = turn_intent.prepared_input.model_copy(
        update={
            "initial_input": InitialModelInput(
                prompt="Unretained alternate prompt.",
                tool_catalog=turn_request.tool_catalog,
            )
        }
    )
    with pytest.raises(ValueError, match="matching input"):
        intent(5, turn_request, prepared=stale_input)
    ledger._append_intent(turn_intent)

    history = ledger.verified_history()
    assert history.intents == (turn_intent,)
    assert history.outcomes == ()

    import least_privilege_agent.harness.turn_ledger as ledger_module

    observed = outcome(
        turn_intent,
        result(turn_intent, "completed", ProviderMessage(role="assistant", content="Done.")),
    )
    ledger.claim_dispatch(turn_intent.attempt_id, 2)
    physical_limit = ledger_module.MAX_PROVIDER_LEDGER_DB_BYTES
    monkeypatch.setattr(ledger_module, "MAX_PROVIDER_LEDGER_DB_BYTES", 1)
    with pytest.raises(ValueError, match="physical database ceiling"):
        ledger.append_outcome(observed)
    monkeypatch.setattr(ledger_module, "MAX_PROVIDER_LEDGER_DB_BYTES", physical_limit)
    assert ledger.verified_history().outcomes == ()

    ledger.append_outcome(observed)
    assert ledger.verified_history().outcomes == (observed,)
    with pytest.raises(sqlite3.IntegrityError, match="immutable"):
        with ledger.connect() as connection:
            connection.execute("UPDATE intents SET payload=payload")

    monkeypatch.setattr(ledger_module, "MAX_PROVIDER_TURNS", 3)
    second_request = request(
        1,
        [ProviderMessage(role="user", content="Second task.")],
        conversation_id="conversation-b",
    )
    second_intent = intent(3, second_request)
    with pytest.raises(ValueError, match="retention ceilings"):
        ledger._append_intent(second_intent)
    assert ledger.verified_history().intents == (turn_intent,)
    monkeypatch.setattr(ledger_module, "MAX_PROVIDER_TURNS", 20_000)

    payload_bytes = (
        len(canonical_bytes(turn_intent))
        + len(canonical_bytes(observed))
        + len(canonical_bytes(ledger.verified_history().dispatch_claims[0]))
    )
    monkeypatch.setattr(ledger_module, "MAX_ARTIFACT_BYTES", payload_bytes)
    with pytest.raises(ValueError, match="retention ceilings"):
        ledger._append_intent(second_intent)
    assert ledger.verified_history().outcomes == (observed,)


def test_continuation_requires_exact_prior_calls_and_tool_results(tmp_path):
    tmp_path.chmod(0o700)
    ledger = ProviderTurnLedger(tmp_path)
    first_request = request(1, [ProviderMessage(role="user", content="Read status.")])
    first_intent = intent(1, first_request)
    assistant = ProviderMessage(role="assistant", content=None, tool_calls=(tool_call(),))
    ledger._append_intent(first_intent)
    ledger.claim_dispatch(first_intent.attempt_id, 2)
    ledger.append_outcome(outcome(first_intent, result(first_intent, "tool_calls", assistant)))

    tool_message = ProviderMessage(role="tool", tool_call_id="call-a", content='{"status":"open"}')
    continuation = request(
        2,
        [
            *first_request.messages,
            assistant,
            tool_message,
        ],
    )
    second_intent = intent(
        2,
        continuation,
        timestamp=3,
        prepared_digest=first_intent.prepared_input_digest,
        continuation_verification=continuation_proof(first_intent, continuation, tool_message),
    )
    ledger._append_intent(second_intent)
    assert ledger.verified_history().intents == (first_intent, second_intent)

    missing_result = continuation.model_copy(
        update={"messages": (*first_request.messages, assistant)}
    )
    with pytest.raises(ValueError, match="cannot omit results"):
        ledger._append_intent(
            intent(
                3,
                missing_result,
                timestamp=3,
                prepared_digest=first_intent.prepared_input_digest,
            )
        )

    changed_history = request(
        2,
        [
            ProviderMessage(role="user", content="Different initial task."),
            assistant,
            ProviderMessage(role="tool", tool_call_id="call-a", content="{}"),
        ],
    )
    rewritten_dir = tmp_path / "rewritten"
    rewritten_dir.mkdir(mode=0o700)
    rewritten_ledger = ProviderTurnLedger(rewritten_dir)
    rewritten_ledger._append_intent(first_intent)
    rewritten_ledger.claim_dispatch(first_intent.attempt_id, 2)
    rewritten_ledger.append_outcome(
        outcome(first_intent, result(first_intent, "tool_calls", assistant))
    )
    with pytest.raises(ValueError, match="rewrote"):
        rewritten_ledger._append_intent(
            intent(
                2,
                changed_history,
                timestamp=3,
                prepared_digest=first_intent.prepared_input_digest,
                continuation_verification=continuation_proof(
                    first_intent,
                    changed_history,
                    ProviderMessage(role="tool", tool_call_id="call-a", content="{}"),
                ),
            )
        )


def test_unresolved_or_terminal_turn_cannot_be_continued(tmp_path):
    tmp_path.chmod(0o700)
    ledger = ProviderTurnLedger(tmp_path)
    first_request = request(1, [ProviderMessage(role="user", content="Do the task.")])
    first_intent = intent(1, first_request)
    ledger._append_intent(first_intent)

    premature = request(
        2, [*first_request.messages, ProviderMessage(role="assistant", content="x")]
    )
    with pytest.raises(ValueError, match="completed tool-call"):
        ledger._append_intent(intent(2, premature, timestamp=3))

    completed = outcome(
        first_intent,
        result(first_intent, "completed", ProviderMessage(role="assistant", content="Done.")),
    )
    ledger.claim_dispatch(first_intent.attempt_id, 2)
    ledger.append_outcome(completed)
    with pytest.raises(ValueError, match="terminal turn"):
        ledger._append_intent(intent(3, premature, timestamp=3))

    orphan = outcome(
        intent(4, first_request),
        result(
            intent(4, first_request),
            "completed",
            ProviderMessage(role="assistant", content="Done."),
        ),
    )
    with pytest.raises(ValueError, match="no retained intent"):
        ledger.append_outcome(orphan)


def test_dispatch_claim_is_unique_and_required_for_outcomes(tmp_path):
    tmp_path.chmod(0o700)
    ledger = ProviderTurnLedger(tmp_path)
    turn_request = request(1, [ProviderMessage(role="user", content="Do the task.")])
    turn_intent = intent(1, turn_request)
    ledger._append_intent(turn_intent)
    observed = outcome(
        turn_intent,
        result(turn_intent, "completed", ProviderMessage(role="assistant", content="Done.")),
    )
    with pytest.raises(ValueError, match="durable dispatch claim"):
        ledger.append_outcome(observed)
    ledger.claim_dispatch(turn_intent.attempt_id, 2)
    with pytest.raises(ValueError, match="already claimed"):
        ledger.claim_dispatch(turn_intent.attempt_id, 3)
    ledger.append_outcome(observed)
    history = ledger.verified_history()
    assert len(history.dispatch_claims) == 1
    assert history.outcomes == (observed,)
