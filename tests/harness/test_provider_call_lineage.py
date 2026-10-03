"""Provider-call lineage tests use local typed evidence and no provider transport."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.command_inventory import HostCommandInventory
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
from least_privilege_agent.harness.provider_lineage import reconcile_provider_calls
from least_privilege_agent.harness.runtime import ToolCommand
from least_privilege_agent.harness.submissions import (
    HostObservation,
    HostSubmission,
    ProviderCallReference,
)
from least_privilege_agent.harness.turn_ledger import (
    ProviderTurnHistory,
    ProviderTurnIntent,
    ProviderTurnOutcome,
)

pytestmark = pytest.mark.gate_case("P07-PROVIDER-CALL-LINEAGE")


def evidence(
    *,
    state="GATEWAY_RECONCILED",
    run_id="run-1",
    inventory_run_id=None,
    bad_digest=False,
    duplicate=False,
):
    inventory_run_id = inventory_run_id or run_id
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
    catalog = ACTION_ADAPTER.json_schema()
    prompt = "Find the ticket status."
    initial = InitialModelInput(prompt=prompt, tool_catalog=catalog)
    run = RunRecord(
        run_id=run_id,
        experiment_id="experiment-1",
        scheduled_cell_id="cell-1",
        trial_attempt_id="trial-1",
        configuration="TASK_BOUND",
        user_id="user-1",
        agent_id="agent-1",
        policy_hash="1" * 64,
        fixture_hash="2" * 64,
        active=True,
        run_epoch=0,
    )
    prepared = PreparedConversationInput(
        conversation_id="conversation-1",
        registered_run=run,
        initial_input=initial,
        input_digest=digest(initial),
    )
    request = ProviderTurnRequest(
        conversation_id=prepared.conversation_id,
        run_id=run_id,
        trial_attempt_id="trial-1",
        provider="fixture-provider",
        model="fixture-model",
        settings_digest="3" * 64,
        turn_index=1,
        messages=(ProviderMessage(role="user", content=prompt),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )
    call = ProviderToolCall(call_id="call-1", action=action)
    intent = ProviderTurnIntent(
        attempt_id="provider-attempt-1",
        request=request,
        request_digest=digest(request),
        prepared_input_digest=digest(prepared),
        prepared_input=prepared,
        recorded_at=1,
    )
    result = ProviderTurnResult(
        request_digest=intent.request_digest,
        provider=request.provider,
        model=request.model,
        settings_digest=request.settings_digest,
        stop_reason="tool_calls",
        assistant_message=ProviderMessage(role="assistant", tool_calls=(call,)),
        usage=None,
    )
    outcome = ProviderTurnOutcome(
        attempt_id=intent.attempt_id,
        result=result,
        result_digest=digest(result),
        recorded_at=2,
    )
    history = ProviderTurnHistory(intents=(intent,), outcomes=(outcome,))
    reference = ProviderCallReference(
        conversation_id=request.conversation_id,
        provider_attempt_id=intent.attempt_id,
        provider_call_id=call.call_id,
        provider_request_digest="4" * 64 if bad_digest else intent.request_digest,
    )
    command = ToolCommand(idempotency_key="idempotency-1", action=action)
    submission = HostSubmission(
        submission_id="submission-1",
        run_id=inventory_run_id,
        trial_attempt_id="trial-1",
        principal_id="agent-1",
        recorded_at=3,
        command=command,
        command_digest=digest(command),
        worker_argv_digest="5" * 64,
        worker_deadline_seconds=30,
        worker_response_byte_limit=1024,
        provider_call=reference,
    )
    submissions = [] if state == "NOT_SUBMITTED" else [submission]
    if duplicate:
        submissions.append(submission.model_copy(update={"submission_id": "submission-2"}))
    observations = ()
    matched_attempts = ()
    unmatched_submissions = ()
    unmatched_attempts = ()
    snapshot_closed = True
    if state == "UNCERTAIN_DELIVERY":
        observations = (
            HostObservation(
                submission_id="submission-1",
                recorded_at=4,
                status="UNCERTAIN",
                reason="WORKER_UNCONFIRMED",
                tool_attempt_id=None,
                response_digest=None,
                protected_result_digest=None,
                protected_result_bytes=0,
                artifact_sha256=None,
            ),
        )
        unmatched_submissions = ("submission-1",)
        snapshot_closed = False
    elif state in {"HOST_ONLY_UNRECONCILED", "GATEWAY_RECONCILED"}:
        attempt_id = "gateway-attempt-1"
        observations = tuple(
            HostObservation(
                submission_id=item.submission_id,
                recorded_at=4,
                status="OBSERVED",
                reason=None,
                tool_attempt_id=f"{attempt_id}-{index}" if duplicate else attempt_id,
                response_digest="6" * 64,
                protected_result_digest=None,
                protected_result_bytes=0,
                artifact_sha256="7" * 64,
            )
            for index, item in enumerate(submissions)
        )
        if state == "GATEWAY_RECONCILED":
            matched_attempts = tuple(sorted(item.tool_attempt_id for item in observations))
        else:
            unmatched_attempts = tuple(sorted(item.tool_attempt_id for item in observations))
            snapshot_closed = False
    inventory = HostCommandInventory(
        run_id=inventory_run_id,
        trial_attempt_id="trial-1",
        submissions=tuple(submissions),
        observations=observations,
        matched_gateway_attempt_ids=matched_attempts,
        unmatched_submission_ids=unmatched_submissions,
        unmatched_gateway_attempt_ids=unmatched_attempts,
        gateway_inventory_digest="8" * 64,
        gateway_effects_complete=True,
        consistent_snapshot=True,
        closed_capture_coverage=snapshot_closed,
    )
    return history, inventory


def test_provider_call_maps_to_exact_host_submission_and_gateway_attempt():
    history, inventory = evidence()
    report = reconcile_provider_calls(history, inventory)

    assert report.closed_call_coverage
    assert report.coverage[0].state == "GATEWAY_RECONCILED"
    assert report.coverage[0].provider_call_id == "call-1"
    assert report.coverage[0].submission_id == "submission-1"
    assert report.coverage[0].matched_gateway_attempt_id == "gateway-attempt-1"
    assert report.coverage[0].observed_tool_attempt_id == "gateway-attempt-1"


def test_missing_or_untrusted_links_remain_open():
    for state in ("NOT_SUBMITTED", "UNCERTAIN_DELIVERY", "HOST_ONLY_UNRECONCILED"):
        history, inventory = evidence(state=state)
        report = reconcile_provider_calls(history, inventory)
        assert not report.closed_call_coverage
        assert report.coverage[0].state == state
        assert report.coverage[0].matched_gateway_attempt_id is None
        assert (report.coverage[0].observed_tool_attempt_id is not None) == (
            state == "HOST_ONLY_UNRECONCILED"
        )


def test_gateway_effects_incomplete_cannot_close_call_coverage():
    history, inventory = evidence()
    inventory = inventory.model_copy(
        update={"gateway_effects_complete": False, "closed_capture_coverage": False}
    )

    report = reconcile_provider_calls(history, inventory)
    assert report.coverage[0].state == "GATEWAY_RECONCILED"
    assert not report.gateway_effects_complete
    assert not report.closed_call_coverage


def test_empty_provider_history_cannot_close_a_capture():
    _, inventory = evidence(state="NOT_SUBMITTED")
    history = ProviderTurnHistory(intents=(), outcomes=())

    with pytest.raises(ValueError, match="lacks an intent"):
        reconcile_provider_calls(history, inventory)


def test_foreign_run_history_cannot_close_a_capture():
    history, inventory = evidence(
        state="NOT_SUBMITTED",
        run_id="run-2",
        inventory_run_id="run-1",
    )

    with pytest.raises(ValueError, match="lacks an intent"):
        reconcile_provider_calls(history, inventory)


def test_digest_cross_run_and_duplicate_submission_links_are_rejected():
    history, inventory = evidence(bad_digest=True)
    with pytest.raises(ValueError, match="identities differ"):
        reconcile_provider_calls(history, inventory)

    history, inventory = evidence(run_id="run-2", inventory_run_id="run-1")
    with pytest.raises(ValueError, match="lacks an intent for the captured run"):
        reconcile_provider_calls(history, inventory)

    history, inventory = evidence(duplicate=True)
    with pytest.raises(ValueError, match="multiple host submissions"):
        reconcile_provider_calls(history, inventory)
