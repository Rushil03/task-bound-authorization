"""Provider tool dispatch proceeds in order and stops behind a nonexecuted call."""

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.protocol import ActionResponse, RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.conversation_input import (
    InitialModelInput,
    PreparedConversationInput,
)
from least_privilege_agent.harness.provider import (
    ProviderMessage,
    ProviderToolCall,
    ProviderTurnRequest,
)
from least_privilege_agent.harness.provider_tools import _prior_calls_guard
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.runtime import ToolCommand
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    HostObservation,
    HostSubmission,
    ProviderCallReference,
    WorkerReply,
)
from least_privilege_agent.harness.turn_ledger import ProviderTurnIntent
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_VALUES


@pytest.mark.gate_case("P07-PROVIDER-TOOL-CALL-DISPATCH")
def test_later_provider_call_waits_for_prior_execution(tmp_path):
    tmp_path.chmod(0o700)
    catalog = ACTION_ADAPTER.json_schema()
    request = ProviderTurnRequest(
        conversation_id="conversation-1",
        run_id="run-1",
        trial_attempt_id="trial-1",
        provider="fixture-provider",
        model="fixture-model",
        settings_digest="3" * 64,
        turn_index=1,
        messages=(ProviderMessage(role="user", content="Handle the task."),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )
    prepared_input = PreparedConversationInput(
        conversation_id=request.conversation_id,
        registered_run=RunRecord(
            run_id=request.run_id,
            experiment_id="experiment-1",
            scheduled_cell_id="cell-1",
            trial_attempt_id=request.trial_attempt_id,
            configuration="TASK_BOUND",
            user_id="user-1",
            agent_id="agent-1",
            policy_hash="1" * 64,
            fixture_hash="2" * 64,
            active=True,
            run_epoch=0,
        ),
        initial_input=InitialModelInput(prompt="Handle the task.", tool_catalog=catalog),
        input_digest=digest(InitialModelInput(prompt="Handle the task.", tool_catalog=catalog)),
    )
    intent = ProviderTurnIntent(
        attempt_id="provider-attempt-1",
        request=request,
        request_digest=digest(request),
        prepared_input_digest=digest(prepared_input),
        prepared_input=prepared_input,
        recorded_at=1,
    )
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
    assistant = ProviderMessage(
        role="assistant",
        tool_calls=(
            ProviderToolCall(call_id="provider-call-1", action=action),
            ProviderToolCall(call_id="provider-call-2", action=action),
        ),
    )
    command = ToolCommand(idempotency_key="host-operation-1", action=action)
    reference = ProviderCallReference(
        conversation_id=request.conversation_id,
        provider_attempt_id=intent.attempt_id,
        provider_call_id="provider-call-1",
        provider_request_digest=intent.request_digest,
    )
    submission = HostSubmission(
        submission_id="submission-1",
        run_id=request.run_id,
        trial_attempt_id=request.trial_attempt_id,
        principal_id="agent-1",
        recorded_at=2,
        command=command,
        command_digest=digest(command),
        worker_argv_digest=digest({"argv": ["fixture-worker"]}),
        worker_deadline_seconds=10,
        worker_response_byte_limit=1024,
        provider_call=reference,
    )
    reply = WorkerReply(
        code=202,
        body=ActionResponse(
            status="approval_required",
            stage="admission",
            tool_attempt_id="tool-attempt-1",
            operation_id="operation-1",
            decision_id="decision-1",
            approval_id="approval-1",
        ),
    )
    artifact = tmp_path / f"{submission.submission_id}.json"
    artifact_digest = publish_private_inventory(
        WorkerReply,
        reply,
        artifact,
        max_bytes=MAX_WORKER_BYTES,
        max_values=MAX_ARTIFACT_VALUES,
    )
    observation = HostObservation(
        submission_id=submission.submission_id,
        recorded_at=3,
        status="OBSERVED",
        reason=None,
        tool_attempt_id=reply.body.tool_attempt_id,
        response_digest=digest(reply.body),
        protected_result_digest=None,
        protected_result_bytes=0,
        artifact_sha256=artifact_digest,
    )
    ledger = HostLedger(tmp_path)
    ledger.append(submission)
    ledger.append(observation, artifact_bytes=len(canonical_bytes(reply)))
    submissions, observations = ledger.verified_records()

    guard = _prior_calls_guard(ledger, intent, assistant, "provider-call-2")
    with pytest.raises(ValueError, match="did not complete with a verified result"):
        guard(submissions, observations)
