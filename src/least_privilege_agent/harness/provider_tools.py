"""Bind one retained provider tool call to one host-mediated operation."""

import os

from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.runtime import ToolCommand
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    ProviderCallReference,
    WorkerReply,
    submit_host_command,
)
from least_privilege_agent.harness.turn_ledger import ProviderTurnLedger
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_VALUES, read_json_artifact


def _prior_calls_guard(host_ledger, intent, assistant, provider_call_id):
    call_ids = [call.call_id for call in assistant.tool_calls]
    target_index = call_ids.index(provider_call_id)

    def guard(submissions, observations):
        relevant = {
            item.provider_call.provider_call_id: item
            for item in submissions
            if item.provider_call is not None
            and item.provider_call.conversation_id == intent.request.conversation_id
            and item.provider_call.provider_attempt_id == intent.attempt_id
        }
        if not set(relevant).issubset(set(call_ids)):
            raise ValueError("host ledger contains a call absent from the retained provider result")
        if any(
            submission.run_id != intent.request.run_id
            or submission.trial_attempt_id != intent.request.trial_attempt_id
            or submission.provider_call.provider_request_digest != intent.request_digest
            for submission in relevant.values()
        ):
            raise ValueError("host call reference differs from the retained provider intent")
        if provider_call_id in relevant:
            raise ValueError("provider call already has a retained host submission")
        observation_by_id = {item.submission_id: item for item in observations}
        for prior_call_id in call_ids[:target_index]:
            submission = relevant.get(prior_call_id)
            if submission is None:
                raise ValueError("preceding provider call must execute before this call")
            observation = observation_by_id.get(submission.submission_id)
            if observation is None or observation.status != "OBSERVED":
                raise ValueError("preceding provider call remains unresolved")
            reply = read_json_artifact(
                WorkerReply,
                host_ledger.directory / f"{submission.submission_id}.json",
                expected_sha256=observation.artifact_sha256,
                max_bytes=MAX_WORKER_BYTES,
                max_values=MAX_ARTIFACT_VALUES,
                expected_owner_uid=os.getuid(),
                expected_mode=0o600,
            )
            if (
                reply.body.tool_attempt_id != observation.tool_attempt_id
                or digest(reply.body) != observation.response_digest
                or reply.body.status != "executed"
                or digest(reply.body.result) != observation.protected_result_digest
                or len(canonical_bytes(reply.body.result)) != observation.protected_result_bytes
            ):
                raise ValueError("preceding provider call did not complete with a verified result")

    return guard


def submit_provider_tool_call(
    control,
    provider_ledger: ProviderTurnLedger,
    host_ledger: HostLedger,
    run_id: str,
    provider_attempt_id: str,
    provider_call_id: str,
    command: ToolCommand,
    *,
    worker_argv,
    controller_actor,
    deadline_seconds,
    max_worker_bytes,
):
    """Submit exactly one tool call after matching it to a persisted provider result."""
    command = parse_wire(ToolCommand, canonical_bytes(command))
    active = provider_ledger.load_active_conversation(control, run_id)
    intent = next(
        (item for item in active.history.intents if item.attempt_id == provider_attempt_id), None
    )
    if intent is None:
        raise ValueError("provider tool call has no intent in the active conversation")
    outcome = next(
        (item for item in active.history.outcomes if item.attempt_id == provider_attempt_id), None
    )
    if outcome is None or outcome.result.stop_reason != "tool_calls":
        raise ValueError("provider tool call has no retained tool-call outcome")
    assistant = outcome.result.assistant_message
    assert assistant is not None
    call = next((item for item in assistant.tool_calls if item.call_id == provider_call_id), None)
    if call is None:
        raise ValueError("provider call identity is absent from the retained outcome")
    if command.action != call.action:
        raise ValueError("host command action differs from the retained provider call")
    prior_call_guard = _prior_calls_guard(host_ledger, intent, assistant, provider_call_id)

    reference = ProviderCallReference(
        conversation_id=intent.request.conversation_id,
        provider_attempt_id=intent.attempt_id,
        provider_call_id=call.call_id,
        provider_request_digest=intent.request_digest,
    )

    # Refresh trusted run and provider state immediately before entering host dispatch.
    current = provider_ledger.load_active_conversation(control, run_id)
    current_intent = next(
        (item for item in current.history.intents if item.attempt_id == provider_attempt_id), None
    )
    current_outcome = next(
        (item for item in current.history.outcomes if item.attempt_id == provider_attempt_id), None
    )
    if current_intent != intent or current_outcome != outcome:
        raise ValueError("retained provider result changed before host dispatch")

    return submit_host_command(
        control,
        host_ledger,
        run_id,
        command,
        worker_argv=worker_argv,
        controller_actor=controller_actor,
        deadline_seconds=deadline_seconds,
        max_worker_bytes=max_worker_bytes,
        provider_call=reference,
        _provider_call_guard=prior_call_guard,
    )
