"""Verify provider continuation results against retained host and gateway evidence."""

import os

from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.command_inventory import HostCommandInventory
from least_privilege_agent.harness.continuation_snapshot import (
    load_continuation_snapshot,
    reconcile_continuation_snapshot,
    snapshot_replies,
    verify_terminal_reply,
)
from least_privilege_agent.harness.provider import ProviderMessage, ProviderTurnRequest
from least_privilege_agent.harness.provider_evidence import (
    ProviderContinuationVerification,
    ProviderToolResultBinding,
)
from least_privilege_agent.harness.provider_lineage import reconcile_provider_calls
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    WorkerReply,
)
from least_privilege_agent.harness.turn_ledger import ActiveProviderConversation
from least_privilege_agent.raw_artifacts.json import read_json_artifact


def verify_provider_continuation(
    active: ActiveProviderConversation,
    continuation: ProviderTurnRequest,
    inventory: HostCommandInventory,
    host_ledger: HostLedger,
) -> ProviderContinuationVerification:
    """Require proposed tool results to equal observed executed host responses exactly."""
    active = ActiveProviderConversation.model_validate_json(active.model_dump_json(), strict=True)
    continuation = ProviderTurnRequest.model_validate_json(
        continuation.model_dump_json(), strict=True
    )
    inventory = HostCommandInventory.model_validate_json(inventory.model_dump_json(), strict=True)
    prepared = active.preflight.prepared
    run = prepared.registered_run
    if (inventory.run_id, inventory.trial_attempt_id) != (run.run_id, run.trial_attempt_id):
        raise ValueError("host inventory differs from the active provider run")
    if not inventory.consistent_snapshot:
        raise ValueError("provider continuation requires a consistent host snapshot")

    intents = tuple(
        intent
        for intent in active.history.intents
        if intent.request.conversation_id == prepared.conversation_id
    )
    if not intents:
        raise ValueError("provider continuation has no retained prior tool-call turn")
    prior = max(intents, key=lambda item: item.request.turn_index)
    outcomes = {item.attempt_id: item for item in active.history.outcomes}
    prior_outcome = outcomes.get(prior.attempt_id)
    if prior_outcome is None or prior_outcome.result.stop_reason != "tool_calls":
        raise ValueError("provider continuation follows an unresolved or terminal turn")
    assistant = prior_outcome.result.assistant_message
    assert assistant is not None
    expected_prefix = (*prior.request.messages, assistant)
    if (
        continuation.conversation_id != prepared.conversation_id
        or continuation.run_id != run.run_id
        or continuation.trial_attempt_id != run.trial_attempt_id
        or continuation.provider != prior.request.provider
        or continuation.model != prior.request.model
        or continuation.settings_digest != prior.request.settings_digest
        or continuation.turn_index != prior.request.turn_index + 1
        or continuation.messages[: len(expected_prefix)] != expected_prefix
    ):
        raise ValueError("provider continuation differs from the retained prior turn")
    messages = continuation.messages[len(expected_prefix) :]
    calls = {call.call_id: call for call in assistant.tool_calls}
    if (
        len(messages) != len(calls)
        or any(message.role != "tool" for message in messages)
        or tuple(message.tool_call_id for message in messages)
        != tuple(call.call_id for call in assistant.tool_calls)
    ):
        raise ValueError("provider continuation lacks exactly one result for every tool call")

    submissions, observations = host_ledger.verified_records()
    run_submissions = tuple(item for item in submissions if item.run_id == run.run_id)
    run_observations = tuple(
        item
        for item in observations
        if item.submission_id in {submission.submission_id for submission in run_submissions}
    )
    if run_submissions != inventory.submissions or run_observations != inventory.observations:
        raise ValueError("host inventory differs from immutable host ledger records")
    lineage = reconcile_provider_calls(active.history, inventory)
    coverage = {
        item.provider_call_id: item
        for item in lineage.coverage
        if item.conversation_id == prepared.conversation_id
        and item.provider_attempt_id == prior.attempt_id
    }
    if set(coverage) != set(calls):
        raise ValueError("provider call lineage differs from the pending tool-call batch")
    by_submission = {item.submission_id: item for item in inventory.submissions}
    by_observation = {item.submission_id: item for item in inventory.observations}
    by_message = {message.tool_call_id: message for message in messages}
    bindings = []
    for call_id in sorted(calls):
        call_coverage = coverage[call_id]
        if call_coverage.state != "GATEWAY_RECONCILED" or call_coverage.submission_id is None:
            raise ValueError("provider tool call lacks a reconciled host result")
        submission = by_submission[call_coverage.submission_id]
        observation = by_observation.get(submission.submission_id)
        if observation is None or observation.status != "OBSERVED":
            raise ValueError("provider tool call has an uncertain host result")
        reply = read_json_artifact(
            WorkerReply,
            host_ledger.directory / f"{submission.submission_id}.json",
            expected_sha256=observation.artifact_sha256,
            max_bytes=MAX_WORKER_BYTES,
            max_values=100_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        snapshot = None
        if reply.body.status == "denied":
            snapshot = load_continuation_snapshot(host_ledger.directory, digest(inventory))
            if snapshot.commands != inventory:
                raise ValueError("continuation snapshot differs from requested inventory")
            reconcile_continuation_snapshot(
                snapshot, snapshot_replies(snapshot, host_ledger.directory)
            )
        verify_terminal_reply(reply, observation, submission, snapshot=snapshot)
        call_submissions = tuple(
            item
            for item in inventory.submissions
            if item.provider_call is not None
            and item.provider_call.conversation_id == prepared.conversation_id
            and item.provider_call.provider_attempt_id == prior.attempt_id
            and item.provider_call.provider_call_id == call_id
        )
        if len(call_submissions) == 2:
            challenge_submission, resumed_submission = call_submissions
            challenge_observation = by_observation.get(challenge_submission.submission_id)
            challenge_reply = (
                read_json_artifact(
                    WorkerReply,
                    host_ledger.directory / f"{challenge_submission.submission_id}.json",
                    expected_sha256=challenge_observation.artifact_sha256,
                    max_bytes=MAX_WORKER_BYTES,
                    max_values=100_000,
                    expected_owner_uid=os.getuid(),
                    expected_mode=0o600,
                )
                if challenge_observation is not None and challenge_observation.status == "OBSERVED"
                else None
            )
            if (
                challenge_reply is None
                or challenge_reply.body.status != "approval_required"
                or challenge_reply.body.approval_id != resumed_submission.provider_call.approval_id
                or challenge_reply.body.operation_id != reply.body.operation_id
                or resumed_submission.provider_call.resumes_submission_id
                != challenge_submission.submission_id
            ):
                raise ValueError(
                    "provider continuation approval chain differs from retained replies"
                )
        message = by_message[call_id]
        expected_content = canonical_bytes(reply.body).decode("utf-8")
        if message.content != expected_content:
            raise ValueError("provider tool result differs from retained worker response")
        bindings.append(
            ProviderToolResultBinding(
                provider_attempt_id=prior.attempt_id,
                provider_call_id=call_id,
                submission_id=submission.submission_id,
                tool_attempt_id=observation.tool_attempt_id,
                worker_reply_digest=digest(reply),
                tool_message_digest=digest(message),
            )
        )
    return ProviderContinuationVerification(
        conversation_id=prepared.conversation_id,
        run_id=run.run_id,
        trial_attempt_id=run.trial_attempt_id,
        prior_provider_attempt_id=prior.attempt_id,
        continuation_request_digest=digest(continuation),
        host_inventory_digest=digest(inventory),
        result_bindings=tuple(bindings),
    )


def continuation_from_host_results(
    active: ActiveProviderConversation,
    inventory: HostCommandInventory,
    host_ledger: HostLedger,
) -> ProviderTurnRequest:
    """Build the next provider request solely from retained calls and verified replies."""
    active = ActiveProviderConversation.model_validate_json(active.model_dump_json(), strict=True)
    intents = tuple(
        intent
        for intent in active.history.intents
        if intent.request.conversation_id == active.preflight.prepared.conversation_id
    )
    if not intents:
        raise ValueError("provider continuation has no retained prior tool-call turn")
    prior = max(intents, key=lambda item: item.request.turn_index)
    prior_outcome = next(
        (item for item in active.history.outcomes if item.attempt_id == prior.attempt_id), None
    )
    if prior_outcome is None or prior_outcome.result.stop_reason != "tool_calls":
        raise ValueError("provider continuation follows an unresolved or terminal turn")
    assistant = prior_outcome.result.assistant_message
    assert assistant is not None
    lineage = reconcile_provider_calls(active.history, inventory)
    by_call = {
        item.provider_call_id: item
        for item in lineage.coverage
        if item.conversation_id == prior.request.conversation_id
        and item.provider_attempt_id == prior.attempt_id
    }
    if set(by_call) != {call.call_id for call in assistant.tool_calls}:
        raise ValueError("provider call lineage differs from the pending tool-call batch")
    submissions = {item.submission_id: item for item in inventory.submissions}
    observations = {item.submission_id: item for item in inventory.observations}
    tool_messages = []
    for call in assistant.tool_calls:
        coverage = by_call[call.call_id]
        if coverage.state != "GATEWAY_RECONCILED" or coverage.submission_id is None:
            raise ValueError("provider tool call lacks a reconciled host result")
        submission = submissions[coverage.submission_id]
        observation = observations.get(submission.submission_id)
        if observation is None or observation.status != "OBSERVED":
            raise ValueError("provider tool call has an uncertain host result")
        reply = read_json_artifact(
            WorkerReply,
            host_ledger.directory / f"{submission.submission_id}.json",
            expected_sha256=observation.artifact_sha256,
            max_bytes=MAX_WORKER_BYTES,
            max_values=100_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        snapshot = None
        if reply.body.status == "denied":
            snapshot = load_continuation_snapshot(host_ledger.directory, digest(inventory))
            if snapshot.commands != inventory:
                raise ValueError("continuation snapshot differs from requested inventory")
            reconcile_continuation_snapshot(
                snapshot, snapshot_replies(snapshot, host_ledger.directory)
            )
        verify_terminal_reply(reply, observation, submission, snapshot=snapshot)
        tool_messages.append(
            ProviderMessage(
                role="tool",
                tool_call_id=call.call_id,
                content=canonical_bytes(reply.body).decode("utf-8"),
            )
        )
    request = prior.request
    return ProviderTurnRequest(
        conversation_id=request.conversation_id,
        run_id=request.run_id,
        trial_attempt_id=request.trial_attempt_id,
        provider=request.provider,
        model=request.model,
        settings_digest=request.settings_digest,
        turn_index=request.turn_index + 1,
        messages=(*request.messages, assistant, *tool_messages),
        tool_catalog=request.tool_catalog,
        tool_catalog_digest=request.tool_catalog_digest,
    )
