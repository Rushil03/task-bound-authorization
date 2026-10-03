"""Verify provider continuation results against retained host and gateway evidence."""

import os

from pydantic import model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, StrictModel, VersionedModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.command_inventory import HostCommandInventory
from least_privilege_agent.harness.provider import ProviderTurnRequest
from least_privilege_agent.harness.provider_lineage import reconcile_provider_calls
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    WorkerReply,
)
from least_privilege_agent.harness.turn_ledger import ActiveProviderConversation
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class ProviderToolResultBinding(StrictModel):
    provider_attempt_id: Identifier
    provider_call_id: Identifier
    submission_id: Identifier
    tool_attempt_id: Identifier
    worker_reply_digest: Digest
    tool_message_digest: Digest


class ProviderContinuationVerification(VersionedModel):
    run_id: Identifier
    trial_attempt_id: Identifier
    prior_provider_attempt_id: Identifier
    continuation_request_digest: Digest
    host_inventory_digest: Digest
    result_bindings: tuple[ProviderToolResultBinding, ...]

    @model_validator(mode="after")
    def complete_call_bindings(self):
        call_ids = [item.provider_call_id for item in self.result_bindings]
        if not call_ids or len(set(call_ids)) != len(call_ids):
            raise ValueError("provider continuation needs one unique binding per tool call")
        if call_ids != sorted(call_ids):
            raise ValueError("provider continuation bindings must be ordered by call identity")
        return self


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
        or {message.tool_call_id for message in messages} != set(calls)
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
        if (
            reply.body.tool_attempt_id != observation.tool_attempt_id
            or digest(reply.body) != observation.response_digest
            or reply.body.status != "executed"
            or digest(reply.body.result) != observation.protected_result_digest
            or len(canonical_bytes(reply.body.result)) != observation.protected_result_bytes
        ):
            raise ValueError("provider continuation cannot use an unverified or nonexecuted reply")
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
        run_id=run.run_id,
        trial_attempt_id=run.trial_attempt_id,
        prior_provider_attempt_id=prior.attempt_id,
        continuation_request_digest=digest(continuation),
        host_inventory_digest=digest(inventory),
        result_bindings=tuple(bindings),
    )
