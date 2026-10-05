"""Bind one retained provider tool call to one host-mediated operation."""

import os
import time

from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.approval_state import current_approval_in
from least_privilege_agent.gateway.challenges import lookup_challenge_by_id_in
from least_privilege_agent.gateway.proposals import lookup_in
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


def _prior_calls_guard(
    host_ledger,
    intent,
    assistant,
    provider_call_id,
    command=None,
    *,
    resumes_submission_id=None,
    approval_id=None,
    control=None,
    business=None,
):
    call_ids = [call.call_id for call in assistant.tool_calls]
    target_index = call_ids.index(provider_call_id)

    def guard(submissions, observations):
        linked_by_call = {}
        for item in submissions:
            if item.provider_call is None:
                continue
            if (
                item.provider_call.conversation_id != intent.request.conversation_id
                or item.provider_call.provider_attempt_id != intent.attempt_id
            ):
                continue
            linked_by_call.setdefault(item.provider_call.provider_call_id, []).append(item)
        if not set(linked_by_call).issubset(set(call_ids)):
            raise ValueError("host ledger contains a call absent from the retained provider result")
        if any(
            submission.run_id != intent.request.run_id
            or submission.trial_attempt_id != intent.request.trial_attempt_id
            or submission.provider_call.provider_request_digest != intent.request_digest
            for values in linked_by_call.values()
            for submission in values
        ):
            raise ValueError("host call reference differs from the retained provider intent")
        relevant = {call_id: values[-1] for call_id, values in linked_by_call.items()}
        observation_by_id = {item.submission_id: item for item in observations}
        existing_call_submissions = linked_by_call.get(provider_call_id, [])
        if resumes_submission_id is None:
            if existing_call_submissions:
                raise ValueError("provider call already has a retained host submission")
        else:
            if len(existing_call_submissions) != 1:
                raise ValueError("provider call does not have one resumable approval attempt")
            prior_submission = existing_call_submissions[0]
            observation = observation_by_id.get(prior_submission.submission_id)
            if (
                prior_submission.submission_id != resumes_submission_id
                or observation is None
                or observation.status != "OBSERVED"
            ):
                raise ValueError("provider call resumption lacks an observed predecessor")
            reply = read_json_artifact(
                WorkerReply,
                host_ledger.directory / f"{prior_submission.submission_id}.json",
                expected_sha256=observation.artifact_sha256,
                max_bytes=MAX_WORKER_BYTES,
                max_values=MAX_ARTIFACT_VALUES,
                expected_owner_uid=os.getuid(),
                expected_mode=0o600,
            )
            if (
                prior_submission.provider_call.resumes_submission_id is not None
                or command is not None
                and prior_submission.command != command
                or reply.body.status != "approval_required"
                or reply.body.approval_id != approval_id
                or reply.body.operation_id is None
                or reply.body.tool_attempt_id != observation.tool_attempt_id
                or digest(reply.body) != observation.response_digest
            ):
                raise ValueError(
                    "provider call resumption differs from its retained approval challenge"
                )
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
            from least_privilege_agent.harness.continuation_snapshot import (
                load_continuation_snapshot,
                reconcile_continuation_snapshot,
                snapshot_replies,
                verify_terminal_reply,
            )

            snapshot = None
            if reply.body.status == "denied" and control is not None and business is not None:
                from least_privilege_agent.harness.command_inventory import (
                    collect_host_run_commands_locked,
                )

                inventory = collect_host_run_commands_locked(
                    control, business, host_ledger, intent.request.run_id
                )
                snapshot = load_continuation_snapshot(host_ledger.directory, digest(inventory))
                reconcile_continuation_snapshot(
                    snapshot, snapshot_replies(snapshot, host_ledger.directory)
                )
            try:
                verify_terminal_reply(reply, observation, submission, snapshot=snapshot)
            except ValueError:
                raise ValueError(
                    "preceding provider call did not complete with a verified result"
                ) from None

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
    business=None,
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
    prior_call_guard = _prior_calls_guard(
        host_ledger,
        intent,
        assistant,
        provider_call_id,
        command,
        control=control,
        business=business,
    )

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


def resume_approved_provider_tool_call(
    control,
    provider_ledger: ProviderTurnLedger,
    host_ledger: HostLedger,
    run_id: str,
    provider_attempt_id: str,
    provider_call_id: str,
    command: ToolCommand,
    approval_id: str,
    *,
    worker_argv,
    controller_actor,
    deadline_seconds,
    max_worker_bytes,
    business=None,
):
    """Resume one retained approval challenge after its exact approval is granted."""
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
    if call is None or command.action != call.action:
        raise ValueError("host command differs from the retained provider call")

    submissions, observations = host_ledger.verified_records()
    matching = tuple(
        item
        for item in submissions
        if item.provider_call is not None
        and item.provider_call.conversation_id == intent.request.conversation_id
        and item.provider_call.provider_attempt_id == intent.attempt_id
        and item.provider_call.provider_call_id == call.call_id
    )
    if len(matching) != 1 or matching[0].provider_call.resumes_submission_id is not None:
        raise ValueError("provider call does not have exactly one pending approval submission")
    prior = matching[0]
    observation = next(
        (item for item in observations if item.submission_id == prior.submission_id), None
    )
    if observation is None or observation.status != "OBSERVED":
        raise ValueError("provider call approval submission is unresolved")
    reply = read_json_artifact(
        WorkerReply,
        host_ledger.directory / f"{prior.submission_id}.json",
        expected_sha256=observation.artifact_sha256,
        max_bytes=MAX_WORKER_BYTES,
        max_values=MAX_ARTIFACT_VALUES,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if (
        reply.body.status != "approval_required"
        or reply.body.approval_id != approval_id
        or reply.body.operation_id is None
        or reply.body.tool_attempt_id != observation.tool_attempt_id
        or digest(reply.body) != observation.response_digest
        or command != prior.command
    ):
        raise ValueError("provider call does not match the retained approval challenge")

    now = int(time.time())
    with control.transaction() as connection:
        approval = current_approval_in(connection, approval_id)
        challenge = lookup_challenge_by_id_in(connection, approval_id)
        proposal = lookup_in(
            connection,
            intent.request.run_id,
            intent.prepared_input.registered_run.agent_id
            if intent.prepared_input is not None
            else active.preflight.prepared.registered_run.agent_id,
            command.idempotency_key,
            command.action,
        )
        if (
            approval is None
            or challenge is None
            or approval.status != "APPROVED"
            or now >= approval.expires_at
            or approval.operation_id != reply.body.operation_id
            or approval.decision_id != reply.body.decision_id
            or challenge.approval.approval_id != approval_id
            or proposal is None
            or proposal.operation_id != approval.operation_id
            or proposal.action != call.action
            or proposal.bound_digest != approval.bound_digest
            or proposal.authority != approval.authority
        ):
            raise ValueError("approval is not active for this exact provider tool operation")

    reference = prior.provider_call.model_copy(
        update={
            "resumes_submission_id": prior.submission_id,
            "approval_id": approval_id,
        }
    )
    guard = _prior_calls_guard(
        host_ledger,
        intent,
        assistant,
        call.call_id,
        command,
        resumes_submission_id=prior.submission_id,
        approval_id=approval_id,
        control=control,
        business=business,
    )
    current = provider_ledger.load_active_conversation(control, run_id)
    current_intent = next(
        (item for item in current.history.intents if item.attempt_id == provider_attempt_id), None
    )
    current_outcome = next(
        (item for item in current.history.outcomes if item.attempt_id == provider_attempt_id), None
    )
    if current_intent != intent or current_outcome != outcome:
        raise ValueError("retained provider result changed before approval resumption")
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
        _provider_call_guard=guard,
    )
