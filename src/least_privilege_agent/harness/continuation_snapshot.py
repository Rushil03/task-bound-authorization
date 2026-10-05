"""Private custody cuts for terminal admission-denial continuations."""

import hashlib
import os
import re
import stat
from pathlib import Path

from pydantic import model_validator

from least_privilege_agent.contracts.base import VersionedModel
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.command_inventory import (
    HostCommandInventory,
    reconcile_command_records,
)
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.submissions import (
    MAX_HOST_ROWS,
    MAX_WORKER_BYTES,
    SupervisorUnavailable,
    WorkerReply,
)
from least_privilege_agent.raw_artifacts.json import (
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_VALUES,
    read_json_artifact,
)


class HostContinuationSnapshot(VersionedModel):
    commands: HostCommandInventory
    effects: RunEffectsInventory

    @model_validator(mode="after")
    def bound_cut(self):
        if (
            self.effects.run_stopped
            or not self.commands.consistent_snapshot
            or self.commands.gateway_inventory_digest != digest(self.effects)
            or (self.commands.run_id, self.commands.trial_attempt_id)
            != (self.effects.requests.run_id, self.effects.requests.trial_attempt_id)
        ):
            raise ValueError("continuation snapshot differs from its gateway cut")
        return self


def snapshot_path(directory, inventory_digest):
    if not re.fullmatch(r"[0-9a-f]{64}", inventory_digest):
        raise ValueError("invalid continuation inventory digest")
    return Path(directory) / f"continuation-{inventory_digest}.json"


def load_continuation_snapshot(directory, inventory_digest):
    path = snapshot_path(directory, inventory_digest)
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
            or metadata.st_size > MAX_ARTIFACT_BYTES
        ):
            raise ValueError("continuation snapshot custody differs")
        raw = stream.read(MAX_ARTIFACT_BYTES + 1)
    if len(raw) > MAX_ARTIFACT_BYTES:
        raise ValueError("continuation snapshot exceeds byte ceiling")
    snapshot = read_json_artifact(
        HostContinuationSnapshot,
        path,
        expected_sha256=hashlib.sha256(raw).hexdigest(),
        max_bytes=MAX_ARTIFACT_BYTES,
        max_values=MAX_ARTIFACT_VALUES,
        expected_owner_uid=os.getuid(),
        expected_mode=0o600,
    )
    if digest(snapshot.commands) != inventory_digest:
        raise ValueError("continuation snapshot differs from its retained proof")
    return snapshot


def publish_continuation_snapshot(ledger, commands, effects):
    directory = ledger.directory
    snapshot = HostContinuationSnapshot(commands=commands, effects=effects)
    inventory_digest = digest(commands)
    path = snapshot_path(directory, inventory_digest)
    if path.exists() or path.is_symlink():
        if load_continuation_snapshot(directory, inventory_digest) != snapshot:
            raise ValueError("conflicting continuation snapshot")
        return snapshot
    submissions, observations = ledger.verified_records()
    retained_bytes = ledger.retained_artifact_bytes()
    record_bytes = sum(len(canonical_bytes(v)) for v in (*submissions, *observations))
    if (
        retained_bytes + record_bytes + len(canonical_bytes(snapshot)) > MAX_ARTIFACT_BYTES
        or sum(1 for _ in directory.glob("*.json")) + 1 > MAX_HOST_ROWS
    ):
        raise SupervisorUnavailable("continuation snapshot exceeds aggregate host custody ceiling")
    try:
        publish_private_inventory(
            HostContinuationSnapshot,
            snapshot,
            path,
            max_bytes=MAX_ARTIFACT_BYTES,
            max_values=MAX_ARTIFACT_VALUES,
        )
    except FileExistsError:
        if load_continuation_snapshot(directory, inventory_digest) != snapshot:
            raise ValueError("conflicting continuation snapshot") from None
    return snapshot


def snapshot_replies(snapshot, directory):
    return {
        observation.submission_id: read_json_artifact(
            WorkerReply,
            Path(directory) / f"{observation.submission_id}.json",
            expected_sha256=observation.artifact_sha256,
            max_bytes=MAX_WORKER_BYTES,
            max_values=MAX_ARTIFACT_VALUES,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        for observation in snapshot.commands.observations
        if observation.status == "OBSERVED"
    }


def reconcile_continuation_snapshot(snapshot, replies):
    commands = snapshot.commands
    selected = {
        observation.submission_id: replies[observation.submission_id]
        for observation in commands.observations
        if observation.status == "OBSERVED"
    }
    if (
        reconcile_command_records(
            commands.submissions, commands.observations, selected, snapshot.effects, sealed_cut=True
        )
        != commands
    ):
        raise ValueError("continuation snapshot reconciliation differs")


def verify_terminal_reply(reply, observation, submission, *, snapshot=None):
    """Executed replies retain their original checks; denial requires a full trusted cut."""
    body = reply.body
    if (
        observation.status != "OBSERVED"
        or body.tool_attempt_id != observation.tool_attempt_id
        or digest(body) != observation.response_digest
    ):
        raise ValueError("provider reply lacks an exact host observation")
    if body.status == "executed":
        if (
            digest(body.result) != observation.protected_result_digest
            or len(canonical_bytes(body.result)) != observation.protected_result_bytes
        ):
            raise ValueError("provider reply lacks a verified result")
        return
    if (
        snapshot is None
        or body.status != "denied"
        or body.stage != "admission"
        or body.operation_id is not None
        or body.decision_id is not None
        or body.approval_id is not None
        or body.result is not None
        or observation.protected_result_digest is not None
        or observation.protected_result_bytes != 0
        or submission.provider_call is None
        or submission.provider_call.resumes_submission_id is not None
        or submission.provider_call.approval_id is not None
        or submission not in snapshot.commands.submissions
        or observation not in snapshot.commands.observations
        or observation.tool_attempt_id not in snapshot.commands.matched_gateway_attempt_ids
        or snapshot.effects.unknown_effect_operations
        or snapshot.effects.unreconciled_operations
        or snapshot.effects.orphan_tool_operations
        or any(op.receipt_source != "BOTH" for op in snapshot.effects.operations)
        or snapshot.commands.unmatched_submission_ids
    ):
        raise ValueError("provider reply is not a verified terminal admission denial")
    attempt = next(
        (
            a
            for a in snapshot.effects.requests.attempts
            if a.start.tool_attempt_id == body.tool_attempt_id
        ),
        None,
    )
    if (
        attempt is None
        or not attempt.start.binding_matches
        or attempt.links
        or attempt.prepared_response is None
        or attempt.prepared_response.response_metadata != body
        or attempt.prepared_response.response_digest != observation.response_digest
    ):
        raise ValueError("admission denial lacks exact unlinked gateway custody")


def verify_snapshot_time(snapshot, recorded_at):
    """A retained cut cannot include evidence first recorded after its continuation."""
    effects = snapshot.effects
    times = [s.recorded_at for s in snapshot.commands.submissions]
    times.extend(o.recorded_at for o in snapshot.commands.observations)
    times.extend(r.observed_at for r in effects.requests.requests)
    for attempt in effects.requests.attempts:
        times.append(attempt.start.started_at)
        times.extend(link.recorded_at for link in attempt.links)
        if attempt.prepared_response is not None:
            times.append(attempt.prepared_response.recorded_at)
    for operation in effects.operations:
        times.extend((operation.intent.proposal.created_at, operation.intent.admitted_at))
        if operation.receipt is not None:
            times.append(operation.receipt.recorded_at)
    times.extend(d.recorded_at for d in effects.disclosures)
    if any(value > recorded_at for value in times):
        raise ValueError("continuation snapshot includes future evidence")


def verify_denied_continuation_history(capture, directory):
    """Verify only denial-bearing continuations; old executed-only captures need no sidecar."""
    final_commands = capture.run.commands
    final_replies = {r.submission_id: r.reply for r in capture.run.replies}
    history = capture.provider_history
    intents = {i.attempt_id: i for i in history.intents}
    outcomes = {o.attempt_id: o for o in history.outcomes}
    for intent in history.intents:
        proof = intent.continuation_verification
        if proof is None:
            continue
        prior = intents[proof.prior_provider_attempt_id]
        assistant = outcomes[prior.attempt_id].result.assistant_message
        messages = intent.request.messages[len(prior.request.messages) + 1 :]
        parsed = [ActionResponse.model_validate_json(m.content, strict=True) for m in messages]
        if not any(body.status == "denied" for body in parsed):
            continue
        if directory is None:
            raise ValueError("denied continuation snapshot unavailable")
        snapshot = load_continuation_snapshot(directory, proof.host_inventory_digest)
        verify_snapshot_time(snapshot, intent.recorded_at)
        commands = snapshot.commands
        if (
            snapshot.effects.fixture_hash != capture.run.registered_run.fixture_hash
            or commands.submissions != final_commands.submissions[: len(commands.submissions)]
            or commands.observations != final_commands.observations[: len(commands.observations)]
            or (commands.run_id, commands.trial_attempt_id)
            != (final_commands.run_id, final_commands.trial_attempt_id)
        ):
            raise ValueError("continuation cut differs from immutable captured prefix")
        reconcile_continuation_snapshot(snapshot, final_replies)
        final_effects = capture.run.effects
        attempts = snapshot.effects.requests.attempts
        final_requests = {r.logical_request_id: r for r in final_effects.requests.requests}
        if attempts != final_effects.requests.attempts[: len(attempts)] or any(
            final_requests.get(r.logical_request_id) != r
            for r in snapshot.effects.requests.requests
        ):
            raise ValueError("continuation gateway evidence differs from final custody prefix")
        final_operations = {op.intent.proposal.operation_id: op for op in final_effects.operations}
        final_disclosures = {d.disclosure_id: d for d in final_effects.disclosures}
        final_contexts = {c.event.disclosure_id: c for c in final_effects.release_contexts}
        if (
            any(
                final_operations.get(op.intent.proposal.operation_id) != op
                for op in snapshot.effects.operations
            )
            or any(
                final_disclosures.get(d.disclosure_id) != d for d in snapshot.effects.disclosures
            )
            or any(
                final_contexts.get(c.event.disclosure_id) != c
                for c in snapshot.effects.release_contexts
            )
        ):
            raise ValueError("continuation operation/release custody differs from final capture")
        bindings = {b.provider_call_id: b for b in proof.result_bindings}
        submissions = {s.submission_id: s for s in commands.submissions}
        observations = {o.submission_id: o for o in commands.observations}
        for call, message, body in zip(assistant.tool_calls, messages, parsed, strict=True):
            binding = bindings[call.call_id]
            submission = submissions[binding.submission_id]
            observation = observations[binding.submission_id]
            reply = final_replies[binding.submission_id]
            reference = submission.provider_call
            if (
                reference is None
                or reference.conversation_id != proof.conversation_id
                or reference.provider_attempt_id != prior.attempt_id
                or reference.provider_request_digest != prior.request_digest
                or reference.provider_call_id != call.call_id
                or submission.command.action != call.action
                or binding.tool_attempt_id != observation.tool_attempt_id
                or binding.worker_reply_digest != digest(reply)
                or binding.tool_message_digest != digest(message)
                or message.tool_call_id != call.call_id
                or message.content != canonical_bytes(reply.body).decode("utf-8")
                or body != reply.body
            ):
                raise ValueError("denied continuation differs from exact host lineage")
            verify_terminal_reply(reply, observation, submission, snapshot=snapshot)
