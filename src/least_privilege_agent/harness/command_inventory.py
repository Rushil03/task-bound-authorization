"""Exact host-observation reconciliation; lost transports remain unassigned."""

from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.effects_inventory import RunEffectsInventory
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    HostObservation,
    HostSubmission,
    SupervisorUnavailable,
    WorkerReply,
    supervisor_lock,
)
from least_privilege_agent.raw_artifacts.json import read_json_artifact


class HostCommandInventory(VersionedModel):
    scope: Literal["CAPTURED_COMMANDS"] = "CAPTURED_COMMANDS"
    run_id: Identifier
    trial_attempt_id: Identifier
    submissions: tuple[HostSubmission, ...]
    observations: tuple[HostObservation, ...]
    matched_gateway_attempt_ids: tuple[Identifier, ...]
    unmatched_submission_ids: tuple[Identifier, ...]
    unmatched_gateway_attempt_ids: tuple[Identifier, ...]
    gateway_inventory_digest: Digest
    gateway_effects_complete: bool
    consistent_snapshot: bool
    closed_capture_coverage: bool

    @model_validator(mode="after")
    def consistent_records(self):
        submitted = {s.submission_id: s for s in self.submissions}
        observed = {o.submission_id: o for o in self.observations}
        if len(submitted) != len(self.submissions) or len(observed) != len(self.observations):
            raise ValueError("duplicate host evidence identity")
        if any(
            s.run_id != self.run_id or s.trial_attempt_id != self.trial_attempt_id
            for s in self.submissions
        ):
            raise ValueError("cross-run host evidence")
        if not set(observed).issubset(submitted) or not set(self.unmatched_submission_ids).issubset(
            submitted
        ):
            raise ValueError("host outcome lacks submitted intent")
        for key, outcome in observed.items():
            if outcome.recorded_at < submitted[key].recorded_at:
                raise ValueError("host outcome predates submitted intent")
        required_missing = {
            key for key in submitted if key not in observed or observed[key].status == "UNCERTAIN"
        }
        if not required_missing.issubset(self.unmatched_submission_ids):
            raise ValueError("missing host outcomes cannot be hidden")
        for values in (
            self.matched_gateway_attempt_ids,
            self.unmatched_gateway_attempt_ids,
            self.unmatched_submission_ids,
        ):
            if tuple(sorted(set(values))) != values:
                raise ValueError("host coverage IDs must be ordered and unique")
        returned_ids = [o.tool_attempt_id for o in self.observations if o.status == "OBSERVED"]
        if len(set(returned_ids)) != len(returned_ids):
            raise ValueError("duplicate observed gateway attempt")
        if not set(self.matched_gateway_attempt_ids).issubset(returned_ids):
            raise ValueError("matched gateway attempt lacks host response")
        if set(self.matched_gateway_attempt_ids).intersection(self.unmatched_gateway_attempt_ids):
            raise ValueError("gateway attempt cannot be matched and unmatched")
        if self.closed_capture_coverage != (
            self.consistent_snapshot
            and self.gateway_effects_complete
            and not self.unmatched_submission_ids
            and not self.unmatched_gateway_attempt_ids
        ):
            raise ValueError("host coverage closure is inconsistent")
        return self


def _collect_command_inventory(ledger: HostLedger, effects: RunEffectsInventory, *, sealed_cut):
    effects = RunEffectsInventory.model_validate_json(effects.model_dump_json(), strict=True)
    submissions, observations = ledger.verified_records()
    all_submissions = {s.submission_id: s for s in submissions}
    if any(o.submission_id not in all_submissions for o in observations):
        raise SupervisorUnavailable("host response lacks submitted intent")
    submissions = tuple(s for s in submissions if s.run_id == effects.requests.run_id)
    ids = {s.submission_id for s in submissions}
    observations = tuple(o for o in observations if o.submission_id in ids)
    replies = {
        o.submission_id: read_json_artifact(
            WorkerReply,
            ledger.directory / f"{o.submission_id}.json",
            expected_sha256=o.artifact_sha256,
            max_bytes=MAX_WORKER_BYTES,
            max_values=100_000,
        )
        for o in observations
        if o.status == "OBSERVED"
    }
    commands = reconcile_command_records(
        submissions, observations, replies, effects, sealed_cut=sealed_cut
    )
    if (
        sealed_cut
        and not effects.run_stopped
        and any(reply.body.status == "denied" for reply in replies.values())
    ):
        from least_privilege_agent.harness.continuation_snapshot import (
            publish_continuation_snapshot,
        )

        publish_continuation_snapshot(ledger, commands, effects)
    return commands


def reconcile_command_records(submissions, observations, replies, effects, *, sealed_cut):
    """Reconcile retained records without any source database or response-file access."""
    import hashlib

    if len({s.submission_id for s in submissions}) != len(submissions) or len(
        {o.submission_id for o in observations}
    ) != len(observations):
        raise SupervisorUnavailable("duplicate host evidence")
    if not {o.submission_id for o in observations}.issubset(s.submission_id for s in submissions):
        raise SupervisorUnavailable("host response lacks submitted intent")
    expected = {o.submission_id for o in observations if o.status == "OBSERVED"}
    if set(replies) != expected:
        raise SupervisorUnavailable("retained replies differ from observed population")
    by_id = {o.submission_id: o for o in observations}
    attempts = {a.start.tool_attempt_id: a for a in effects.requests.attempts}
    initial = {r.logical_request_id: r for r in effects.requests.requests}
    matched = set()
    unmatched = []
    for submission in submissions:
        if submission.trial_attempt_id != effects.requests.trial_attempt_id:
            raise SupervisorUnavailable("host submission belongs to another trial")
        observation = by_id.get(submission.submission_id)
        if observation is None or observation.status == "UNCERTAIN":
            unmatched.append(submission.submission_id)
            continue
        if observation.recorded_at < submission.recorded_at:
            raise SupervisorUnavailable("host response predates submitted intent")
        reply = replies[submission.submission_id]
        if (
            len(canonical_bytes(reply)) > MAX_WORKER_BYTES
            or hashlib.sha256(canonical_bytes(reply)).hexdigest() != observation.artifact_sha256
        ):
            raise SupervisorUnavailable("retained worker reply checksum differs")
        body = reply.body
        if (
            body.tool_attempt_id != observation.tool_attempt_id
            or digest(body) != observation.response_digest
            or (len(canonical_bytes(body.result)) if body.status == "executed" else 0)
            != observation.protected_result_bytes
            or (digest(body.result) if body.status == "executed" else None)
            != observation.protected_result_digest
        ):
            raise SupervisorUnavailable("observed response differs from private artifact")
        attempt = attempts.get(observation.tool_attempt_id)
        if attempt is None or attempt.prepared_response is None:
            unmatched.append(submission.submission_id)
            continue
        request = initial[attempt.start.logical_request_id]
        if (
            observation.tool_attempt_id in matched
            or attempt.start.action_digest != digest(submission.command.action)
            or request.idempotency_key != submission.command.idempotency_key
            or request.principal_id != submission.principal_id
            or attempt.prepared_response.response_digest != observation.response_digest
            or attempt.prepared_response.protected_result_digest
            != observation.protected_result_digest
            or attempt.prepared_response.protected_result_bytes
            != observation.protected_result_bytes
        ):
            raise SupervisorUnavailable("host response differs from trusted gateway capture")
        matched.add(observation.tool_attempt_id)
    unmatched_gateway = tuple(sorted(set(attempts) - matched))
    return HostCommandInventory(
        run_id=effects.requests.run_id,
        trial_attempt_id=effects.requests.trial_attempt_id,
        submissions=submissions,
        observations=observations,
        matched_gateway_attempt_ids=tuple(sorted(matched)),
        unmatched_submission_ids=tuple(sorted(unmatched)),
        unmatched_gateway_attempt_ids=unmatched_gateway,
        gateway_inventory_digest=digest(effects),
        gateway_effects_complete=effects.effects_complete,
        consistent_snapshot=sealed_cut,
        closed_capture_coverage=sealed_cut
        and effects.effects_complete
        and not unmatched
        and not unmatched_gateway,
    )


def collect_host_run_commands(control, business, ledger, run_id):
    """Hold the same supervisor lock across gateway/business and host snapshots."""
    with supervisor_lock(control):
        return collect_host_run_commands_locked(control, business, ledger, run_id)


def collect_host_run_commands_locked(control, business, ledger, run_id):
    """Collect and retain a custody cut while the caller holds the supervisor lock."""
    from least_privilege_agent.harness.effects_inventory import collect_effects_inventory

    effects = collect_effects_inventory(control, business, run_id)
    return _collect_command_inventory(ledger, effects, sealed_cut=True)


def collect_command_inventory(ledger: HostLedger, effects: RunEffectsInventory):
    """Reconcile supplied artifacts without claiming a sealed concurrent boundary."""
    return _collect_command_inventory(ledger, effects, sealed_cut=False)
