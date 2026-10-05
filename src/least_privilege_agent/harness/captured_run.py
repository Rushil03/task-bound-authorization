"""Retain a consistent private run cut; no model or whole-trial completion claim."""

import argparse
import json
import os
import sqlite3
from pathlib import Path
from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.command_inventory import (
    HostCommandInventory,
    reconcile_command_records,
)
from least_privilege_agent.harness.effects_inventory import (
    RunEffectsInventory,
    collect_effects_snapshot,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.submissions import (
    MAX_WORKER_BYTES,
    HostLedger,
    SupervisorUnavailable,
    WorkerReply,
    supervisor_lock,
)
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import (
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_VALUES,
    read_json_artifact,
)
from least_privilege_agent.tools.database import Database


class RetainedWorkerReply(VersionedModel):
    submission_id: Identifier
    reply: WorkerReply


class CapturedRunBundle(VersionedModel):
    scope: Literal["CAPTURED_RUN"] = "CAPTURED_RUN"
    registered_run: RunRecord
    effects: RunEffectsInventory
    commands: HostCommandInventory
    replies: tuple[RetainedWorkerReply, ...]

    @model_validator(mode="after")
    def bound_cut(self):
        run = self.registered_run
        effects = self.effects
        commands = self.commands
        if (
            run.run_id != effects.requests.run_id
            or run.trial_attempt_id != effects.requests.trial_attempt_id
            or run.fixture_hash != effects.fixture_hash
            or commands.gateway_inventory_digest != digest(effects)
            or not commands.consistent_snapshot
        ):
            raise ValueError("captured bundle differs from registered run or effects cut")
        if any(s.principal_id != run.agent_id for s in commands.submissions):
            raise ValueError("host submission differs from registered principal")
        if any(
            r.principal_id != run.agent_id or r.configuration != run.configuration
            for r in effects.requests.requests
        ) or any(
            op.intent.proposal.authority.policy_hash != run.policy_hash for op in effects.operations
        ):
            raise ValueError("gateway evidence differs from registered treatment")
        replies = {r.submission_id: r.reply for r in self.replies}
        if len(replies) != len(self.replies):
            raise ValueError("duplicate retained response")
        rebuilt = reconcile_command_records(
            commands.submissions, commands.observations, replies, effects, sealed_cut=True
        )
        if rebuilt != commands:
            raise ValueError("retained response reconciliation differs from bundle coverage")
        return self


def collect_captured_run(control, business, ledger, run_id, *, max_bytes):
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_ARTIFACT_BYTES:
        raise ValueError("explicit bounded aggregate byte limit required")
    with supervisor_lock(control):
        run, effects = collect_effects_snapshot(control, business, run_id)
        submissions, observations = ledger.verified_records()
        all_ids = {s.submission_id for s in submissions}
        if any(o.submission_id not in all_ids for o in observations):
            raise SupervisorUnavailable("host response lacks submitted intent")
        submissions = tuple(s for s in submissions if s.run_id == run_id)
        ids = {s.submission_id for s in submissions}
        observations = tuple(o for o in observations if o.submission_id in ids)
        # Bound retained inputs before constructing their combined artifact.
        total = sum(len(canonical_bytes(v)) for v in (run, effects, *submissions, *observations))
        if total > max_bytes:
            raise SupervisorUnavailable("captured run inputs exceed aggregate ceiling")
        replies = []
        for observation in observations:
            if observation.status != "OBSERVED":
                continue
            reply = read_json_artifact(
                WorkerReply,
                ledger.directory / f"{observation.submission_id}.json",
                expected_sha256=observation.artifact_sha256,
                max_bytes=MAX_WORKER_BYTES,
                max_values=100_000,
                expected_owner_uid=os.getuid(),
                expected_mode=0o600,
            )
            retained = RetainedWorkerReply(submission_id=observation.submission_id, reply=reply)
            total += len(canonical_bytes(retained))
            if total > max_bytes:
                raise SupervisorUnavailable("retained replies exceed aggregate ceiling")
            replies.append(retained)
        commands = reconcile_command_records(
            submissions,
            observations,
            {r.submission_id: r.reply for r in replies},
            effects,
            sealed_cut=True,
        )
        bundle = CapturedRunBundle(
            registered_run=run, effects=effects, commands=commands, replies=tuple(replies)
        )
        if len(canonical_bytes(bundle)) > max_bytes:
            raise SupervisorUnavailable("captured bundle exceeds aggregate ceiling")
        return bundle


def export_captured_run(control, business, ledger, run_id, output, *, max_bytes, max_values):
    if type(max_values) is not int or not 1 <= max_values <= MAX_ARTIFACT_VALUES:
        raise ValueError("explicit bounded aggregate value limit required")
    bundle = collect_captured_run(control, business, ledger, run_id, max_bytes=max_bytes)
    return publish_private_inventory(
        CapturedRunBundle, bundle, output, max_bytes=max_bytes, max_values=max_values
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--business", required=True, type=Path)
    parser.add_argument("--ledger-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    if not args.control.is_file() or not args.business.is_file():
        parser.error("existing private control and business databases required")
    try:
        checksum = export_captured_run(
            ControlStore(args.control),
            Database(args.business),
            HostLedger(args.ledger_dir),
            args.run_id,
            args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except OSError, ValueError, RuntimeError, sqlite3.Error:
        parser.exit(1, "captured run unavailable; retain source evidence and inspect limits\n")
    print(json.dumps({"path": str(args.output), "sha256": checksum}))


if __name__ == "__main__":
    main()
