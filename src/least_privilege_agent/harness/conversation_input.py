"""Retain fresh projected conversation input without making a provider call."""

import argparse
import json
import os
import sqlite3
import stat
from pathlib import Path
from uuid import uuid4

from pydantic import JsonValue, model_validator

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Digest,
    Identifier,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import RunRecord
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.runtime import (
    HarnessSettings,
    ProjectedInput,
    load_harness,
    model_input,
)
from least_privilege_agent.harness.submissions import (
    MAX_HOST_ROWS,
    _private_directory,
    supervisor_lock,
)
from least_privilege_agent.identity.lifecycle import RunLifecycle
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import (
    MAX_ARTIFACT_BYTES,
    read_json_artifact,
)


class InitialModelInput(StrictModel):
    prompt: str
    tool_catalog: JsonValue

    @model_validator(mode="after")
    def common_projection(self):
        ProjectedInput(prompt=self.prompt)
        if self.tool_catalog != ACTION_ADAPTER.json_schema():
            raise ValueError("initial model input must use the complete common tool catalog")
        if len(canonical_bytes(self)) > MAX_WIRE_BYTES:
            raise ValueError("initial model input exceeds context ceiling")
        return self


class PreparedConversationInput(VersionedModel):
    conversation_id: Identifier
    registered_run: RunRecord
    initial_input: InitialModelInput
    input_digest: Digest

    @model_validator(mode="after")
    def consistent_input(self):
        if not self.registered_run.active or digest(self.initial_input) != self.input_digest:
            raise ValueError("prepared conversation lacks active registration or matching input")
        return self


class ConversationInputAnchor(VersionedModel):
    run_id: Identifier
    trial_attempt_id: Identifier
    conversation_id: Identifier
    run_snapshot_digest: Digest
    artifact_sha256: Digest


class ActivePreparedConversation(StrictModel):
    prepared: PreparedConversationInput
    run_lifecycle: RunLifecycle

    @model_validator(mode="after")
    def current_active_snapshot(self):
        if (
            not self.run_lifecycle.active
            or self.prepared.registered_run.run_id != self.run_lifecycle.run_id
            or self.prepared.registered_run.run_epoch != self.run_lifecycle.run_epoch
        ):
            raise ValueError("prepared conversation is not bound to the active run")
        return self


def prepare_conversation_input(control, settings: HarnessSettings, run_id):
    """Publish once per run before an adapter receives its initial model-visible input."""
    with supervisor_lock(control):
        directory = control.path.resolve().with_suffix(".conversations")
        directory.mkdir(mode=0o700, exist_ok=True)
        directory = _private_directory(directory)
        with control.transaction() as connection:
            run, assignment, _ = control.current_run_in(connection, run_id)
            if (
                not assignment.active
                or assignment.run_id != run.run_id
                or assignment.trial_attempt_id != run.trial_attempt_id
                or assignment.agent_id != run.agent_id
            ):
                raise ValueError("registered run assignment is not active and consistent")
            projected = InitialModelInput.model_validate(model_input(settings), strict=True)
            record = PreparedConversationInput(
                conversation_id=str(uuid4()),
                registered_run=run,
                initial_input=projected,
                input_digest=digest(projected),
            )
            output = directory / f"{run.run_id}.conversation.json"
            if connection.execute(
                "SELECT 1 FROM conversation_input_anchors WHERE run_id=?", (run.run_id,)
            ).fetchone():
                raise ValueError("prepared conversation is already anchored")
            if output.exists() or output.is_symlink():
                raise ValueError("conversation artifact exists without a trusted anchor")
            count = total = 0
            for path in directory.iterdir():
                metadata = path.lstat()
                if (
                    not stat.S_ISREG(metadata.st_mode)
                    or metadata.st_uid != os.getuid()
                    or stat.S_IMODE(metadata.st_mode) != 0o600
                ):
                    raise ValueError("retained conversation input is invalid")
                count += 1
                total += metadata.st_size
                if count >= MAX_HOST_ROWS or total > MAX_ARTIFACT_BYTES:
                    raise ValueError("retained conversations exceed aggregate ceiling")
            if total + len(canonical_bytes(record)) > MAX_ARTIFACT_BYTES:
                raise ValueError("prepared conversation exceeds aggregate ceiling")
            # The exact checksum is committed to trusted control state before this returns.
            checksum = publish_private_inventory(
                PreparedConversationInput,
                record,
                output,
                max_bytes=2 * MAX_WIRE_BYTES,
                max_values=100_000,
            )
            anchor = ConversationInputAnchor(
                run_id=run.run_id,
                trial_attempt_id=run.trial_attempt_id,
                conversation_id=record.conversation_id,
                run_snapshot_digest=digest(run),
                artifact_sha256=checksum,
            )
            connection.execute(
                "INSERT INTO conversation_input_anchors"
                "(run_id,conversation_id,payload,payload_digest) VALUES(?,?,?,?)",
                (run.run_id, record.conversation_id, canonical_bytes(anchor), digest(anchor)),
            )
        return record, output, checksum


def load_active_prepared_conversation(control, run_id):
    """Reload exact prepared bytes and verify their immutable anchor and current run."""
    with supervisor_lock(control):
        return load_active_prepared_conversation_locked(control, run_id)


def load_active_prepared_conversation_locked(control, run_id):
    """Load prepared custody while the caller holds the supervisor lock."""
    directory = _private_directory(control.path.resolve().with_suffix(".conversations"))
    path = directory / f"{run_id}.conversation.json"
    with control.transaction() as connection:
        run, assignment, lifecycle = control.current_run_in(connection, run_id)
        if (
            not assignment.active
            or assignment.run_id != run.run_id
            or assignment.trial_attempt_id != run.trial_attempt_id
            or assignment.agent_id != run.agent_id
        ):
            raise ValueError("registered run assignment is not active and consistent")
        row = connection.execute(
            "SELECT conversation_id,payload,payload_digest "
            "FROM conversation_input_anchors WHERE run_id=?",
            (run_id,),
        ).fetchone()
        if row is None:
            raise ValueError("prepared conversation has no trusted checksum anchor")
        if not isinstance(row["payload"], bytes) or len(row["payload"]) > MAX_WIRE_BYTES:
            raise ValueError("prepared conversation anchor exceeds its size ceiling")
        anchor = parse_wire(ConversationInputAnchor, row["payload"])
        if (
            digest(anchor) != row["payload_digest"]
            or row["conversation_id"] != anchor.conversation_id
            or anchor.run_id != run.run_id
            or anchor.trial_attempt_id != run.trial_attempt_id
            or anchor.run_snapshot_digest != digest(run)
        ):
            raise ValueError("prepared conversation anchor differs from current registration")
        prepared = read_json_artifact(
            PreparedConversationInput,
            path,
            expected_sha256=anchor.artifact_sha256,
            max_bytes=2 * MAX_WIRE_BYTES,
            max_values=100_000,
            expected_owner_uid=os.getuid(),
            expected_mode=0o600,
        )
        if (
            prepared.conversation_id != anchor.conversation_id
            or prepared.registered_run != run
            or prepared.registered_run.trial_attempt_id != assignment.trial_attempt_id
        ):
            raise ValueError("prepared conversation differs from current registered run")
        return ActivePreparedConversation(prepared=prepared, run_lifecycle=lifecycle)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    if not args.control.is_file():
        parser.error("existing private control database required")
    try:
        record, output, checksum = prepare_conversation_input(
            ControlStore(args.control),
            load_harness(args.config),
            args.run_id,
        )
    except OSError, ValueError, RuntimeError, sqlite3.Error:
        parser.exit(1, "initial conversation input unavailable; retain existing evidence\n")
    print(
        json.dumps(
            {"conversation_id": record.conversation_id, "path": str(output), "sha256": checksum}
        )
    )


if __name__ == "__main__":
    main()
