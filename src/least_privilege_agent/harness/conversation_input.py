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
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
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
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_BYTES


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


def prepare_conversation_input(control, settings: HarnessSettings, run_id):
    """Publish once per run before an adapter receives its initial model-visible input."""
    with supervisor_lock(control):
        directory = control.path.resolve().with_suffix(".conversations")
        directory.mkdir(mode=0o700, exist_ok=True)
        directory = _private_directory(directory)
        with control.transaction() as connection:
            run, _, _ = control.current_run_in(connection, run_id)
        projected = InitialModelInput.model_validate(model_input(settings), strict=True)
        record = PreparedConversationInput(
            conversation_id=str(uuid4()),
            registered_run=run,
            initial_input=projected,
            input_digest=digest(projected),
        )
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
        # The fixed run identity prevents a second start from silently replacing its context.
        output = directory / f"{run.run_id}.conversation.json"
        checksum = publish_private_inventory(
            PreparedConversationInput,
            record,
            output,
            max_bytes=2 * MAX_WIRE_BYTES,
            max_values=100_000,
        )
        return record, output, checksum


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
