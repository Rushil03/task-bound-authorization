"""Private verified inventory of gateway captures; no claim of harness delivery."""

import argparse
import hashlib
import json
import os
import sqlite3
import stat
from pathlib import Path
from uuid import uuid4

from pydantic import model_validator

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Identifier,
    PositiveCount,
    VersionedModel,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.gateway.request_capture import (
    MAX_CAPTURE_ATTEMPTS,
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_TOTAL_BYTES,
    AttemptStart,
    CaptureUnavailable,
    InitialRequest,
    load_initial_in,
    retained_capture_bytes_in,
)
from least_privilege_agent.gateway.request_links import RequestLink, record_request_link_in
from least_privilege_agent.gateway.request_outcomes import PreparedResponseObservation
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.raw_artifacts.json import (
    MAX_ARTIFACT_BYTES,
    MAX_ARTIFACT_VALUES,
    ArtifactError,
    read_json_artifact,
)


class CapturedAttempt(VersionedModel):
    sequence: PositiveCount
    start: AttemptStart
    links: tuple[RequestLink, ...]
    prepared_response: PreparedResponseObservation | None

    @model_validator(mode="after")
    def consistent_attempt(self):
        by_stage = {link.stage: link for link in self.links}
        if len(by_stage) != len(self.links) or not self.start.binding_matches and self.links:
            raise ValueError("duplicate or incompatible attempt correlation")
        for link in self.links:
            if (
                link.tool_attempt_id != self.start.tool_attempt_id
                or link.logical_request_id != self.start.logical_request_id
                or link.recorded_at < self.start.started_at
            ):
                raise ValueError("attempt correlation differs from capture")
            if link.stage != "PROPOSAL" and (
                "PROPOSAL" not in by_stage
                or link.operation_id != by_stage["PROPOSAL"].operation_id
                or link.recorded_at < by_stage["PROPOSAL"].recorded_at
            ):
                raise ValueError("policy correlation lacks matching proposal")
        response = self.prepared_response
        if response is not None:
            expected = (
                by_stage.get("ADMISSION") or by_stage.get("CHALLENGE") or by_stage.get("PROPOSAL")
            )
            if (
                response.tool_attempt_id != self.start.tool_attempt_id
                or response.logical_request_id != self.start.logical_request_id
                or response.recorded_at < self.start.started_at
                or response.correlation != expected
            ):
                raise ValueError("prepared response differs from attempt evidence")
            metadata = response.response_metadata
            if metadata.operation_id is not None and (
                "PROPOSAL" not in by_stage
                or metadata.operation_id != by_stage["PROPOSAL"].operation_id
            ):
                raise ValueError("response operation differs from proposal correlation")
            if metadata.decision_id is not None:
                policy = by_stage.get(
                    "CHALLENGE" if metadata.status == "approval_required" else "ADMISSION"
                )
                if (
                    policy is None
                    or metadata.decision_id != policy.decision_id
                    or metadata.operation_id != policy.operation_id
                    or metadata.approval_id is not None
                    and metadata.approval_id != policy.approval_id
                ):
                    raise ValueError("response policy IDs differ from evidence correlation")
            if metadata.status in ("executed", "result_withheld") and "ADMISSION" not in by_stage:
                raise ValueError("result response lacks admission correlation")
            if metadata.status != "executed" and digest(metadata) != response.response_digest:
                raise ValueError("nonexecuted response digest differs from its metadata")
        return self


class RequestInventory(VersionedModel):
    run_id: Identifier
    trial_attempt_id: Identifier
    requests: tuple[InitialRequest, ...]
    attempts: tuple[CapturedAttempt, ...]
    missing_prepared_response_ids: tuple[Identifier, ...]

    @model_validator(mode="after")
    def consistent_inventory(self):
        requests = {item.logical_request_id: item for item in self.requests}
        if len(requests) != len(self.requests):
            raise ValueError("duplicate logical request")
        if len({(r.principal_id, r.idempotency_key) for r in self.requests}) != len(self.requests):
            raise ValueError("duplicate principal request key")
        if any(
            r.run_id != self.run_id or r.trial_attempt_id != self.trial_attempt_id
            for r in self.requests
        ):
            raise ValueError("cross-run request inventory")
        ids = [item.start.tool_attempt_id for item in self.attempts]
        sequences = [item.sequence for item in self.attempts]
        if len(set(ids)) != len(ids) or sequences != sorted(set(sequences)):
            raise ValueError("duplicate or unordered captured attempt")
        if {a.start.logical_request_id for a in self.attempts} != set(requests):
            raise ValueError("request/attempt inventory mismatch")
        for attempt in self.attempts:
            initial, start = requests[attempt.start.logical_request_id], attempt.start
            matches = (
                start.action_digest == initial.action_digest
                and start.max_result_bytes == initial.max_result_bytes
                and start.task_id == initial.task_id
            )
            if start.binding_matches != matches or start.started_at < initial.observed_at:
                raise ValueError("attempt binding differs from initial request")
        missing = tuple(
            a.start.tool_attempt_id for a in self.attempts if a.prepared_response is None
        )
        if missing != self.missing_prepared_response_ids:
            raise ValueError("missing prepared response inventory is inconsistent")
        return self


def collect_request_inventory(control, run_id):
    with control.transaction() as connection:
        connection.execute("PRAGMA query_only=ON")
        run, _, _ = control.observe_run_in(connection, run_id)
        if retained_capture_bytes_in(connection, run_id) > MAX_CAPTURE_TOTAL_BYTES:
            raise CaptureUnavailable("request inventory exceeds collector byte ceiling")
        request_count = connection.execute(
            "SELECT count(*) FROM logical_requests WHERE run_id=?", (run_id,)
        ).fetchone()[0]
        if request_count > MAX_CAPTURE_ATTEMPTS:
            raise CaptureUnavailable("request inventory exceeds collector count ceiling")
        requests = []
        for row in connection.execute(
            "SELECT logical_request_id,run_id,principal_id,idempotency_key,payload_digest, "
            "CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
            "FROM logical_requests WHERE run_id=? ORDER BY logical_request_id",
            (MAX_CAPTURE_BYTES, run_id),
        ):
            requests.append(load_initial_in(connection, row))
        by_id = {item.logical_request_id: item for item in requests}
        attempts = []
        rows = connection.execute(
            "SELECT a.attempt_seq,a.tool_attempt_id,a.logical_request_id,a.payload_digest, "
            "CASE WHEN length(a.payload)<=? THEN a.payload ELSE NULL END AS payload "
            "FROM logical_request_attempts a JOIN logical_requests r "
            "ON r.logical_request_id=a.logical_request_id WHERE r.run_id=? "
            "ORDER BY a.attempt_seq LIMIT ?",
            (MAX_WIRE_BYTES, run_id, MAX_CAPTURE_ATTEMPTS + 1),
        ).fetchall()
        if len(rows) > MAX_CAPTURE_ATTEMPTS or len(requests) > MAX_CAPTURE_ATTEMPTS:
            raise CaptureUnavailable("request inventory exceeds collector count ceiling")
        for row in rows:
            start = parse_wire(AttemptStart, row["payload"])
            if (
                digest(start) != row["payload_digest"]
                or start.tool_attempt_id != row["tool_attempt_id"]
                or start.logical_request_id != row["logical_request_id"]
            ):
                raise CaptureUnavailable("stored attempt association mismatch")
            initial = by_id[start.logical_request_id]
            links = []
            for item in connection.execute(
                "SELECT stage,payload_digest, "
                "CASE WHEN length(payload)<=? THEN payload ELSE NULL END "
                "AS payload FROM logical_request_links WHERE tool_attempt_id=? ORDER BY link_seq",
                (MAX_WIRE_BYTES, start.tool_attempt_id),
            ):
                link = parse_wire(RequestLink, item["payload"])
                if digest(link) != item["payload_digest"] or link.stage != item["stage"]:
                    raise CaptureUnavailable("stored link digest or stage mismatch")
                proposal = lookup_in(
                    connection,
                    run_id,
                    initial.principal_id,
                    initial.idempotency_key,
                    initial.action,
                )
                if proposal is None:
                    raise CaptureUnavailable("stored link lacks its actual proposal")
                # Existing-link verification cannot insert or alter evidence on this connection.
                record_request_link_in(
                    connection, start.tool_attempt_id, proposal, link.stage, now=link.recorded_at
                )
                links.append(link)
            response_row = connection.execute(
                "SELECT payload_digest,CASE WHEN length(payload)<=? THEN payload ELSE NULL END "
                "AS payload FROM logical_request_responses WHERE tool_attempt_id=?",
                (MAX_WIRE_BYTES, start.tool_attempt_id),
            ).fetchone()
            response = None
            if response_row is not None:
                response = parse_wire(PreparedResponseObservation, response_row["payload"])
                if digest(response) != response_row["payload_digest"]:
                    raise CaptureUnavailable("stored prepared response digest mismatch")
                if response.response_metadata.status in ("executed", "result_withheld"):
                    if response.correlation is None or response.correlation.stage != "ADMISSION":
                        raise CaptureUnavailable(
                            "stored result response lacks admission correlation"
                        )
                    known = lookup_state_in(connection, response.correlation.operation_id)
                    if known.status != "TERMINAL" or known.receipt.outcome != "COMMITTED":
                        raise CaptureUnavailable("stored result response lacks terminal receipt")
                    if response.response_metadata.status == "executed" and (
                        response.protected_result_digest != digest(known.receipt.result)
                        or response.protected_result_bytes != known.receipt.result_bytes
                        or response.response_digest
                        != digest(
                            response.response_metadata.model_copy(
                                update={"result": known.receipt.result}
                            )
                        )
                    ):
                        raise CaptureUnavailable(
                            "stored prepared result differs from actual receipt"
                        )
            attempts.append(
                CapturedAttempt(
                    sequence=row["attempt_seq"],
                    start=start,
                    links=tuple(links),
                    prepared_response=response,
                )
            )
        return RequestInventory(
            run_id=run.run_id,
            trial_attempt_id=run.trial_attempt_id,
            requests=tuple(requests),
            attempts=tuple(attempts),
            missing_prepared_response_ids=tuple(
                a.start.tool_attempt_id for a in attempts if a.prepared_response is None
            ),
        )


def export_request_inventory(control, run_id, output, *, max_bytes, max_values):
    """Publish a new owner-only file after checksum-bound bounded validation."""
    if type(max_bytes) is not int or not 1 <= max_bytes <= MAX_ARTIFACT_BYTES:
        raise ArtifactError("invalid artifact byte limit")
    if type(max_values) is not int or not 1 <= max_values <= MAX_ARTIFACT_VALUES:
        raise ArtifactError("invalid artifact value limit")
    output = Path(output)
    parent = output.parent
    metadata = parent.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise CaptureUnavailable("export parent must be an owned private directory")
    inventory = collect_request_inventory(control, run_id)
    raw = canonical_bytes(inventory)
    if len(raw) > max_bytes:
        raise ArtifactError("artifact byte limit exceeded")
    checksum = hashlib.sha256(raw).hexdigest()
    pending = parent / f".request-inventory-{uuid4()}.pending"
    descriptor = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        read_json_artifact(
            RequestInventory,
            pending,
            expected_sha256=checksum,
            max_bytes=max_bytes,
            max_values=max_values,
        )
        os.link(pending, output, follow_symlinks=False)
    finally:
        pending.unlink(missing_ok=True)
    return checksum


def main():
    parser = argparse.ArgumentParser(
        description="Export private captured requests, not complete traces"
    )
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    if not args.control.is_file():
        parser.error("existing private control database required")
    try:
        checksum = export_request_inventory(
            ControlStore(args.control),
            args.run_id,
            args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except ValueError, RuntimeError, OSError, sqlite3.Error:
        parser.error(
            "request inventory unavailable; inspect private control evidence and export limits"
        )
    print(json.dumps({"path": str(args.output), "sha256": checksum}))


if __name__ == "__main__":
    main()
