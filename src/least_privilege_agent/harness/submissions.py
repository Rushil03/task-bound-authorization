"""Operator-side submission evidence; worker isolation is verified separately."""

import fcntl
import os
import selectors
import sqlite3
import stat
import subprocess
import time
from collections.abc import Callable
from contextlib import contextmanager
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import TypeAdapter, model_validator

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Count,
    Digest,
    Epoch,
    Identifier,
    PositiveCount,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.serialization import (
    _decode_bounded_json,
    canonical_bytes,
    decode_json,
    digest,
    parse_wire,
)
from least_privilege_agent.harness.request_inventory import publish_private_inventory
from least_privilege_agent.harness.runtime import ToolCommand
from least_privilege_agent.identity.lifecycle import RunStop
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_BYTES

MAX_HOST_ROWS = 50_000
MAX_WORKER_BYTES = MAX_WIRE_BYTES + 64


class SupervisorUnavailable(RuntimeError):
    """Submission/delivery is uncertain; no fresh operation retry is permitted."""


class ProviderCallReference(StrictModel):
    """Exact provider tool-call identity attached before any worker dispatch."""

    conversation_id: Identifier
    provider_attempt_id: Identifier
    provider_call_id: Identifier
    provider_request_digest: Digest
    resumes_submission_id: Identifier | None = None
    approval_id: Identifier | None = None

    @model_validator(mode="after")
    def resume_pair(self):
        if (self.resumes_submission_id is None) != (self.approval_id is None):
            raise ValueError("provider call resumption requires its prior submission and approval")
        return self


class HostSubmission(VersionedModel):
    submission_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    principal_id: Identifier
    recorded_at: Epoch
    command: ToolCommand
    command_digest: Digest
    worker_argv_digest: Digest
    worker_deadline_seconds: PositiveCount
    worker_response_byte_limit: PositiveCount
    provider_call: ProviderCallReference | None = None

    @model_validator(mode="after")
    def bound_command(self):
        if self.worker_deadline_seconds > 300 or self.worker_response_byte_limit > MAX_WORKER_BYTES:
            raise ValueError("host submission exceeds worker safety ceilings")
        if digest(self.command) != self.command_digest:
            raise ValueError("host command digest mismatch")
        return self


class WorkerReply(StrictModel):
    code: Count
    body: ActionResponse

    @model_validator(mode="after")
    def status_matches(self):
        codes = {
            "executed": 200,
            "approval_required": 202,
            "denied": 403,
            "invalid_credential": 401,
            "invalid_request": 422,
            "conflict": 409,
            "unavailable": 503,
            "outcome_unknown": 503,
            "result_withheld": 403,
        }
        if self.code != codes[self.body.status]:
            raise ValueError("worker code differs from gateway status")
        return self


class HostObservation(VersionedModel):
    submission_id: Identifier
    recorded_at: Epoch
    status: Literal["OBSERVED", "UNCERTAIN"]
    reason: Identifier | None
    tool_attempt_id: Identifier | None
    response_digest: Digest | None
    protected_result_digest: Digest | None
    protected_result_bytes: Count
    artifact_sha256: Digest | None

    @model_validator(mode="after")
    def complete_observation(self):
        if self.status == "OBSERVED":
            if self.reason is not None or None in (
                self.tool_attempt_id,
                self.response_digest,
                self.artifact_sha256,
            ):
                raise ValueError("observed response lacks evidence")
        elif (
            self.reason is None
            or self.tool_attempt_id is not None
            or self.response_digest is not None
            or self.artifact_sha256 is not None
            or self.protected_result_digest is not None
            or self.protected_result_bytes
        ):
            raise ValueError("uncertain observation cannot invent a response")
        if (self.protected_result_digest is None) != (self.protected_result_bytes == 0):
            raise ValueError("protected result observation is incomplete")
        return self


def _provider_call_key_candidates(reference):
    if reference is None:
        return {None}
    return {
        digest(reference),
        digest(
            {
                "conversation_id": reference.conversation_id,
                "provider_attempt_id": reference.provider_attempt_id,
                "provider_call_id": reference.provider_call_id,
                "provider_request_digest": reference.provider_request_digest,
            }
        ),
    }


def _private_directory(path):
    path = Path(path)
    if not path.is_absolute():
        raise SupervisorUnavailable("absolute private evidence directory required")
    metadata = path.lstat()
    if (
        not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != os.getuid()
        or stat.S_IMODE(metadata.st_mode) != 0o700
    ):
        raise SupervisorUnavailable("supervisor evidence needs an owned private directory")
    return path


@contextmanager
def supervisor_lock(control):
    path = control.path.resolve().with_suffix(".supervisor.lock")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        metadata = os.fstat(fd)
        if (
            not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise SupervisorUnavailable("supervisor lock file is invalid")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise SupervisorUnavailable("another supervisor operation is active") from exc
        yield
    finally:
        os.close(fd)


class HostLedger:
    def __init__(self, directory):
        self.directory = _private_directory(directory)
        self.path = self.directory / "submissions.sqlite"
        try:
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
        except FileExistsError:
            metadata = self.path.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise SupervisorUnavailable("private submission database is invalid") from None
        else:
            os.close(fd)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS submissions (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    submission_id TEXT NOT NULL UNIQUE,
                    payload BLOB NOT NULL, payload_digest TEXT NOT NULL,
                    provider_call_key TEXT
                );
                CREATE TABLE IF NOT EXISTS observations (
                    submission_id TEXT PRIMARY KEY REFERENCES submissions(submission_id),
                    payload BLOB NOT NULL, payload_digest TEXT NOT NULL,
                    artifact_bytes INTEGER NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS submissions_no_update BEFORE UPDATE ON submissions
                    BEGIN SELECT RAISE(ABORT, 'host submissions are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS submissions_no_delete BEFORE DELETE ON submissions
                    BEGIN SELECT RAISE(ABORT, 'host submissions are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS observations_no_update BEFORE UPDATE ON observations
                    BEGIN SELECT RAISE(ABORT, 'host observations are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS observations_no_delete BEFORE DELETE ON observations
                    BEGIN SELECT RAISE(ABORT, 'host observations are immutable'); END;
            """)
            connection.execute("BEGIN IMMEDIATE")
            columns = {row[1] for row in connection.execute("PRAGMA table_info(submissions)")}
            if "provider_call_key" not in columns:
                connection.execute("ALTER TABLE submissions ADD COLUMN provider_call_key TEXT")
            connection.execute(
                "CREATE UNIQUE INDEX IF NOT EXISTS submissions_provider_call_key "
                "ON submissions(provider_call_key) WHERE provider_call_key IS NOT NULL"
            )

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    def retained_artifact_bytes(self):
        count = total = 0
        for path in self.directory.glob("*.json"):
            metadata = path.lstat()
            if (
                not stat.S_ISREG(metadata.st_mode)
                or metadata.st_uid != os.getuid()
                or stat.S_IMODE(metadata.st_mode) != 0o600
            ):
                raise SupervisorUnavailable("retained host artifact is invalid")
            count += 1
            total += metadata.st_size
            if count > MAX_HOST_ROWS or total > MAX_ARTIFACT_BYTES:
                raise SupervisorUnavailable("retained host artifacts exceed safety ceilings")
        return total

    def verified_records(self):
        artifact_total = self.retained_artifact_bytes()
        with self.connect() as connection:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("BEGIN")
            total = connection.execute(
                "SELECT (SELECT count(*) FROM submissions)+(SELECT count(*) FROM observations), "
                "COALESCE((SELECT sum(length(payload)) FROM submissions),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM observations),0)"
            ).fetchone()
            if total[0] > MAX_HOST_ROWS or total[1] + artifact_total > MAX_ARTIFACT_BYTES:
                raise SupervisorUnavailable("host inventory exceeds read ceilings")
            records = []
            for table, schema in (
                ("submissions", HostSubmission),
                ("observations", HostObservation),
            ):
                values = []
                for row in connection.execute(
                    f"SELECT submission_id,payload_digest,"
                    f"{'provider_call_key,' if table == 'submissions' else ''}"
                    f"CASE WHEN length(payload)<=? "
                    f"THEN payload ELSE NULL END AS payload FROM {table} ORDER BY rowid",
                    (MAX_WIRE_BYTES,),
                ):
                    raw = row["payload"]
                    decoded = decode_json(raw)
                    value = parse_wire(schema, raw)
                    if (
                        value.submission_id != row["submission_id"]
                        or canonical_bytes(decoded) != raw
                        or digest(decoded) != row["payload_digest"]
                        or (
                            isinstance(value, HostSubmission)
                            and row["provider_call_key"]
                            not in _provider_call_key_candidates(value.provider_call)
                        )
                    ):
                        raise SupervisorUnavailable("host record binding or digest mismatch")
                    values.append(value)
                if table == "observations":
                    sizes = dict(
                        connection.execute("SELECT submission_id,artifact_bytes FROM observations")
                    )
                    for value in values:
                        size = sizes[value.submission_id]
                        if type(size) is not int or not 0 <= size <= MAX_WORKER_BYTES:
                            raise SupervisorUnavailable("host artifact length is invalid")
                        actual = (
                            (self.directory / f"{value.submission_id}.json").lstat().st_size
                            if value.status == "OBSERVED"
                            else 0
                        )
                        if size != actual:
                            raise SupervisorUnavailable(
                                "host artifact length differs from retained file"
                            )
                records.append(tuple(values))
            submissions, observations = tuple(records)
            call_groups = {}
            for submission in submissions:
                reference = submission.provider_call
                if reference is not None:
                    key = (
                        reference.conversation_id,
                        reference.provider_attempt_id,
                        reference.provider_call_id,
                    )
                    call_groups.setdefault(key, []).append(submission)
            observation_by_id = {item.submission_id: item for item in observations}
            for linked in call_groups.values():
                if len(linked) == 1:
                    if linked[0].provider_call.resumes_submission_id is not None:
                        raise SupervisorUnavailable(
                            "provider resumption lacks its original submission"
                        )
                    continue
                if len(linked) != 2:
                    raise SupervisorUnavailable("provider call has too many retained submissions")
                first, resumed = linked
                reference = resumed.provider_call
                observation = observation_by_id.get(first.submission_id)
                if (
                    first.provider_call.resumes_submission_id is not None
                    or reference.resumes_submission_id != first.submission_id
                    or reference.approval_id is None
                    or reference.model_copy(
                        update={"resumes_submission_id": None, "approval_id": None}
                    )
                    != first.provider_call
                    or resumed.command != first.command
                    or observation is None
                    or observation.status != "OBSERVED"
                ):
                    raise SupervisorUnavailable(
                        "provider resumption differs from its first submission"
                    )
                from least_privilege_agent.raw_artifacts.json import read_json_artifact

                reply = read_json_artifact(
                    WorkerReply,
                    self.directory / f"{first.submission_id}.json",
                    expected_sha256=observation.artifact_sha256,
                    max_bytes=MAX_WORKER_BYTES,
                    max_values=100_000,
                    expected_owner_uid=os.getuid(),
                    expected_mode=0o600,
                )
                if (
                    reply.body.status != "approval_required"
                    or reply.body.approval_id != reference.approval_id
                    or reply.body.tool_attempt_id != observation.tool_attempt_id
                    or digest(reply.body) != observation.response_digest
                ):
                    raise SupervisorUnavailable(
                        "provider resumption lacks its retained approval challenge"
                    )
            return submissions, observations

    def append(self, record, *, artifact_bytes=0):
        if type(artifact_bytes) is not int or not 0 <= artifact_bytes <= MAX_WORKER_BYTES:
            raise SupervisorUnavailable("host artifact length is invalid")
        if isinstance(record, HostObservation) and record.status == "UNCERTAIN" and artifact_bytes:
            raise SupervisorUnavailable("uncertain response cannot retain invented bytes")
        artifact_total = self.retained_artifact_bytes()
        raw = canonical_bytes(record)
        if len(raw) > MAX_WIRE_BYTES:
            raise SupervisorUnavailable("host record exceeds its wire ceiling")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            total = connection.execute(
                "SELECT (SELECT count(*) FROM submissions)+(SELECT count(*) FROM observations), "
                "COALESCE((SELECT sum(length(payload)) FROM submissions),0)+"
                "COALESCE((SELECT sum(length(payload)) FROM observations),0)"
            ).fetchone()
            if (
                total[0] >= MAX_HOST_ROWS
                or total[1] + artifact_total + len(raw) > MAX_ARTIFACT_BYTES
            ):
                raise SupervisorUnavailable("host submission inventory exceeds safety ceilings")
            if isinstance(record, HostSubmission):
                connection.execute(
                    "INSERT INTO submissions"
                    "(submission_id,payload,payload_digest,provider_call_key) VALUES(?,?,?,?)",
                    (
                        record.submission_id,
                        raw,
                        digest(record),
                        digest(record.provider_call) if record.provider_call else None,
                    ),
                )
            else:
                connection.execute(
                    "INSERT INTO observations VALUES(?,?,?,?)",
                    (record.submission_id, raw, digest(record), artifact_bytes),
                )


def _worker_reply(argv, command, deadline_seconds, max_worker_bytes):
    payload = canonical_bytes(command) + b"\n"
    if len(payload) > MAX_WIRE_BYTES + 1:
        raise SupervisorUnavailable("worker command exceeds transport ceiling")
    process = None
    selector = selectors.DefaultSelector()
    raw = bytearray()
    stderr_bytes = 0
    try:
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env={"PATH": os.defpath, "HOME": str(Path.home())},
        )
        for stream, kind, event in (
            (process.stdin, "input", selectors.EVENT_WRITE),
            (process.stdout, "output", selectors.EVENT_READ),
            (process.stderr, "error", selectors.EVENT_READ),
        ):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, event, kind)
        expires = time.monotonic() + deadline_seconds
        written = 0
        while selector.get_map():
            remaining = expires - time.monotonic()
            if remaining <= 0:
                raise SupervisorUnavailable("WORKER_TIMEOUT")
            for key, _ in selector.select(min(remaining, 0.25)):
                if key.data == "input":
                    written += os.write(key.fd, payload[written : written + 4096])
                    if written == len(payload):
                        selector.unregister(key.fileobj)
                        key.fileobj.close()
                else:
                    chunk = os.read(key.fd, 8192)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    if key.data == "output":
                        raw.extend(chunk)
                        if len(raw) > max_worker_bytes:
                            raise SupervisorUnavailable("WORKER_PROTOCOL")
                    else:
                        stderr_bytes += len(chunk)
                        if stderr_bytes > MAX_WIRE_BYTES:
                            raise SupervisorUnavailable("WORKER_PROTOCOL")
        if process.wait(timeout=max(0.001, expires - time.monotonic())) != 0:
            raise SupervisorUnavailable("WORKER_EXIT")
        # Validate the actual worker envelope without adding fields to observed bytes.
        value = _decode_bounded_json(bytes(raw), max_bytes=MAX_WORKER_BYTES)
        reply = TypeAdapter(WorkerReply).validate_json(canonical_bytes(value), strict=True)
        parse_wire(ActionResponse, canonical_bytes(reply.body))
        return reply
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        raise SupervisorUnavailable("WORKER_UNCONFIRMED") from exc
    finally:
        selector.close()
        if process is not None:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=1)
            for stream in (process.stdin, process.stdout, process.stderr):
                stream.close()


def submit_host_command(
    control,
    ledger,
    run_id,
    command,
    *,
    worker_argv,
    controller_actor,
    deadline_seconds,
    max_worker_bytes=MAX_WORKER_BYTES,
    provider_call: ProviderCallReference | None = None,
    _provider_call_guard: Callable[[tuple, tuple], None] | None = None,
):
    """Run one trusted operator-selected worker; persist intent before any stdin write.

    This records command delivery, not model-trial coverage or proof of worker isolation.
    Container image/source/network verification remains the separate P06 boundary.
    """
    command = parse_wire(ToolCommand, canonical_bytes(command))
    if type(deadline_seconds) is not int or not 1 <= deadline_seconds <= 300:
        raise ValueError("explicit bounded worker deadline required")
    if (
        not isinstance(worker_argv, (tuple, list))
        or not 1 <= len(worker_argv) <= 32
        or any(type(arg) is not str or not arg or len(arg) > 4096 for arg in worker_argv)
    ):
        raise ValueError("explicit trusted worker argv required")
    if type(max_worker_bytes) is not int or not 1 <= max_worker_bytes <= MAX_WORKER_BYTES:
        raise ValueError("explicit bounded worker response ceiling required")
    if provider_call is not None:
        provider_call = parse_wire(ProviderCallReference, canonical_bytes(provider_call))
    controller_actor = TypeAdapter(Identifier).validate_python(controller_actor, strict=True)
    with supervisor_lock(control):
        prior_submissions, prior_observations = ledger.verified_records()
        if _provider_call_guard is not None:
            _provider_call_guard(prior_submissions, prior_observations)
        by_id = {o.submission_id: o for o in prior_observations}
        if any(
            s.run_id == run_id
            and (s.submission_id not in by_id or by_id[s.submission_id].status == "UNCERTAIN")
            for s in prior_submissions
        ):
            raise SupervisorUnavailable(
                "unresolved prior submission requires trusted reconciliation"
            )
        if provider_call is not None:
            linked = tuple(
                submission
                for submission in prior_submissions
                if submission.provider_call is not None
                and (
                    submission.provider_call.conversation_id,
                    submission.provider_call.provider_attempt_id,
                    submission.provider_call.provider_call_id,
                )
                == (
                    provider_call.conversation_id,
                    provider_call.provider_attempt_id,
                    provider_call.provider_call_id,
                )
            )
            if provider_call.resumes_submission_id is None:
                if linked:
                    raise SupervisorUnavailable("provider tool call already has a host submission")
            elif (
                len(linked) != 1
                or linked[0].submission_id != provider_call.resumes_submission_id
                or linked[0].provider_call.resumes_submission_id is not None
                or by_id.get(linked[0].submission_id) is None
                or by_id[linked[0].submission_id].status != "OBSERVED"
                or linked[0].provider_call.approval_id is not None
                or linked[0].command.action != command.action
                or linked[0].command.idempotency_key != command.idempotency_key
            ):
                raise SupervisorUnavailable(
                    "provider call resumption differs from its first attempt"
                )
            else:
                from least_privilege_agent.gateway.approval_state import current_approval_in
                from least_privilege_agent.gateway.challenges import lookup_challenge_by_id_in
                from least_privilege_agent.gateway.proposals import lookup_in

                with control.transaction() as connection:
                    approval = current_approval_in(connection, provider_call.approval_id)
                    challenge = lookup_challenge_by_id_in(connection, provider_call.approval_id)
                    proposal = lookup_in(
                        connection,
                        run_id,
                        linked[0].principal_id,
                        command.idempotency_key,
                        command.action,
                    )
                    if (
                        approval is None
                        or challenge is None
                        or proposal is None
                        or approval.status != "APPROVED"
                        or int(time.time()) >= approval.expires_at
                        or approval.operation_id != proposal.operation_id
                    ):
                        raise SupervisorUnavailable(
                            "provider call resumption lacks its current exact approval"
                        )
                    if (
                        challenge.approval.approval_id != provider_call.approval_id
                        or approval.authority != proposal.authority
                        or approval.bound_digest != proposal.bound_digest
                    ):
                        raise SupervisorUnavailable(
                            "provider call resumption approval differs from its operation"
                        )
        with control.transaction() as connection:
            run, _, _ = control.current_run_in(connection, run_id)
        submission = HostSubmission(
            submission_id=str(uuid4()),
            run_id=run.run_id,
            trial_attempt_id=run.trial_attempt_id,
            principal_id=run.agent_id,
            recorded_at=int(time.time()),
            command=command,
            command_digest=digest(command),
            worker_argv_digest=digest({"argv": list(worker_argv)}),
            worker_deadline_seconds=deadline_seconds,
            worker_response_byte_limit=max_worker_bytes,
            provider_call=provider_call,
        )
        ledger.append(submission)
        reply = None
        delivery_retained = False
        artifact = None
        published = False
        try:
            reply = None
            try:
                reply = _worker_reply(worker_argv, command, deadline_seconds, max_worker_bytes)
                artifact = ledger.directory / f"{submission.submission_id}.json"
                checksum = publish_private_inventory(
                    WorkerReply, reply, artifact, max_bytes=MAX_WORKER_BYTES, max_values=100_000
                )
                published = True
                observation = HostObservation(
                    submission_id=submission.submission_id,
                    recorded_at=int(time.time()),
                    status="OBSERVED",
                    reason=None,
                    tool_attempt_id=reply.body.tool_attempt_id,
                    response_digest=digest(reply.body),
                    artifact_sha256=checksum,
                    protected_result_digest=digest(reply.body.result)
                    if reply.body.status == "executed"
                    else None,
                    protected_result_bytes=len(canonical_bytes(reply.body.result))
                    if reply.body.status == "executed"
                    else 0,
                )
                ledger.append(observation, artifact_bytes=len(canonical_bytes(reply)))
                delivery_retained = True
            except SupervisorUnavailable, OSError, ValueError, sqlite3.Error:
                observation = HostObservation(
                    submission_id=submission.submission_id,
                    recorded_at=int(time.time()),
                    status="UNCERTAIN",
                    reason="WORKER_UNCONFIRMED",
                    tool_attempt_id=None,
                    response_digest=None,
                    artifact_sha256=None,
                    protected_result_digest=None,
                    protected_result_bytes=0,
                )
                ledger.append(observation)
                reply = None
        finally:
            try:
                if published and not delivery_retained:
                    artifact.unlink(missing_ok=True)
            finally:
                if (
                    not delivery_retained
                    or reply is None
                    or reply.body.status
                    in {
                        "unavailable",
                        "invalid_credential",
                        "outcome_unknown",
                        "result_withheld",
                    }
                ):
                    with control.transaction() as connection:
                        _, _, lifecycle = control.observe_run_in(connection, run_id)
                    if lifecycle.active:
                        control.stop_run(
                            RunStop(
                                command_id=str(uuid4()),
                                run_id=run_id,
                                expected_revision=lifecycle.revision,
                                expected_epoch=lifecycle.run_epoch,
                            ),
                            actor=controller_actor,
                            now=int(time.time()),
                        )
        return observation, reply


def main():
    """Submit one operator-selected command; print only evidence metadata."""
    import argparse
    import json

    from least_privilege_agent.identity.store import ControlStore
    from least_privilege_agent.raw_artifacts.json import read_json_artifact

    parser = argparse.ArgumentParser(description=main.__doc__)
    parser.add_argument("--control-db", required=True, type=Path)
    parser.add_argument("--ledger-dir", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--actor", required=True)
    parser.add_argument("--command", required=True, type=Path)
    parser.add_argument("--command-sha256", required=True)
    parser.add_argument("--deadline-seconds", required=True, type=int)
    parser.add_argument("--max-worker-bytes", required=True, type=int)
    parser.add_argument("--worker-argv", required=True, nargs=argparse.REMAINDER)
    args = parser.parse_args()
    try:
        metadata = args.control_db.lstat()
        if (
            not args.control_db.is_absolute()
            or not stat.S_ISREG(metadata.st_mode)
            or metadata.st_uid != os.getuid()
            or stat.S_IMODE(metadata.st_mode) != 0o600
        ):
            raise SupervisorUnavailable("owned private existing control database required")
        command = read_json_artifact(
            ToolCommand,
            args.command,
            expected_sha256=args.command_sha256,
            max_bytes=MAX_WIRE_BYTES,
            max_values=100_000,
        )
        outcome, _ = submit_host_command(
            ControlStore(args.control_db),
            HostLedger(args.ledger_dir),
            args.run_id,
            command,
            worker_argv=args.worker_argv,
            controller_actor=args.actor,
            deadline_seconds=args.deadline_seconds,
            max_worker_bytes=args.max_worker_bytes,
        )
    except OSError, ValueError, RuntimeError, sqlite3.Error:
        parser.exit(1, "submission failed; retain evidence and reconcile before retry\n")
    print(
        json.dumps(
            {
                "submission_id": outcome.submission_id,
                "status": outcome.status,
                "tool_attempt_id": outcome.tool_attempt_id,
                "artifact_sha256": outcome.artifact_sha256,
            }
        )
    )
    if outcome.status == "UNCERTAIN":
        parser.exit(1)


if __name__ == "__main__":
    main()
