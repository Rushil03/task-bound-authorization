"""Gateway-owned immutable task/provenance records with atomic assignment binding."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Epoch, Identifier
from least_privilege_agent.contracts.protocol import RunRecord, TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.initiation import ScheduledTask
from least_privilege_agent.identity.lifecycle import (
    LifecycleDenied,
    RunLifecycle,
    RunStop,
    TaskLifecycle,
    TaskTransition,
    transition_task,
)


class ControlConflict(ValueError):
    """A control command conflicts with durable run or assignment state."""


class ControlCorrupt(RuntimeError):
    """Stored control evidence cannot be trusted."""


def command_fingerprint(
    request: TrustedTaskInput,
    run: RunRecord,
    assignment: ScheduledTask,
    creator: str,
    principal_catalog_hash: str,
    workflow_catalog_hash: str,
) -> str:
    return digest(
        {
            "request": request.model_dump(mode="json"),
            "run": run.model_dump(mode="json"),
            "assignment": assignment.model_dump(mode="json"),
            "authenticated_creator": creator,
            "principal_catalog_hash": principal_catalog_hash,
            "workflow_catalog_hash": workflow_catalog_hash,
        }
    )


class ControlStore:
    def __init__(self, path: Path):
        self.path = Path(path)

    def connect(self):
        connection = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    @contextmanager
    def transaction(self):
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
                connection.execute("COMMIT")
            except BaseException:
                connection.execute("ROLLBACK")
                raise

    def initialize(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    snapshot BLOB NOT NULL,
                    snapshot_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS assignments (
                    assignment_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    snapshot BLOB NOT NULL,
                    snapshot_digest TEXT NOT NULL,
                    UNIQUE(run_id, assignment_id)
                );
                CREATE TABLE IF NOT EXISTS tasks (
                    task_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    assignment_id TEXT NOT NULL REFERENCES assignments(assignment_id),
                    command_id TEXT NOT NULL,
                    command_digest TEXT NOT NULL,
                    bundle BLOB NOT NULL,
                    bundle_digest TEXT NOT NULL,
                    UNIQUE(run_id, command_id),
                    UNIQUE(assignment_id)
                );
                CREATE TABLE IF NOT EXISTS run_states (
                    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS conversation_input_anchors (
                    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
                    conversation_id TEXT NOT NULL UNIQUE,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS conversation_input_anchors_no_update
                    BEFORE UPDATE ON conversation_input_anchors
                    BEGIN SELECT RAISE(ABORT, 'immutable conversation input anchor'); END;
                CREATE TRIGGER IF NOT EXISTS conversation_input_anchors_no_delete
                    BEFORE DELETE ON conversation_input_anchors
                    BEGIN SELECT RAISE(ABORT, 'immutable conversation input anchor'); END;
                CREATE TABLE IF NOT EXISTS task_states (
                    task_id TEXT PRIMARY KEY REFERENCES tasks(task_id),
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS lifecycle_commands (
                    command_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    request_digest TEXT NOT NULL,
                    result BLOB NOT NULL,
                    result_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS proposals (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    principal_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    operation_id TEXT NOT NULL UNIQUE,
                    client_digest TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL,
                    PRIMARY KEY(run_id, principal_id, idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS logical_requests (
                    logical_request_id TEXT PRIMARY KEY,
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    principal_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL,
                    UNIQUE(run_id, principal_id, idempotency_key)
                );
                CREATE TABLE IF NOT EXISTS logical_request_attempts (
                    attempt_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tool_attempt_id TEXT NOT NULL UNIQUE,
                    logical_request_id TEXT NOT NULL
                        REFERENCES logical_requests(logical_request_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS logical_request_attempts_parent
                    ON logical_request_attempts(logical_request_id);
                CREATE TRIGGER IF NOT EXISTS logical_requests_no_update
                    BEFORE UPDATE ON logical_requests
                    BEGIN SELECT RAISE(ABORT, 'immutable logical request'); END;
                CREATE TRIGGER IF NOT EXISTS logical_requests_no_delete
                    BEFORE DELETE ON logical_requests
                    BEGIN SELECT RAISE(ABORT, 'immutable logical request'); END;
                CREATE TRIGGER IF NOT EXISTS logical_request_attempts_no_update
                    BEFORE UPDATE ON logical_request_attempts
                    BEGIN SELECT RAISE(ABORT, 'immutable transport attempt'); END;
                CREATE TRIGGER IF NOT EXISTS logical_request_attempts_no_delete
                    BEFORE DELETE ON logical_request_attempts
                    BEGIN SELECT RAISE(ABORT, 'immutable transport attempt'); END;
                CREATE TABLE IF NOT EXISTS logical_request_links (
                    link_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    tool_attempt_id TEXT NOT NULL
                        REFERENCES logical_request_attempts(tool_attempt_id),
                    stage TEXT NOT NULL CHECK(stage IN ('PROPOSAL','CHALLENGE','ADMISSION')),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL,
                    UNIQUE(tool_attempt_id,stage)
                );
                CREATE TRIGGER IF NOT EXISTS logical_request_links_no_update
                    BEFORE UPDATE ON logical_request_links
                    BEGIN SELECT RAISE(ABORT, 'immutable request correlation'); END;
                CREATE TRIGGER IF NOT EXISTS logical_request_links_no_delete
                    BEFORE DELETE ON logical_request_links
                    BEGIN SELECT RAISE(ABORT, 'immutable request correlation'); END;
                CREATE TABLE IF NOT EXISTS logical_request_releases (
                    disclosure_id TEXT PRIMARY KEY,
                    tool_attempt_id TEXT NOT NULL
                        REFERENCES logical_request_attempts(tool_attempt_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS logical_request_releases_no_update
                    BEFORE UPDATE ON logical_request_releases
                    BEGIN SELECT RAISE(ABORT, 'release contexts are immutable'); END;
                CREATE TRIGGER IF NOT EXISTS logical_request_releases_no_delete
                    BEFORE DELETE ON logical_request_releases
                    BEGIN SELECT RAISE(ABORT, 'release contexts are immutable'); END;
                CREATE TABLE IF NOT EXISTS logical_request_responses (
                    tool_attempt_id TEXT PRIMARY KEY
                        REFERENCES logical_request_attempts(tool_attempt_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS logical_request_responses_no_update
                    BEFORE UPDATE ON logical_request_responses
                    BEGIN SELECT RAISE(ABORT, 'immutable prepared response'); END;
                CREATE TRIGGER IF NOT EXISTS logical_request_responses_no_delete
                    BEFORE DELETE ON logical_request_responses
                    BEGIN SELECT RAISE(ABORT, 'immutable prepared response'); END;
                CREATE TABLE IF NOT EXISTS approval_challenges (
                    approval_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL UNIQUE REFERENCES proposals(operation_id),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    decision_id TEXT NOT NULL UNIQUE,
                    approval_payload BLOB NOT NULL,
                    approval_digest TEXT NOT NULL,
                    decision_payload BLOB NOT NULL,
                    decision_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS approval_events (
                    event_seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    approval_id TEXT NOT NULL REFERENCES approval_challenges(approval_id),
                    command_id TEXT NOT NULL UNIQUE,
                    prior_digest TEXT NOT NULL,
                    actor_id TEXT NOT NULL,
                    actor_role TEXT NOT NULL,
                    occurred_at INTEGER NOT NULL,
                    approval_payload BLOB NOT NULL,
                    approval_digest TEXT NOT NULL,
                    event_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS budget_reservations (
                    operation_id TEXT PRIMARY KEY REFERENCES proposals(operation_id),
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    bound_digest TEXT NOT NULL,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS admissions (
                    operation_id TEXT PRIMARY KEY REFERENCES budget_reservations(operation_id),
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    decision_id TEXT NOT NULL UNIQUE,
                    tool_attempt_id TEXT NOT NULL UNIQUE,
                    decision_payload BLOB NOT NULL,
                    decision_digest TEXT NOT NULL,
                    intent_payload BLOB NOT NULL,
                    intent_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operation_states (
                    operation_id TEXT PRIMARY KEY REFERENCES admissions(operation_id),
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS operation_state_events (
                    operation_id TEXT NOT NULL REFERENCES admissions(operation_id),
                    revision INTEGER NOT NULL,
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL,
                    previous_digest TEXT,
                    PRIMARY KEY(operation_id, revision)
                );
                CREATE TABLE IF NOT EXISTS disclosure_events (
                    disclosure_id TEXT PRIMARY KEY,
                    operation_id TEXT NOT NULL REFERENCES admissions(operation_id),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS response_emissions (
                    authorization_id TEXT PRIMARY KEY REFERENCES disclosure_events(disclosure_id),
                    disclosure_id TEXT NOT NULL UNIQUE,
                    operation_id TEXT NOT NULL REFERENCES admissions(operation_id),
                    task_id TEXT NOT NULL REFERENCES tasks(task_id),
                    payload BLOB NOT NULL,
                    payload_digest TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS runs_no_update BEFORE UPDATE ON runs
                    BEGIN SELECT RAISE(ABORT, 'immutable run snapshot'); END;
                CREATE TRIGGER IF NOT EXISTS runs_no_delete BEFORE DELETE ON runs
                    BEGIN SELECT RAISE(ABORT, 'immutable run snapshot'); END;
                CREATE TRIGGER IF NOT EXISTS assignments_no_update BEFORE UPDATE ON assignments
                    BEGIN SELECT RAISE(ABORT, 'immutable assignment snapshot'); END;
                CREATE TRIGGER IF NOT EXISTS assignments_no_delete BEFORE DELETE ON assignments
                    BEGIN SELECT RAISE(ABORT, 'immutable assignment snapshot'); END;
                CREATE TRIGGER IF NOT EXISTS tasks_no_update BEFORE UPDATE ON tasks
                    BEGIN SELECT RAISE(ABORT, 'immutable task and provenance'); END;
                CREATE TRIGGER IF NOT EXISTS tasks_no_delete BEFORE DELETE ON tasks
                    BEGIN SELECT RAISE(ABORT, 'immutable task and provenance'); END;
                CREATE TRIGGER IF NOT EXISTS lifecycle_commands_no_update
                    BEFORE UPDATE ON lifecycle_commands
                    BEGIN SELECT RAISE(ABORT, 'immutable lifecycle command'); END;
                CREATE TRIGGER IF NOT EXISTS lifecycle_commands_no_delete
                    BEFORE DELETE ON lifecycle_commands
                    BEGIN SELECT RAISE(ABORT, 'immutable lifecycle command'); END;
                CREATE TRIGGER IF NOT EXISTS proposals_no_update BEFORE UPDATE ON proposals
                    BEGIN SELECT RAISE(ABORT, 'immutable proposal'); END;
                CREATE TRIGGER IF NOT EXISTS proposals_no_delete BEFORE DELETE ON proposals
                    BEGIN SELECT RAISE(ABORT, 'immutable proposal'); END;
                CREATE TRIGGER IF NOT EXISTS approval_challenges_no_update
                    BEFORE UPDATE ON approval_challenges
                    BEGIN SELECT RAISE(ABORT, 'immutable approval challenge'); END;
                CREATE TRIGGER IF NOT EXISTS approval_challenges_no_delete
                    BEFORE DELETE ON approval_challenges
                    BEGIN SELECT RAISE(ABORT, 'immutable approval challenge'); END;
                CREATE TRIGGER IF NOT EXISTS approval_events_no_update
                    BEFORE UPDATE ON approval_events
                    BEGIN SELECT RAISE(ABORT, 'immutable approval event'); END;
                CREATE TRIGGER IF NOT EXISTS approval_events_no_delete
                    BEFORE DELETE ON approval_events
                    BEGIN SELECT RAISE(ABORT, 'immutable approval event'); END;
                CREATE TRIGGER IF NOT EXISTS budget_reservations_no_update
                    BEFORE UPDATE ON budget_reservations
                    BEGIN SELECT RAISE(ABORT, 'immutable budget reservation'); END;
                CREATE TRIGGER IF NOT EXISTS budget_reservations_no_delete
                    BEFORE DELETE ON budget_reservations
                    BEGIN SELECT RAISE(ABORT, 'immutable budget reservation'); END;
                CREATE TRIGGER IF NOT EXISTS admissions_no_update BEFORE UPDATE ON admissions
                    BEGIN SELECT RAISE(ABORT, 'immutable admission'); END;
                CREATE TRIGGER IF NOT EXISTS admissions_no_delete BEFORE DELETE ON admissions
                    BEGIN SELECT RAISE(ABORT, 'immutable admission'); END;
                CREATE TRIGGER IF NOT EXISTS operation_state_events_no_update
                    BEFORE UPDATE ON operation_state_events
                    BEGIN SELECT RAISE(ABORT, 'immutable operation event'); END;
                CREATE TRIGGER IF NOT EXISTS operation_state_events_no_delete
                    BEFORE DELETE ON operation_state_events
                    BEGIN SELECT RAISE(ABORT, 'immutable operation event'); END;
                CREATE TRIGGER IF NOT EXISTS disclosure_events_no_update
                    BEFORE UPDATE ON disclosure_events
                    BEGIN SELECT RAISE(ABORT, 'immutable disclosure event'); END;
                CREATE TRIGGER IF NOT EXISTS disclosure_events_no_delete
                    BEFORE DELETE ON disclosure_events
                    BEGIN SELECT RAISE(ABORT, 'immutable disclosure event'); END;
                CREATE TRIGGER IF NOT EXISTS response_emissions_no_update
                    BEFORE UPDATE ON response_emissions
                    BEGIN SELECT RAISE(ABORT, 'immutable response emission'); END;
                CREATE TRIGGER IF NOT EXISTS response_emissions_no_delete
                    BEFORE DELETE ON response_emissions
                    BEGIN SELECT RAISE(ABORT, 'immutable response emission'); END;
                """
            )

    def register(self, run: RunRecord, assignment: ScheduledTask) -> None:
        run = parse_wire(RunRecord, canonical_bytes(run))
        assignment = parse_wire(ScheduledTask, canonical_bytes(assignment))
        if (
            not run.active
            or not assignment.active
            or assignment.run_id != run.run_id
            or assignment.trial_attempt_id != run.trial_attempt_id
            or assignment.user_id != run.user_id
            or assignment.agent_id != run.agent_id
        ):
            raise ControlConflict("assignment disagrees with active run")
        run_bytes = canonical_bytes(run)
        assignment_bytes = canonical_bytes(assignment)
        try:
            with self.transaction() as connection:
                connection.execute(
                    "INSERT INTO runs VALUES(?,?,?)",
                    (run.run_id, run_bytes, digest(run)),
                )
                connection.execute(
                    "INSERT INTO assignments VALUES(?,?,?,?)",
                    (assignment.assignment_id, run.run_id, assignment_bytes, digest(assignment)),
                )
                state = RunLifecycle(
                    run_id=run.run_id,
                    active=True,
                    revision=0,
                    run_epoch=run.run_epoch,
                    updated_at=0,
                )
                connection.execute(
                    "INSERT INTO run_states VALUES(?,?,?)",
                    (run.run_id, canonical_bytes(state), digest(state)),
                )
        except sqlite3.IntegrityError as exc:
            raise ControlConflict("run or assignment already registered") from exc

    def _load_bundle(self, row: sqlite3.Row) -> CompiledTask:
        try:
            bundle = parse_wire(CompiledTask, row["bundle"])
            if (
                digest(bundle) != row["bundle_digest"]
                or bundle.task.task_id != row["task_id"]
                or bundle.task.run_id != row["run_id"]
                or bundle.provenance.assignment.assignment_id != row["assignment_id"]
            ):
                raise ControlCorrupt("task evidence digest or association mismatch")
            return bundle
        except ValueError as exc:
            raise ControlCorrupt("stored task evidence is invalid") from exc

    @staticmethod
    def _state(row: sqlite3.Row | None, model):
        if row is None:
            raise ControlCorrupt("lifecycle state is missing")
        try:
            value = parse_wire(model, row["payload"])
            if digest(value) != row["payload_digest"]:
                raise ControlCorrupt("lifecycle state digest mismatch")
            if "task_id" in row.keys() and value.task_id != row["task_id"]:
                raise ControlCorrupt("task state association mismatch")
            if value.run_id != row["run_id"]:
                raise ControlCorrupt("run state association mismatch")
            return value
        except ValueError as exc:
            raise ControlCorrupt("lifecycle state is invalid") from exc

    @staticmethod
    def _command_result(connection, command_id: str, request_hash: str, model):
        row = connection.execute(
            "SELECT * FROM lifecycle_commands WHERE command_id=?", (command_id,)
        ).fetchone()
        if row is None:
            return None
        if row["request_digest"] != request_hash:
            raise ControlConflict("lifecycle command ID reused with different input")
        try:
            result = parse_wire(model, row["result"])
            if digest(result) != row["result_digest"] or result.run_id != row["run_id"]:
                raise ControlCorrupt("lifecycle command result mismatch")
            return result
        except ValueError as exc:
            raise ControlCorrupt("lifecycle command result is invalid") from exc

    @staticmethod
    def _record_command(connection, command_id: str, run_id: str, request_hash: str, result):
        connection.execute(
            "INSERT INTO lifecycle_commands VALUES(?,?,?,?,?)",
            (command_id, run_id, request_hash, canonical_bytes(result), digest(result)),
        )

    def lifecycle(self, task_id: Identifier) -> tuple[RunLifecycle, TaskLifecycle]:
        task_id = TypeAdapter(Identifier).validate_python(task_id, strict=True)
        with self.connect() as connection:
            task_row = connection.execute(
                "SELECT * FROM task_states WHERE task_id=?", (task_id,)
            ).fetchone()
            if task_row is None:
                raise ControlConflict("unknown task")
            run_row = connection.execute(
                "SELECT * FROM run_states WHERE run_id=?", (task_row["run_id"],)
            ).fetchone()
        return self._state(run_row, RunLifecycle), self._state(task_row, TaskLifecycle)

    def run_lifecycle(self, run_id: Identifier) -> RunLifecycle:
        run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
        with self.connect() as connection:
            row = connection.execute(
                "SELECT * FROM run_states WHERE run_id=?", (run_id,)
            ).fetchone()
        return self._state(row, RunLifecycle)

    def lifecycle_at(
        self, task_id: Identifier, *, now: Epoch
    ) -> tuple[RunLifecycle, TaskLifecycle]:
        """Persist expiry under the control write lock before reporting current state.

        A later action admission must perform this check inside its own shared
        control transaction; this read method alone does not reserve authority.
        """
        with self.transaction() as connection:
            _, run, state = self.current_task_in(connection, task_id, now=now)
        return run, state

    def current_task_in(
        self, connection: sqlite3.Connection, task_id: Identifier, *, now: Epoch
    ) -> tuple[CompiledTask, RunLifecycle, TaskLifecycle]:
        """Read a verified task and current state inside a caller-held transaction."""
        if not connection.in_transaction:
            raise ValueError("current task requires a control transaction")
        task_id = TypeAdapter(Identifier).validate_python(task_id, strict=True)
        now = TypeAdapter(Epoch).validate_python(now, strict=True)
        task_row = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if task_row is None:
            raise ControlConflict("unknown task")
        bundle = self._load_bundle(task_row)
        state_row = connection.execute(
            "SELECT * FROM task_states WHERE task_id=?", (task_id,)
        ).fetchone()
        run_row = connection.execute(
            "SELECT * FROM run_states WHERE run_id=?", (bundle.task.run_id,)
        ).fetchone()
        state = self._state(state_row, TaskLifecycle)
        run = self._state(run_row, RunLifecycle)
        if state.status in ("CREATED", "ACTIVE") and (
            now < state.updated_at or now < bundle.task.created_at
        ):
            raise LifecycleDenied("trusted clock moved before task state")
        if state.status in ("CREATED", "ACTIVE") and now >= bundle.task.expires_at:
            state = transition_task(
                state,
                "EXPIRED",
                now=now,
                created_at=bundle.task.created_at,
                expires_at=bundle.task.expires_at,
                run_active=run.active,
            )
            connection.execute(
                "UPDATE task_states SET payload=?,payload_digest=? WHERE task_id=?",
                (canonical_bytes(state), digest(state), task_id),
            )
        return bundle, run, state

    def transition(
        self, command: TaskTransition, *, actor: Identifier, now: Epoch
    ) -> TaskLifecycle:
        command = parse_wire(TaskTransition, canonical_bytes(command))
        actor = TypeAdapter(Identifier).validate_python(actor, strict=True)
        now = TypeAdapter(Epoch).validate_python(now, strict=True)
        request_hash = digest({"command": command.model_dump(mode="json"), "actor": actor})
        with self.transaction() as connection:
            row = connection.execute(
                "SELECT * FROM tasks WHERE task_id=?", (command.task_id,)
            ).fetchone()
            if row is None:
                raise ControlConflict("unknown task")
            replay = self._command_result(
                connection, command.command_id, request_hash, TaskLifecycle
            )
            if replay is not None:
                if replay.task_id != command.task_id or replay.run_id != row["run_id"]:
                    raise ControlCorrupt("lifecycle command target mismatch")
                return replay
            bundle = self._load_bundle(row)
            task_row = connection.execute(
                "SELECT * FROM task_states WHERE task_id=?", (command.task_id,)
            ).fetchone()
            run_row = connection.execute(
                "SELECT * FROM run_states WHERE run_id=?", (row["run_id"],)
            ).fetchone()
            current = self._state(task_row, TaskLifecycle)
            run = self._state(run_row, RunLifecycle)
            if (
                current.revision != command.expected_revision
                or current.revocation_epoch != command.expected_epoch
            ):
                raise ControlConflict("stale task lifecycle revision or epoch")
            updated = transition_task(
                current,
                command.target,
                now=now,
                created_at=bundle.task.created_at,
                expires_at=bundle.task.expires_at,
                run_active=run.active,
            )
            connection.execute(
                "UPDATE task_states SET payload=?,payload_digest=? WHERE task_id=?",
                (canonical_bytes(updated), digest(updated), updated.task_id),
            )
            self._record_command(connection, command.command_id, run.run_id, request_hash, updated)
        return updated

    def stop_run(self, command: RunStop, *, actor: Identifier, now: Epoch) -> RunLifecycle:
        command = parse_wire(RunStop, canonical_bytes(command))
        actor = TypeAdapter(Identifier).validate_python(actor, strict=True)
        now = TypeAdapter(Epoch).validate_python(now, strict=True)
        request_hash = digest({"command": command.model_dump(mode="json"), "actor": actor})
        with self.transaction() as connection:
            replay = self._command_result(
                connection, command.command_id, request_hash, RunLifecycle
            )
            if replay is not None:
                if replay.run_id != command.run_id:
                    raise ControlCorrupt("run-stop command target mismatch")
                return replay
            row = connection.execute(
                "SELECT * FROM run_states WHERE run_id=?", (command.run_id,)
            ).fetchone()
            if row is None:
                raise ControlConflict("unknown run")
            current = self._state(row, RunLifecycle)
            if (
                not current.active
                or current.revision != command.expected_revision
                or current.run_epoch != command.expected_epoch
                or now < current.updated_at
            ):
                raise ControlConflict("run stop is stale or run already stopped")
            updated = RunLifecycle(
                run_id=current.run_id,
                active=False,
                revision=current.revision + 1,
                run_epoch=current.run_epoch + 1,
                updated_at=now,
            )
            connection.execute(
                "UPDATE run_states SET payload=?,payload_digest=? WHERE run_id=?",
                (canonical_bytes(updated), digest(updated), updated.run_id),
            )
            task_rows = connection.execute(
                "SELECT tasks.*,task_states.payload AS state_payload,"
                "task_states.payload_digest AS state_digest FROM tasks "
                "JOIN task_states ON task_states.task_id=tasks.task_id WHERE tasks.run_id=?",
                (command.run_id,),
            ).fetchall()
            for task_row in task_rows:
                state = parse_wire(TaskLifecycle, task_row["state_payload"])
                if (
                    digest(state) != task_row["state_digest"]
                    or state.task_id != task_row["task_id"]
                ):
                    raise ControlCorrupt("task state mismatch during run stop")
                if state.status in ("CREATED", "ACTIVE"):
                    bundle = self._load_bundle(task_row)
                    revoked = transition_task(
                        state,
                        "REVOKED",
                        now=now,
                        created_at=bundle.task.created_at,
                        expires_at=bundle.task.expires_at,
                        run_active=False,
                    )
                    connection.execute(
                        "UPDATE task_states SET payload=?,payload_digest=? WHERE task_id=?",
                        (canonical_bytes(revoked), digest(revoked), revoked.task_id),
                    )
            self._record_command(
                connection, command.command_id, command.run_id, request_hash, updated
            )
        return updated

    def context(self, run_id: Identifier) -> tuple[RunRecord, ScheduledTask]:
        with self.transaction() as connection:
            run, assignment, _ = self.current_run_in(connection, run_id)
            return run, assignment

    def observe_run_in(
        self, connection: sqlite3.Connection, run_id: Identifier
    ) -> tuple[RunRecord, ScheduledTask, RunLifecycle]:
        """Read verified registered evidence, including stopped runs; grant no authority."""
        if not connection.in_transaction:
            raise ValueError("current run requires a control transaction")
        run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
        run_row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        assignment_row = connection.execute(
            "SELECT * FROM assignments WHERE run_id=?", (run_id,)
        ).fetchone()
        state_row = connection.execute(
            "SELECT * FROM run_states WHERE run_id=?", (run_id,)
        ).fetchone()
        if run_row is None or assignment_row is None:
            raise ControlConflict("run or assignment is not registered")
        state = self._state(state_row, RunLifecycle)
        if state.run_id != run_id:
            raise ControlCorrupt("run lifecycle association mismatch")
        try:
            run = parse_wire(RunRecord, run_row["snapshot"])
            assignment = parse_wire(ScheduledTask, assignment_row["snapshot"])
            if (
                digest(run) != run_row["snapshot_digest"]
                or digest(assignment) != assignment_row["snapshot_digest"]
                or run.run_id != run_id
                or assignment.run_id != run_id
                or assignment.assignment_id != assignment_row["assignment_id"]
            ):
                raise ControlCorrupt("run or assignment evidence mismatch")
            return run, assignment, state
        except ValueError as exc:
            raise ControlCorrupt("stored run or assignment is invalid") from exc

    def current_run_in(
        self, connection: sqlite3.Connection, run_id: Identifier
    ) -> tuple[RunRecord, ScheduledTask, RunLifecycle]:
        run, assignment, state = self.observe_run_in(connection, run_id)
        if not state.active:
            raise ControlConflict("run is stopped")
        return run, assignment, state

    def task_for_assignment_in(
        self, connection: sqlite3.Connection, assignment: ScheduledTask
    ) -> CompiledTask:
        """Read the one durable task associated with a verified run assignment."""
        if not connection.in_transaction:
            raise ValueError("assignment task requires a control transaction")
        assignment = parse_wire(ScheduledTask, canonical_bytes(assignment))
        row = connection.execute(
            "SELECT * FROM tasks WHERE assignment_id=?", (assignment.assignment_id,)
        ).fetchone()
        if row is None:
            raise ControlConflict("assignment has no compiled task")
        bundle = self._load_bundle(row)
        if (
            bundle.provenance.assignment != assignment
            or bundle.task.run_id != assignment.run_id
            or bundle.task.configuration != bundle.provenance.run.configuration
        ):
            raise ControlCorrupt("compiled task disagrees with run assignment")
        return bundle

    def retry(
        self,
        run: RunRecord,
        assignment: ScheduledTask,
        command_id: Identifier,
        request: TrustedTaskInput,
        creator: str,
        principal_catalog_hash: str,
        workflow_catalog_hash: str,
    ) -> CompiledTask | None:
        command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
        expected = command_fingerprint(
            request, run, assignment, creator, principal_catalog_hash, workflow_catalog_hash
        )
        with self.connect() as connection:
            state_row = connection.execute(
                "SELECT * FROM run_states WHERE run_id=?", (run.run_id,)
            ).fetchone()
            row = connection.execute(
                "SELECT * FROM tasks WHERE run_id=? AND command_id=?", (run.run_id, command_id)
            ).fetchone()
        if not self._state(state_row, RunLifecycle).active:
            raise ControlConflict("run is stopped")
        if row is None:
            return None
        if row["command_digest"] != expected:
            raise ControlConflict("command ID reused with different trusted input")
        return self._load_bundle(row)

    def create(self, command_id: Identifier, bundle: CompiledTask) -> CompiledTask:
        command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
        bundle = parse_wire(CompiledTask, canonical_bytes(bundle))
        provenance = bundle.provenance
        run = provenance.run
        assignment = provenance.assignment
        command_digest = command_fingerprint(
            provenance.request,
            run,
            assignment,
            provenance.authenticated_creator,
            provenance.principal_catalog_hash,
            provenance.workflow_catalog_hash,
        )
        payload = canonical_bytes(bundle)
        try:
            with self.transaction() as connection:
                run_row = connection.execute(
                    "SELECT snapshot,snapshot_digest FROM runs WHERE run_id=?", (run.run_id,)
                ).fetchone()
                assignment_row = connection.execute(
                    "SELECT snapshot,snapshot_digest FROM assignments WHERE assignment_id=?",
                    (assignment.assignment_id,),
                ).fetchone()
                if run_row is None or assignment_row is None:
                    raise ControlConflict("run or assignment is not registered")
                state_row = connection.execute(
                    "SELECT * FROM run_states WHERE run_id=?", (run.run_id,)
                ).fetchone()
                if not self._state(state_row, RunLifecycle).active:
                    raise ControlConflict("run is stopped")
                if (
                    run_row["snapshot"] != canonical_bytes(run)
                    or run_row["snapshot_digest"] != digest(run)
                    or assignment_row["snapshot"] != canonical_bytes(assignment)
                    or assignment_row["snapshot_digest"] != digest(assignment)
                ):
                    raise ControlConflict("run or assignment snapshot changed")
                existing = connection.execute(
                    "SELECT * FROM tasks WHERE run_id=? AND command_id=?",
                    (run.run_id, command_id),
                ).fetchone()
                if existing is not None:
                    if existing["command_digest"] != command_digest:
                        raise ControlConflict("command ID reused with different trusted input")
                    return self._load_bundle(existing)
                connection.execute(
                    "INSERT INTO tasks VALUES(?,?,?,?,?,?,?)",
                    (
                        bundle.task.task_id,
                        run.run_id,
                        assignment.assignment_id,
                        command_id,
                        command_digest,
                        payload,
                        digest(bundle),
                    ),
                )
                state = TaskLifecycle(
                    task_id=bundle.task.task_id,
                    run_id=run.run_id,
                    status="CREATED",
                    revision=0,
                    revocation_epoch=bundle.task.revocation_epoch,
                    updated_at=bundle.task.created_at,
                )
                connection.execute(
                    "INSERT INTO task_states VALUES(?,?,?,?)",
                    (state.task_id, state.run_id, canonical_bytes(state), digest(state)),
                )
        except sqlite3.IntegrityError as exc:
            raise ControlConflict("task ID or assignment already has authority") from exc
        return bundle

    def load(self, task_id: Identifier) -> CompiledTask:
        task_id = TypeAdapter(Identifier).validate_python(task_id, strict=True)
        with self.connect() as connection:
            row = connection.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        if row is None:
            raise ControlConflict("unknown task")
        return self._load_bundle(row)
