"""Gateway-owned immutable task/provenance records with atomic assignment binding."""

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.protocol import RunRecord, TrustedTaskInput
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.identity.compile import CompiledTask
from least_privilege_agent.identity.initiation import ScheduledTask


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

    def context(self, run_id: Identifier) -> tuple[RunRecord, ScheduledTask]:
        run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
        with self.connect() as connection:
            run_row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
            assignment_row = connection.execute(
                "SELECT * FROM assignments WHERE run_id=?", (run_id,)
            ).fetchone()
        if run_row is None or assignment_row is None:
            raise ControlConflict("run or assignment is not registered")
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
            return run, assignment
        except ValueError as exc:
            raise ControlCorrupt("stored run or assignment is invalid") from exc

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
            row = connection.execute(
                "SELECT * FROM tasks WHERE run_id=? AND command_id=?", (run.run_id, command_id)
            ).fetchone()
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
