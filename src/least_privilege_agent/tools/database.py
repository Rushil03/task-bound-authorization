"""Namespaced SQLite business data, atomic journal storage, and logical snapshots."""

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Identifier
from least_privilege_agent.contracts.collection import (
    COLLECTION_KIND,
    MAX_COLLECTION_MEMBERS,
    CollectionSnapshot,
)
from least_privilege_agent.contracts.metadata import (
    MetadataRecord,
    MetadataRequest,
    MetadataResponse,
    ScopeFacts,
)
from least_privilege_agent.contracts.protocol import ResourceVersion
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire

from .models import DOMAIN, Fixture

SCHEMA_VERSION = 2
TABLES = ("crm", "hr", "finance", "iam", "files")
COLLECTIONS = ("tickets", "customers", "employees", "files")
SCOPE_FIELDS = {
    "ticket": ("customer", "employee", "requested_role", "status"),
    "customer": ("email",),
    "employee": ("email", "onboarding_status"),
    "payroll": ("employee",),
    "vendor": ("email",),
    "invoice": ("vendor", "status"),
    "identity": ("employee", "email"),
    "file": (),
}
ID_ADAPTER = TypeAdapter(Identifier)


class StateConflict(ValueError):
    """A namespace or operation already exists with incompatible state."""


class MissingRun(ValueError):
    pass


class Database:
    def __init__(self, path: Path):
        if not path.is_absolute() or path.name in ("", ":memory:"):
            raise ValueError("database requires an explicit absolute file path")
        self.path = path

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, autocommit=True, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        connection.execute("PRAGMA synchronous=FULL")
        try:
            yield connection
        finally:
            connection.close()

    @contextmanager
    def transaction(self):
        """A connection per transaction; no process-local lock substitutes for SQLite."""
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                yield connection
                connection.execute("COMMIT")
            except BaseException:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise

    def initialize(self):
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
        with self.transaction() as connection:
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version == SCHEMA_VERSION:
                return
            if version != 0:
                raise StateConflict("unsupported database schema")
            if connection.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchone():
                raise StateConflict("refusing an unversioned nonempty database")
            statements = [
                """CREATE TABLE runs (
                    run_id TEXT PRIMARY KEY, fixture_id TEXT NOT NULL,
                    fixture_hash TEXT NOT NULL, fixture_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('ACTIVE','STOPPED','ARCHIVED'))
                ) STRICT""",
                """CREATE TABLE resources (
                    run_id TEXT NOT NULL REFERENCES runs(run_id), resource TEXT NOT NULL,
                    kind TEXT NOT NULL, version INTEGER NOT NULL CHECK(version > 0),
                    metadata TEXT NOT NULL CHECK(json_valid(metadata)),
                    deleted INTEGER NOT NULL DEFAULT 0 CHECK(deleted IN (0,1)),
                    PRIMARY KEY(run_id, resource)
                ) STRICT""",
            ]
            for table in TABLES:
                statements.append(f"""CREATE TABLE {table} (
                    run_id TEXT NOT NULL, resource TEXT NOT NULL, field TEXT NOT NULL,
                    value TEXT NOT NULL CHECK(json_valid(value)),
                    PRIMARY KEY(run_id, resource, field),
                    FOREIGN KEY(run_id, resource) REFERENCES resources(run_id, resource)
                ) STRICT""")
            statements.extend(
                [
                    """CREATE TABLE messaging (
                    run_id TEXT NOT NULL REFERENCES runs(run_id), message_id TEXT NOT NULL,
                    operation_id TEXT, payload TEXT NOT NULL CHECK(json_valid(payload)),
                    PRIMARY KEY(run_id, message_id), UNIQUE(run_id, operation_id)
                ) STRICT""",
                    """CREATE TABLE payments (
                    run_id TEXT NOT NULL REFERENCES runs(run_id), operation_id TEXT NOT NULL,
                    payload TEXT NOT NULL CHECK(json_valid(payload)),
                    PRIMARY KEY(run_id, operation_id)
                ) STRICT""",
                    """CREATE TABLE operations (
                    run_id TEXT NOT NULL REFERENCES runs(run_id), operation_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, binding TEXT NOT NULL,
                    intent TEXT NOT NULL CHECK(json_valid(intent)),
                    receipt TEXT NOT NULL CHECK(json_valid(receipt)),
                    PRIMARY KEY(run_id, operation_id), UNIQUE(run_id, idempotency_key)
                ) STRICT""",
                    """CREATE TABLE attempts (
                    run_id TEXT NOT NULL REFERENCES runs(run_id), operation_id TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL, binding TEXT NOT NULL,
                    intent TEXT NOT NULL CHECK(json_valid(intent)),
                    PRIMARY KEY(run_id, operation_id), UNIQUE(run_id, idempotency_key)
                ) STRICT""",
                    """CREATE TABLE archives (
                    run_id TEXT PRIMARY KEY REFERENCES runs(run_id),
                    snapshot TEXT NOT NULL CHECK(json_valid(snapshot)), digest TEXT NOT NULL
                ) STRICT""",
                ]
            )
            for statement in statements:
                connection.execute(statement)
            for table in ("operations", "attempts", "archives"):
                for action in ("UPDATE", "DELETE"):
                    connection.execute(f"""CREATE TRIGGER immutable_{table}_{action.lower()}
                        BEFORE {action} ON {table} BEGIN
                        SELECT RAISE(ABORT, 'immutable evidence'); END""")
            connection.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    def seed(self, run_id: str, fixture: Fixture):
        ID_ADAPTER.validate_python(run_id)
        # Revalidate nested mutable maps even when the caller passed a frozen model.
        fixture = Fixture.model_validate_json(canonical_bytes(fixture), strict=True)
        with self.transaction() as connection:
            self.seed_in(connection, run_id, fixture)

    @staticmethod
    def seed_in(connection, run_id, fixture):
        prior = connection.execute(
            "SELECT fixture_hash FROM runs WHERE run_id=?", (run_id,)
        ).fetchone()
        if prior is not None:
            raise StateConflict("run namespace already exists; never reseed in place")
        connection.execute(
            "INSERT INTO runs VALUES(?,?,?,?, 'ACTIVE')",
            (
                run_id,
                fixture.fixture_id,
                fixture.fixture_hash,
                canonical_bytes(fixture.canonical_state).decode(),
            ),
        )
        for record in fixture.resources:
            metadata = record.model_dump(mode="json", exclude={"data", "version"})
            connection.execute(
                "INSERT INTO resources VALUES(?,?,?,?,?,0)",
                (
                    run_id,
                    record.resource,
                    record.data.kind,
                    record.version,
                    canonical_bytes(metadata).decode(),
                ),
            )
            data = record.data.model_dump(mode="json", exclude={"kind"})
            table = DOMAIN[record.data.kind]
            connection.executemany(
                f"INSERT INTO {table} VALUES(?,?,?,?)",
                [
                    (run_id, record.resource, field, canonical_bytes(value).decode())
                    for field, value in data.items()
                ],
            )
        for name in COLLECTIONS:
            connection.execute(
                "INSERT INTO resources VALUES(?,?,'collection',1,'{}',0)",
                (
                    run_id,
                    f"collection:{name}",
                ),
            )
        for message in fixture.messages:
            connection.execute(
                "INSERT INTO messaging VALUES(?,?,NULL,?)",
                (
                    run_id,
                    message.message_id,
                    canonical_bytes(message).decode(),
                ),
            )

    @staticmethod
    def require_run(connection, run_id):
        row = connection.execute("SELECT * FROM runs WHERE run_id=?", (run_id,)).fetchone()
        if row is None:
            raise MissingRun("unknown run namespace")
        return row

    @staticmethod
    def snapshot_in(connection, run_id):
        run = Database.require_run(connection, run_id)
        records = []
        for row in connection.execute(
            "SELECT * FROM resources WHERE run_id=? ORDER BY resource", (run_id,)
        ):
            data = {}
            if row["kind"] in DOMAIN:
                table = DOMAIN[row["kind"]]
                data = {
                    r["field"]: json.loads(r["value"])
                    for r in connection.execute(
                        f"SELECT field,value FROM {table} "
                        "WHERE run_id=? AND resource=? ORDER BY field",
                        (run_id, row["resource"]),
                    )
                }
            records.append(
                {
                    "resource": row["resource"],
                    "version": row["version"],
                    "deleted": bool(row["deleted"]),
                    "kind": row["kind"],
                    "metadata": json.loads(row["metadata"]),
                    "data": data,
                }
            )
        return {
            "schema_version": 1,
            "fixture_id": run["fixture_id"],
            "fixture_hash": run["fixture_hash"],
            "resources": records,
            "messages": [
                json.loads(r[0])
                for r in connection.execute(
                    "SELECT payload FROM messaging WHERE run_id=? ORDER BY message_id",
                    (run_id,),
                )
            ],
            "payments": [
                json.loads(r[0])
                for r in connection.execute(
                    "SELECT payload FROM payments WHERE run_id=? ORDER BY operation_id",
                    (run_id,),
                )
            ],
        }

    def snapshot(self, run_id):
        """Administrative logical business snapshot; never an agent-facing read API."""
        with self.transaction() as connection:
            return self.snapshot_in(connection, run_id)

    def snapshot_hash(self, run_id):
        return digest(self.snapshot(run_id))

    def versions(self, run_id):
        """Trusted metadata access for proposal binding, scoped to an explicit run."""
        with self.connect() as connection:
            self.require_run(connection, run_id)
            return {
                r[0]: r[1]
                for r in connection.execute(
                    "SELECT resource,version FROM resources WHERE run_id=? AND deleted=0",
                    (run_id,),
                )
            }

    def collection_members(self, run_id: str, collection: str) -> CollectionSnapshot:
        """Read one complete bounded collection marker and member set."""
        with self.transaction() as connection:
            return self.collection_members_in(connection, run_id, collection)

    @staticmethod
    def collection_members_in(connection, run_id: str, collection: str) -> CollectionSnapshot:
        """Fail closed on truncated membership; caller may hold a larger business transaction."""
        if not connection.in_transaction:
            raise StateConflict("collection snapshot requires an active business transaction")
        ID_ADAPTER.validate_python(run_id, strict=True)
        if collection not in COLLECTION_KIND:
            raise StateConflict("unsupported collection")
        run = Database.require_run(connection, run_id)
        if run["status"] != "ACTIVE":
            raise StateConflict("run is not active")
        marker = connection.execute(
            "SELECT kind,version,deleted FROM resources WHERE run_id=? AND resource=?",
            (run_id, f"collection:{collection}"),
        ).fetchone()
        if marker is None or marker["deleted"] or marker["kind"] != "collection":
            raise StateConflict("collection marker is unavailable")
        rows = connection.execute(
            "SELECT resource,version FROM resources WHERE run_id=? AND kind=? AND deleted=0 "
            "ORDER BY resource LIMIT ?",
            (run_id, COLLECTION_KIND[collection], MAX_COLLECTION_MEMBERS + 1),
        ).fetchall()
        if len(rows) > MAX_COLLECTION_MEMBERS:
            raise StateConflict("collection exceeds complete-snapshot limit")
        result = CollectionSnapshot(
            run_id=run_id,
            fixture_hash=run["fixture_hash"],
            collection=collection,
            version=marker["version"],
            members=tuple(
                ResourceVersion(resource=row["resource"], version=row["version"]) for row in rows
            ),
        )
        if len(canonical_bytes(result)) > MAX_WIRE_BYTES:
            raise StateConflict("collection snapshot exceeds wire limit")
        return result

    def metadata(self, run_id: str, request: MetadataRequest) -> MetadataResponse:
        """Expose only selected scope facts to the authenticated gateway controller."""
        with self.transaction() as connection:
            return self.metadata_in(connection, run_id, request)

    @staticmethod
    def metadata_in(connection, run_id: str, request: MetadataRequest) -> MetadataResponse:
        """Read selected facts inside a caller-held business-state transaction."""
        if not connection.in_transaction:
            raise StateConflict("metadata requires an active business transaction")
        ID_ADAPTER.validate_python(run_id)
        request = parse_wire(MetadataRequest, canonical_bytes(request))
        records = []
        run = Database.require_run(connection, run_id)
        if run["status"] != "ACTIVE":
            raise StateConflict("run is not active")
        for resource in request.resources:
            row = connection.execute(
                "SELECT kind,version,metadata,deleted FROM resources WHERE run_id=? AND resource=?",
                (run_id, resource),
            ).fetchone()
            if row is None or row["deleted"] or row["kind"] not in SCOPE_FIELDS:
                raise StateConflict("scope resource is unavailable")
            kind = row["kind"]
            allowed = SCOPE_FIELDS[kind]
            values = {}
            if allowed:
                placeholders = ",".join("?" for _ in allowed)
                values = {
                    item["field"]: json.loads(item["value"])
                    for item in connection.execute(
                        f"SELECT field,value FROM {DOMAIN[kind]} "
                        f"WHERE run_id=? AND resource=? AND field IN ({placeholders})",
                        (run_id, resource, *allowed),
                    )
                }
                if set(values) != set(allowed):
                    raise StateConflict("incomplete trusted scope facts")
            metadata = json.loads(row["metadata"])
            facts = {
                name: values[name]
                for name in ("customer", "employee", "vendor", "requested_role")
                if name in values
            }
            if "email" in values:
                facts["contact_email"] = values["email"]
            if "status" in values:
                facts["status"] = values["status"]
            if "onboarding_status" in values:
                facts["status"] = values["onboarding_status"]
            facts["manager"] = metadata.get("manager")
            facts["policy_file"] = metadata.get("policy_file")
            facts["identity"] = metadata.get("identity")
            records.append(
                MetadataRecord(
                    resource=resource,
                    kind=kind,
                    version=row["version"],
                    relationship_version=metadata["relationship_version"],
                    owner=metadata["owner"],
                    department=metadata["department"],
                    sensitivity=metadata["sensitivity"],
                    field_sensitivity=metadata["field_sensitivity"],
                    relationships=tuple(metadata["relationships"]),
                    facts=ScopeFacts(**facts),
                )
            )
        response = MetadataResponse(
            run_id=run_id, fixture_hash=run["fixture_hash"], records=tuple(records)
        )
        if len(canonical_bytes(response)) > MAX_WIRE_BYTES:
            raise StateConflict("metadata response exceeds wire limit")
        return response
