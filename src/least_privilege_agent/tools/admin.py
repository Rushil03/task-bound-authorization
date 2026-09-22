"""Quiesce, reconcile, archive and clone an explicitly named synthetic run."""

import json
import time
from typing import Literal

from pydantic import field_validator, model_validator

from least_privilege_agent.contracts.base import Digest, Identifier, StrictModel, VersionedModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire

from .database import Database, StateConflict
from .models import Fixture


class StopRequest(VersionedModel):
    fixture_hash: Digest


class ExpectedOperation(StrictModel):
    operation_id: Identifier
    bound_digest: Digest


class ResetRequest(StopRequest):
    new_run_id: Identifier
    admissions_stopped: Literal[True]
    operations: tuple[ExpectedOperation, ...]

    @field_validator("admissions_stopped", mode="before")
    @classmethod
    def explicit_attestation(cls, value):
        if value is not True:
            raise ValueError("controller must explicitly attest stopped admissions")
        return value

    @model_validator(mode="after")
    def unique_operations(self):
        if len({op.operation_id for op in self.operations}) != len(self.operations):
            raise ValueError("duplicate reset operation")
        return self


class ResetResult(VersionedModel):
    source_run_id: Identifier
    new_run_id: Identifier
    archive_digest: Digest


class Administration:
    def __init__(self, database: Database, *, clock=None):
        self.database = database
        self.clock = clock or (lambda: int(time.time()))

    def stop(self, run_id, request: StopRequest):
        request = parse_wire(StopRequest, canonical_bytes(request))
        with self.database.transaction() as connection:
            run = self.database.require_run(connection, run_id)
            if run["fixture_hash"] != request.fixture_hash or run["status"] == "ARCHIVED":
                raise StateConflict("run/fixture is not eligible for stop")
            connection.execute("UPDATE runs SET status='STOPPED' WHERE run_id=?", (run_id,))
            return {
                "schema_version": 1,
                "run_id": run_id,
                "status": "STOPPED",
                "fixture_hash": run["fixture_hash"],
            }

    def reset(self, run_id, request: ResetRequest, *, actor: str) -> ResetResult:
        request = parse_wire(ResetRequest, canonical_bytes(request))
        # Stable ordering makes retry attestations independent of manifest row order.
        proof = request.model_dump(mode="json")
        proof["operations"].sort(key=lambda op: op["operation_id"])
        with self.database.transaction() as connection:
            run = self.database.require_run(connection, run_id)
            prior = connection.execute(
                "SELECT * FROM archives WHERE run_id=?", (run_id,)
            ).fetchone()
            if prior is not None:
                archive = json.loads(prior["snapshot"])
                if archive["reset_request"] != proof:
                    raise StateConflict("reset binding conflicts with archived run")
                return ResetResult(
                    source_run_id=run_id,
                    new_run_id=request.new_run_id,
                    archive_digest=prior["digest"],
                )
            if run["status"] != "STOPPED" or run["fixture_hash"] != request.fixture_hash:
                raise StateConflict("reset requires a stopped matching run")
            if connection.execute(
                "SELECT 1 FROM attempts a LEFT JOIN operations o "
                "ON a.run_id=o.run_id AND a.operation_id=o.operation_id "
                "WHERE a.run_id=? AND o.operation_id IS NULL LIMIT 1",
                (run_id,),
            ).fetchone():
                raise StateConflict("unresolved execution attempt prevents reset")
            rows = connection.execute(
                "SELECT operation_id,binding,intent,receipt FROM operations "
                "WHERE run_id=? ORDER BY operation_id",
                (run_id,),
            ).fetchall()
            actual = {r["operation_id"]: r["binding"] for r in rows}
            expected = {op.operation_id: op.bound_digest for op in request.operations}
            if actual != expected:
                raise StateConflict("operation manifest is incomplete, conflicting, or unresolved")
            if (
                request.new_run_id == run_id
                or connection.execute(
                    "SELECT run_id FROM runs WHERE run_id=?",
                    (request.new_run_id,),
                ).fetchone()
            ):
                raise StateConflict("reset destination must be a new run namespace")
            archive = {
                "schema_version": 1,
                "source_run_id": run_id,
                "actor": actor,
                "recorded_at": self.clock(),
                "reset_request": proof,
                "business_state": self.database.snapshot_in(connection, run_id),
                "attempts": [
                    json.loads(row[0])
                    for row in connection.execute(
                        "SELECT intent FROM attempts WHERE run_id=? ORDER BY operation_id",
                        (run_id,),
                    )
                ],
                "operations": [
                    {"intent": json.loads(row["intent"]), "receipt": json.loads(row["receipt"])}
                    for row in rows
                ],
            }
            archive_hash = digest(archive)
            connection.execute(
                "INSERT INTO archives VALUES(?,?,?)",
                (run_id, canonical_bytes(archive).decode(), archive_hash),
            )
            connection.execute("UPDATE runs SET status='ARCHIVED' WHERE run_id=?", (run_id,))
            fixture = Fixture.model_validate_json(run["fixture_json"], strict=True)
            self.database.seed_in(connection, request.new_run_id, fixture)
            return ResetResult(
                source_run_id=run_id, new_run_id=request.new_run_id, archive_digest=archive_hash
            )

    def archive(self, run_id):
        with self.database.connect() as connection:
            self.database.require_run(connection, run_id)
            row = connection.execute(
                "SELECT snapshot,digest FROM archives WHERE run_id=?", (run_id,)
            ).fetchone()
            if row is None:
                raise StateConflict("run has not been archived")
            archive = json.loads(row["snapshot"])
            if digest(archive) != row["digest"]:
                raise StateConflict("archive digest mismatch")
            return archive
