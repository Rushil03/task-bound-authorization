"""Tool-side atomic execution and terminal sealing; transport authentication is separate."""

import time
from uuid import uuid4

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES
from least_privilege_agent.contracts.protocol import EffectRecord, OperationIntent, Receipt
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire

from .actions import ActionExecutor, BusinessFailure
from .cursors import Cursors
from .database import Database, StateConflict


class OutcomeUnknown(RuntimeError):
    """A durable attempt may have accessed data but has no terminal evidence."""


class Engine:
    def __init__(self, database: Database, *, cursor_key: bytes, clock=None):
        self.database = database
        self.cursors = Cursors(cursor_key)
        self.clock = clock or (lambda: int(time.time()))

    @staticmethod
    def _key(proposal):
        # The public retry key is scoped to the authenticated principal within the run.
        return digest(
            {
                "user_id": proposal.authority.user_id,
                "agent_id": proposal.authority.agent_id,
                "idempotency_key": proposal.idempotency_key,
            }
        )

    @staticmethod
    def _existing(connection, proposal):
        row = connection.execute(
            "SELECT * FROM operations WHERE run_id=? AND (operation_id=? OR idempotency_key=?)",
            (proposal.authority.run_id, proposal.operation_id, Engine._key(proposal)),
        ).fetchone()
        if row is None:
            return None
        if (
            row["operation_id"] != proposal.operation_id
            or row["idempotency_key"] != Engine._key(proposal)
            or row["binding"] != proposal.bound_digest
        ):
            raise StateConflict("operation ID, key, or binding conflict")
        return Receipt.model_validate_json(row["receipt"], strict=True)

    @staticmethod
    def _unresolved(connection, proposal):
        row = connection.execute(
            "SELECT * FROM attempts WHERE run_id=? AND (operation_id=? OR idempotency_key=?)",
            (proposal.authority.run_id, proposal.operation_id, Engine._key(proposal)),
        ).fetchone()
        if row is not None:
            if (
                row["operation_id"] != proposal.operation_id
                or row["idempotency_key"] != Engine._key(proposal)
                or row["binding"] != proposal.bound_digest
            ):
                raise StateConflict("operation ID, key, or binding conflict")
            raise OutcomeUnknown("attempt has no terminal evidence")

    def _reserve(self, intent):
        # Commit before protected access: rolling back a read cannot undo that access.
        proposal = intent.proposal
        with self.database.transaction() as connection:
            run = self.database.require_run(connection, proposal.authority.run_id)
            previous = self._existing(connection, proposal)
            if previous is not None:
                return previous
            self._unresolved(connection, proposal)
            if run["status"] == "ARCHIVED":
                raise StateConflict("archived run cannot accept new operations")
            connection.execute(
                "INSERT INTO attempts VALUES(?,?,?,?,?)",
                (
                    proposal.authority.run_id,
                    proposal.operation_id,
                    self._key(proposal),
                    proposal.bound_digest,
                    canonical_bytes(intent).decode(),
                ),
            )
        return None

    def _receipt(self, intent, *, reason, result=None, effects=(), committed=False):
        return Receipt(
            receipt_id=str(uuid4()),
            run_id=intent.proposal.authority.run_id,
            operation_id=intent.proposal.operation_id,
            bound_digest=intent.proposal.bound_digest,
            outcome="COMMITTED" if committed else "FAILED_NO_EFFECT",
            reason=reason,
            recorded_at=self.clock(),
            effects=effects,
            result=result.model_dump(mode="json") if committed and result is not None else None,
            result_bytes=len(canonical_bytes(result)) if committed else 0,
        )

    @staticmethod
    def _persist(connection, intent, receipt):
        proposal = intent.proposal
        connection.execute(
            "INSERT INTO operations VALUES(?,?,?,?,?,?)",
            (
                proposal.authority.run_id,
                proposal.operation_id,
                Engine._key(proposal),
                proposal.bound_digest,
                canonical_bytes(intent).decode(),
                canonical_bytes(receipt).decode(),
            ),
        )

    def execute(self, intent: OperationIntent) -> Receipt:
        # Validate nested objects again and own an immutable serialized input snapshot.
        intent = parse_wire(OperationIntent, canonical_bytes(intent))
        proposal = intent.proposal
        previous = self._reserve(intent)
        if previous is not None:
            return previous
        with self.database.transaction() as connection:
            run = self.database.require_run(connection, proposal.authority.run_id)
            if run["status"] == "ARCHIVED":
                raise StateConflict("archived run cannot accept new operations")
            connection.execute("SAVEPOINT business")
            executor = ActionExecutor(connection, intent, self.cursors, self.clock)
            try:
                if run["status"] != "ACTIVE":
                    raise BusinessFailure("run_not_active")
                if self.clock() < intent.admitted_at:
                    raise BusinessFailure("admission_in_future")
                if self.clock() >= intent.execution_deadline:
                    raise BusinessFailure("deadline_expired")
                for precondition in proposal.preconditions:
                    current = connection.execute(
                        "SELECT version,deleted FROM resources WHERE run_id=? AND resource=?",
                        (proposal.authority.run_id, precondition.resource),
                    ).fetchone()
                    if (
                        current is None
                        or current["deleted"]
                        or current["version"] != precondition.version
                    ):
                        raise BusinessFailure("version_mismatch")
                # Retain business-read evidence even if later writes must roll back.
                possible_reads = tuple(
                    EffectRecord(kind="READ", resource=s.resource, fields=s.read_fields)
                    for s in proposal.constraints.resources
                    if s.read_fields and not s.resource.startswith("collection:")
                )
                read_bound = self._receipt(
                    intent, reason="x" * 128, effects=possible_reads, committed=True
                ).model_copy(update={"recorded_at": 2**63 - 1})
                if len(canonical_bytes(read_bound)) > MAX_WIRE_BYTES:
                    raise BusinessFailure("receipt_limit")
                result, effects = executor.execute()
                # A long local operation must not commit after its frozen deadline.
                if self.clock() >= intent.execution_deadline:
                    raise BusinessFailure("deadline_expired")
                receipt = self._receipt(
                    intent, reason="executed", result=result, effects=effects, committed=True
                )
                if len(canonical_bytes(receipt)) > MAX_WIRE_BYTES:
                    raise BusinessFailure("receipt_limit")
            except BusinessFailure as failure:
                connection.execute("ROLLBACK TO business")
                receipt = self._receipt(
                    intent,
                    reason=failure.reason,
                    effects=executor.read_effects,
                    committed=bool(executor.read_effects),
                )
            connection.execute("RELEASE business")
            self._persist(connection, intent, receipt)
            return receipt

    def seal(self, intent: OperationIntent) -> Receipt:
        """Caller must authenticate as gateway; missing receipts alone prove nothing."""
        intent = parse_wire(OperationIntent, canonical_bytes(intent))
        with self.database.transaction() as connection:
            run = self.database.require_run(connection, intent.proposal.authority.run_id)
            previous = self._existing(connection, intent.proposal)
            if previous is not None:
                return previous
            self._unresolved(connection, intent.proposal)
            if run["status"] == "ARCHIVED":
                raise StateConflict("archived run cannot accept new operations")
            receipt = self._receipt(intent, reason="sealed_before_execution")
            self._persist(connection, intent, receipt)
            return receipt

    def receipt(self, run_id, operation_id) -> Receipt | None:
        """None means UNKNOWN, including work not yet delivered; it is never no-effect proof."""
        with self.database.connect() as connection:
            self.database.require_run(connection, run_id)
            row = connection.execute(
                "SELECT receipt FROM operations WHERE run_id=? AND operation_id=?",
                (run_id, operation_id),
            ).fetchone()
            return None if row is None else Receipt.model_validate_json(row[0], strict=True)
