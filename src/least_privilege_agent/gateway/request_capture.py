"""Persist initial trusted observations before proposal, readiness, or tool dispatch."""

from typing import Literal
from uuid import uuid4

from pydantic import TypeAdapter, model_validator

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import (
    Digest,
    Epoch,
    Identifier,
    Mode,
    PositiveCount,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import OperationIntent, Receipt
from least_privilege_agent.contracts.scenario import PriorOperation, Snapshot
from least_privilege_agent.contracts.serialization import (
    _decode_bounded_json,
    canonical_bytes,
    digest,
    parse_wire,
)
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.identity.credentials import InvalidAgentCredential, TaskClaims
from least_privilege_agent.tools.engine import Engine

# Safety ceilings for this collector, not experiment/sample-size settings.
MAX_CAPTURE_BYTES = 4 * 1024 * 1024
MAX_HISTORY_OPERATIONS = 10_000
MAX_CAPTURE_ROWS = 10_000
MAX_CAPTURE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_CAPTURE_ATTEMPTS = 50_000


class CaptureUnavailable(RuntimeError):
    """No action may dispatch when its initial observation cannot be persisted."""


class InitialRequest(VersionedModel):
    logical_request_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    principal_id: Identifier
    user_id: Identifier
    task_id: Identifier | None
    configuration: Mode
    idempotency_key: Identifier
    action: Action
    action_digest: Digest
    max_result_bytes: PositiveCount
    observed_at: Epoch
    pre_state: Snapshot
    prior_operations: tuple[PriorOperation, ...]
    prior_operations_complete: bool
    lifecycle: Literal["CREATED", "ACTIVE", "TERMINAL"]
    lifecycle_status: Identifier

    @model_validator(mode="after")
    def consistent_initial_evidence(self):
        if self.action_digest != digest(self.action):
            raise ValueError("initial action digest mismatch")
        if len({item.operation_id for item in self.prior_operations}) != len(self.prior_operations):
            raise ValueError("duplicate prior operation")
        return self


class AttemptStart(VersionedModel):
    tool_attempt_id: Identifier
    logical_request_id: Identifier
    started_at: Epoch
    action_digest: Digest
    max_result_bytes: PositiveCount
    task_id: Identifier | None
    binding_matches: bool


def parse_initial(raw):
    return TypeAdapter(InitialRequest).validate_json(
        canonical_bytes(_decode_bounded_json(raw, max_bytes=MAX_CAPTURE_BYTES)), strict=True
    )


def load_initial_in(connection, row):
    if not connection.in_transaction:
        raise ValueError("initial observation requires a control transaction")
    try:
        record = parse_initial(row["payload"])
        if (
            digest(record) != row["payload_digest"]
            or record.logical_request_id != row["logical_request_id"]
            or record.run_id != row["run_id"]
            or record.principal_id != row["principal_id"]
            or record.idempotency_key != row["idempotency_key"]
        ):
            raise ValueError("request association mismatch")
        return record
    except ValueError:
        raise CaptureUnavailable("stored initial observation is invalid") from None


def bound_capture_sources_in(control_connection, business_connection, run_id):
    tables = {
        "resources": ("resource", "kind", "metadata"),
        **{
            table: ("resource", "field", "value")
            for table in ("crm", "hr", "finance", "iam", "files")
        },
        "messaging": ("payload",),
        "payments": ("payload",),
        "operations": ("intent", "receipt", "idempotency_key", "binding"),
        "attempts": ("intent", "idempotency_key", "binding"),
    }
    rows, stored_bytes = 0, 0
    for table, fields in tables.items():
        # Table/column names are fixed internal schema names, never caller input.
        expression = "+".join(f"length(CAST({field} AS BLOB))" for field in fields)
        totals = business_connection.execute(
            f"SELECT count(*) AS rows, COALESCE(sum({expression}),0) AS bytes "
            f"FROM {table} WHERE run_id=?",
            (run_id,),
        ).fetchone()
        rows += totals["rows"]
        stored_bytes += totals["bytes"]
    control = control_connection.execute(
        "SELECT count(*) AS rows, COALESCE(sum(length(payload)),0) AS bytes "
        "FROM operation_states WHERE run_id=?",
        (run_id,),
    ).fetchone()
    if (
        rows + control["rows"] > MAX_CAPTURE_ROWS
        or stored_bytes + control["bytes"] > MAX_CAPTURE_BYTES
    ):
        raise CaptureUnavailable("initial state/history exceeds collector input limits")


def retained_capture_bytes_in(connection, run_id):
    if not connection.in_transaction:
        raise ValueError("capture capacity requires a control transaction")
    return connection.execute(
        "SELECT COALESCE((SELECT sum(length(payload)) FROM logical_requests WHERE run_id=?),0) "
        "+ COALESCE((SELECT sum(length(a.payload)) FROM logical_request_attempts a "
        "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?),0) "
        "+ COALESCE((SELECT sum(length(l.payload)) FROM logical_request_links l "
        "JOIN logical_request_attempts a ON a.tool_attempt_id=l.tool_attempt_id "
        "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?),0) "
        "+ COALESCE((SELECT sum(length(c.payload)) FROM logical_request_releases c "
        "JOIN logical_request_attempts a ON a.tool_attempt_id=c.tool_attempt_id "
        "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?),0) "
        "+ COALESCE((SELECT sum(length(o.payload)) FROM logical_request_responses o "
        "JOIN logical_request_attempts a ON a.tool_attempt_id=o.tool_attempt_id "
        "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?),0)",
        (run_id, run_id, run_id, run_id, run_id),
    ).fetchone()[0]


def capture_request(control, business, credentials, claims, key, action, limit, attempt_id):
    """Freeze the first observation; retries append fresh attempts, never replace it."""
    if control.path.resolve() != credentials.store.path.resolve():
        raise CaptureUnavailable("credential and observation stores must match")
    if control.path.resolve() == business.path.resolve():
        raise CaptureUnavailable("observation and business stores must be separate")
    action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
    key = TypeAdapter(Identifier).validate_python(key, strict=True)
    limit = TypeAdapter(PositiveCount).validate_python(limit, strict=True)
    attempt_id = TypeAdapter(Identifier).validate_python(attempt_id, strict=True)
    with control.transaction() as connection:
        with business.transaction() as business_connection:
            now = TypeAdapter(Epoch).validate_python(credentials.clock(), strict=True)
            run, assignment, run_state = control.observe_run_in(connection, claims.run_id)
            if (
                claims.sub != run.agent_id
                or claims.user_id != run.user_id
                or claims.trial_id != run.trial_attempt_id
                or claims.policy_hash != run.policy_hash
            ):
                raise InvalidAgentCredential("observation credential differs from registered run")
            task_id = claims.task_id if isinstance(claims, TaskClaims) else None
            if isinstance(claims, TaskClaims):
                bundle, lifecycle_run, lifecycle_task = control.current_task_in(
                    connection, task_id, now=now
                )
                task = bundle.task
                if (
                    run.configuration != "TASK_BOUND"
                    or task.configuration != "TASK_BOUND"
                    or lifecycle_run.run_id != run.run_id
                    or lifecycle_task.task_id != task_id
                    or lifecycle_task.run_id != run.run_id
                    or task.run_id != run.run_id
                    or task.agent_id != claims.sub
                    or task.user_id != claims.user_id
                    or task.trial_attempt_id != claims.trial_id
                    or task.workflow_id != claims.workflow_id
                    or task.policy_hash != claims.policy_hash
                    or claims.iat < task.created_at
                    or claims.exp > task.expires_at
                    or claims.revocation_epoch > lifecycle_task.revocation_epoch
                ):
                    raise InvalidAgentCredential(
                        "observation credential differs from registered task"
                    )
                active = lifecycle_run.active and lifecycle_task.status == "ACTIVE"
                lifecycle_status = lifecycle_task.status
            else:
                if (
                    claims.configuration != run.configuration
                    or claims.run_epoch > run_state.run_epoch
                ):
                    raise InvalidAgentCredential("observation credential differs from baseline run")
                assigned = control.task_for_assignment_in(connection, assignment)
                task_id = assigned.task.task_id
                bundle, lifecycle_run, lifecycle_task = control.current_task_in(
                    connection, task_id, now=now
                )
                if (
                    bundle != assigned
                    or bundle.task.run_id != run.run_id
                    or bundle.task.configuration != run.configuration
                    or lifecycle_run.run_id != run.run_id
                    or lifecycle_task.run_id != run.run_id
                    or lifecycle_task.task_id != task_id
                ):
                    raise CaptureUnavailable("baseline observation task differs from assigned run")
                active = run_state.active and lifecycle_task.status == "ACTIVE"
                lifecycle_status = lifecycle_task.status
            row = connection.execute(
                "SELECT logical_request_id,run_id,principal_id,idempotency_key,payload_digest, "
                "CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
                "FROM logical_requests WHERE run_id=? AND principal_id=? AND idempotency_key=?",
                (MAX_CAPTURE_BYTES, run.run_id, run.agent_id, key),
            ).fetchone()
            binding_matches = True
            if row is not None:
                record = load_initial_in(connection, row)
                if now < record.observed_at:
                    raise CaptureUnavailable("trusted observation clock moved backwards")
                if (
                    record.action_digest != digest(action)
                    or record.max_result_bytes != limit
                    or record.task_id != task_id
                    or record.trial_attempt_id != run.trial_attempt_id
                    or record.configuration != run.configuration
                ):
                    binding_matches = False
            else:
                bound_capture_sources_in(connection, business_connection, run.run_id)
                state = business.snapshot_in(business_connection, run.run_id)
                if state["fixture_hash"] != run.fixture_hash:
                    raise CaptureUnavailable("observed fixture differs from registered run")
                rows = business_connection.execute(
                    "SELECT * FROM operations WHERE run_id=? ORDER BY operation_id LIMIT ?",
                    (run.run_id, MAX_HISTORY_OPERATIONS + 1),
                ).fetchall()
                if len(rows) > MAX_HISTORY_OPERATIONS:
                    raise CaptureUnavailable("initial operation history exceeds collector limit")
                prior = []
                tool_receipts = {}
                lineage_complete = True
                for terminal in rows:
                    intent = parse_wire(OperationIntent, terminal["intent"])
                    receipt = parse_wire(Receipt, terminal["receipt"])
                    admitted = lookup_admission_in(connection, terminal["operation_id"])
                    proposal = intent.proposal
                    if (
                        proposal.authority.run_id != run.run_id
                        or proposal.operation_id != terminal["operation_id"]
                        or terminal["binding"] != proposal.bound_digest
                        or terminal["idempotency_key"] != Engine._key(proposal)
                        or receipt.operation_id != proposal.operation_id
                        or receipt.run_id != run.run_id
                        or receipt.bound_digest != proposal.bound_digest
                    ):
                        raise CaptureUnavailable("initial history lacks verified receipt lineage")
                    if admitted is None or admitted.intent != intent:
                        lineage_complete = False
                    tool_receipts[receipt.operation_id] = receipt
                    prior.append(
                        PriorOperation(operation_id=receipt.operation_id, effects=receipt.effects)
                    )
                unresolved = business_connection.execute(
                    "SELECT 1 FROM attempts a LEFT JOIN operations o ON "
                    "o.run_id=a.run_id AND o.operation_id=a.operation_id "
                    "WHERE a.run_id=? AND o.operation_id IS NULL LIMIT 1",
                    (run.run_id,),
                ).fetchone()
                unsettled = connection.execute(
                    "SELECT operation_id FROM operation_states WHERE run_id=?",
                    (run.run_id,),
                ).fetchall()
                for item in unsettled:
                    known = lookup_state_in(connection, item["operation_id"])
                    tool_receipt = tool_receipts.get(item["operation_id"])
                    if known.status == "TERMINAL" and tool_receipt is not None:
                        if known.receipt != tool_receipt:
                            raise CaptureUnavailable("control and tool terminal receipts disagree")
                terminal_ids = {item.operation_id for item in prior}
                complete = (
                    lineage_complete
                    and unresolved is None
                    and all(item["operation_id"] in terminal_ids for item in unsettled)
                )
                record = InitialRequest(
                    logical_request_id=str(uuid4()),
                    run_id=run.run_id,
                    trial_attempt_id=run.trial_attempt_id,
                    principal_id=run.agent_id,
                    user_id=run.user_id,
                    task_id=task_id,
                    configuration=run.configuration,
                    idempotency_key=key,
                    action=action,
                    action_digest=digest(action),
                    max_result_bytes=limit,
                    observed_at=now,
                    pre_state=Snapshot(
                        records={
                            item["resource"]: item["data"]
                            for item in state["resources"]
                            if not item["deleted"]
                        },
                        complete=True,
                    ),
                    prior_operations=tuple(prior),
                    prior_operations_complete=complete,
                    lifecycle="ACTIVE"
                    if active
                    else "CREATED"
                    if lifecycle_run.active and lifecycle_task.status == "CREATED"
                    else "TERMINAL",
                    lifecycle_status=lifecycle_status,
                )
                raw = canonical_bytes(record)
                record = parse_initial(raw)
                connection.execute(
                    "INSERT INTO logical_requests VALUES(?,?,?,?,?,?)",
                    (record.logical_request_id, run.run_id, run.agent_id, key, raw, digest(record)),
                )
            started = AttemptStart(
                tool_attempt_id=attempt_id,
                logical_request_id=record.logical_request_id,
                started_at=now,
                action_digest=digest(action),
                max_result_bytes=limit,
                task_id=task_id,
                binding_matches=binding_matches,
            )
            attempt_raw = canonical_bytes(started)
            attempts = connection.execute(
                "SELECT count(*) AS count, COALESCE(sum(length(a.payload)),0) AS bytes "
                "FROM logical_request_attempts a JOIN logical_requests r "
                "ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?",
                (run.run_id,),
            ).fetchone()
            if (
                attempts["count"] >= MAX_CAPTURE_ATTEMPTS
                or retained_capture_bytes_in(connection, run.run_id) + len(attempt_raw)
                > MAX_CAPTURE_TOTAL_BYTES
            ):
                raise CaptureUnavailable("run observation inventory exceeds collector limits")
            connection.execute(
                "INSERT INTO logical_request_attempts "
                "(tool_attempt_id,logical_request_id,payload,payload_digest) VALUES(?,?,?,?)",
                (attempt_id, record.logical_request_id, attempt_raw, digest(started)),
            )
            return binding_matches
