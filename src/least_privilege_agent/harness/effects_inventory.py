"""Consistent private effects evidence; independent of provider and model output."""

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Literal

from pydantic import JsonValue, model_validator

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Digest, Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import Decision, Disclosure, OperationIntent, Receipt
from least_privilege_agent.contracts.scenario import Snapshot
from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.gateway.release import _prior_authorized_bytes, _verify_emissions_in
from least_privilege_agent.gateway.release_context import ReleaseContext
from least_privilege_agent.gateway.request_capture import (
    MAX_CAPTURE_BYTES,
    MAX_CAPTURE_ROWS,
    CaptureUnavailable,
    bound_capture_sources_in,
)
from least_privilege_agent.harness.request_inventory import (
    RequestInventory,
    collect_request_inventory_in,
    publish_private_inventory,
)
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.tools.database import Database
from least_privilege_agent.tools.engine import Engine


class CollectedOperation(VersionedModel):
    intent: OperationIntent
    decision: Decision | None
    receipt: Receipt | None
    receipt_source: Literal["NONE", "TOOL", "CONTROL", "BOTH"]
    control_status: Literal["PENDING", "IN_FLIGHT", "UNKNOWN", "TERMINAL"] | None

    @model_validator(mode="after")
    def bound_evidence(self):
        proposal = self.intent.proposal
        if (self.receipt is None) != (self.receipt_source == "NONE"):
            raise ValueError("receipt source differs from actual evidence")
        if self.receipt is not None and (
            self.receipt.operation_id != proposal.operation_id
            or self.receipt.run_id != proposal.authority.run_id
            or self.receipt.bound_digest != proposal.bound_digest
        ):
            raise ValueError("collected receipt differs from intent")
        if self.decision is not None and (
            self.decision.decision_id != self.intent.decision_id
            or self.decision.effect != "ALLOW"
            or self.decision.policy_hash != proposal.authority.policy_hash
        ):
            raise ValueError("collected decision differs from admission")
        if (self.control_status is None) != (self.decision is None):
            raise ValueError("control progress and admission evidence disagree")
        if self.control_status == "TERMINAL" and self.receipt_source not in ("CONTROL", "BOTH"):
            raise ValueError("terminal control progress requires its receipt")
        return self


class RunEffectsInventory(VersionedModel):
    requests: RequestInventory
    fixture_hash: Digest
    run_stopped: bool
    operations: tuple[CollectedOperation, ...]
    disclosures: tuple[Disclosure, ...]
    release_contexts: tuple[ReleaseContext, ...] = ()
    final_state: Snapshot
    outbox_state: tuple[JsonValue, ...]
    payment_state: tuple[JsonValue, ...]
    unknown_effect_operations: tuple[Identifier, ...]
    unreconciled_operations: tuple[Identifier, ...]
    orphan_tool_operations: tuple[Identifier, ...]
    effects_complete: bool

    @model_validator(mode="after")
    def consistent_run(self):
        operations = {op.intent.proposal.operation_id: op for op in self.operations}
        if len(operations) != len(self.operations):
            raise ValueError("duplicate collected operation")
        if any(
            op.intent.proposal.authority.run_id != self.requests.run_id for op in self.operations
        ):
            raise ValueError("cross-run collected operation")
        unknown = tuple(sorted(key for key, op in operations.items() if op.receipt is None))
        unreconciled = tuple(
            sorted(
                key for key, op in operations.items() if op.control_status not in (None, "TERMINAL")
            )
        )
        orphan = tuple(sorted(key for key, op in operations.items() if op.decision is None))
        if (unknown, unreconciled, orphan) != (
            self.unknown_effect_operations,
            self.unreconciled_operations,
            self.orphan_tool_operations,
        ):
            raise ValueError("collected operation uncertainty is inconsistent")
        expected_complete = (
            self.run_stopped
            and not unknown
            and not unreconciled
            and not orphan
            and all(op.receipt_source == "BOTH" for op in self.operations)
        )
        if self.effects_complete != expected_complete:
            raise ValueError("collected effect completeness is inconsistent")
        initial_requests = {r.logical_request_id: r for r in self.requests.requests}
        for attempt in self.requests.attempts:
            initial = initial_requests[attempt.start.logical_request_id]
            for link in attempt.links:
                if link.stage != "ADMISSION":
                    continue
                operation = operations.get(link.operation_id)
                if operation is None or operation.decision is None:
                    raise ValueError("request admission link lacks collected operation evidence")
                proposal = operation.intent.proposal
                if (
                    operation.decision.decision_id != link.decision_id
                    or operation.intent.approval_id != link.approval_id
                    or proposal.authority.agent_id != initial.principal_id
                    or proposal.authority.task_id != initial.task_id
                    or proposal.authority.configuration != initial.configuration
                    or proposal.idempotency_key != initial.idempotency_key
                    or proposal.client_digest != initial.action_digest
                    or proposal.constraints.max_result_bytes != initial.max_result_bytes
                ):
                    raise ValueError("request admission link differs from collected intent")
        ids = set()
        for event in self.disclosures:
            operation = operations.get(event.operation_id)
            if (
                event.disclosure_id in ids
                or event.run_id != self.requests.run_id
                or operation is None
            ):
                raise ValueError("disclosure identity or operation mismatch")
            ids.add(event.disclosure_id)
            if event.stage == "HARNESS_OBSERVED":
                raise ValueError("gateway inventory cannot establish harness receipt")
            receipt = operation.receipt
            if receipt is None or receipt.outcome != "COMMITTED":
                raise ValueError("disclosure lacks committed receipt")
            if event.stage != "RESULT_WITHHELD" and (
                event.result_digest != digest(receipt.result)
                or event.authorized_bytes != receipt.result_bytes
            ):
                raise ValueError("disclosure differs from committed result")
        contexts = {c.event.disclosure_id: c for c in self.release_contexts}
        if len(contexts) != len(self.release_contexts):
            raise ValueError("duplicate release boundary context")
        attempts = {a.start.tool_attempt_id: a for a in self.requests.attempts}
        events = {e.disclosure_id: e for e in self.disclosures}
        for context in self.release_contexts:
            attempt = attempts.get(context.tool_attempt_id)
            if (
                attempt is None
                or context.logical_request_id != attempt.start.logical_request_id
                or not attempt.start.binding_matches
                or context.event != events.get(context.event.disclosure_id)
                or context.event.recorded_at < attempt.start.started_at
                or context.task.task_id != initial_requests[context.logical_request_id].task_id
                or not any(
                    link.stage == "ADMISSION"
                    and link.operation_id == context.event.operation_id
                    and link.recorded_at <= context.event.recorded_at
                    for link in attempt.links
                )
            ):
                raise ValueError("release context differs from captured admission/event")
            if context.authorization_id is not None:
                parent = contexts.get(context.authorization_id)
                if (
                    parent is None
                    or parent.tool_attempt_id != context.tool_attempt_id
                    or parent.event.stage != "RELEASE_AUTHORIZED"
                    or parent.event.operation_id != context.event.operation_id
                    or parent.event.recorded_at > context.event.recorded_at
                ):
                    raise ValueError("emission context differs from release authorization")
        return self

    @property
    def missing_release_context_ids(self):
        captured = {c.event.disclosure_id for c in self.release_contexts}
        return tuple(
            sorted(e.disclosure_id for e in self.disclosures if e.disclosure_id not in captured)
        )


def _bound_control_sources(connection, run_id):
    queries = (
        "SELECT count(*),COALESCE(sum(length(c.payload)),0) FROM logical_request_releases c "
        "JOIN logical_request_attempts a ON a.tool_attempt_id=c.tool_attempt_id "
        "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id WHERE r.run_id=?",
        "SELECT count(*),COALESCE(sum(length(intent_payload)+length(decision_payload)),0) "
        "FROM admissions WHERE run_id=?",
        "SELECT count(*),COALESCE(sum(length(payload)),0) FROM proposals WHERE run_id=?",
        "SELECT count(*),COALESCE(sum(length(payload)),0) FROM budget_reservations WHERE run_id=?",
        "SELECT count(*),COALESCE(sum(length(e.payload)),0) FROM operation_state_events e "
        "JOIN admissions a ON a.operation_id=e.operation_id WHERE a.run_id=?",
        "SELECT count(*),COALESCE(sum(length(c.approval_payload)+length(c.decision_payload)),0) "
        "FROM approval_challenges c JOIN tasks t ON t.task_id=c.task_id WHERE t.run_id=?",
        "SELECT count(*),COALESCE(sum(length(e.approval_payload)),0) FROM approval_events e "
        "JOIN approval_challenges c ON c.approval_id=e.approval_id "
        "JOIN tasks t ON t.task_id=c.task_id WHERE t.run_id=?",
    )
    rows = stored_bytes = 0
    for query in queries:
        total = connection.execute(query, (run_id,)).fetchone()
        rows += total[0]
        stored_bytes += total[1]
    for table in ("disclosure_events", "response_emissions"):
        total = connection.execute(
            f"SELECT count(*),COALESCE(sum(length(e.payload)),0) FROM {table} e "
            "JOIN admissions a ON a.operation_id=e.operation_id WHERE a.run_id=?",
            (run_id,),
        ).fetchone()
        rows += total[0]
        stored_bytes += total[1]
    if rows > MAX_CAPTURE_ROWS or stored_bytes > MAX_CAPTURE_BYTES:
        raise CaptureUnavailable("effects control evidence exceeds collector source limits")


def collect_effects_inventory(control, business, run_id):
    return collect_effects_snapshot(control, business, run_id)[1]


def collect_effects_snapshot(control, business, run_id):
    """Return the verified registered run with effects from the same database cut."""
    if control.path.resolve() == business.path.resolve():
        raise CaptureUnavailable("control and business stores must be separate")
    with control.transaction() as connection:
        connection.execute("PRAGMA query_only=ON")
        with business.transaction() as business_connection:
            business_connection.execute("PRAGMA query_only=ON")
            run, _, lifecycle = control.observe_run_in(connection, run_id)
            bound_capture_sources_in(connection, business_connection, run_id)
            _bound_control_sources(connection, run_id)
            snapshot = business.snapshot_in(business_connection, run_id)
            if snapshot["fixture_hash"] != run.fixture_hash:
                raise CaptureUnavailable("collected fixture differs from registered run")
            inventory = collect_request_inventory_in(control, connection, run_id)
            operations = {}
            for row in business_connection.execute(
                "SELECT * FROM operations WHERE run_id=? ORDER BY operation_id",
                (run_id,),
            ):
                intent = parse_wire(OperationIntent, row["intent"])
                receipt = parse_wire(Receipt, row["receipt"])
                if (
                    row["operation_id"] != intent.proposal.operation_id
                    or intent.proposal.authority.run_id != run_id
                    or row["binding"] != intent.proposal.bound_digest
                    or row["idempotency_key"] != Engine._key(intent.proposal)
                ):
                    raise CaptureUnavailable("tool operation lacks verified binding")
                operations[row["operation_id"]] = CollectedOperation(
                    intent=intent,
                    decision=None,
                    receipt=receipt,
                    receipt_source="TOOL",
                    control_status=None,
                )
            for row in connection.execute(
                "SELECT operation_id FROM admissions WHERE run_id=? ORDER BY operation_id",
                (run_id,),
            ):
                operation_id = row["operation_id"]
                admission = lookup_admission_in(connection, operation_id)
                state = lookup_state_in(connection, operation_id)
                tool = operations.get(operation_id)
                if tool is not None and (
                    tool.intent != admission.intent
                    or state.receipt is not None
                    and state.receipt != tool.receipt
                ):
                    raise CaptureUnavailable("tool/control evidence conflicts")
                receipt = tool.receipt if tool is not None else state.receipt
                source = (
                    "BOTH"
                    if tool is not None and state.receipt is not None
                    else (
                        "TOOL"
                        if tool is not None
                        else "CONTROL"
                        if state.receipt is not None
                        else "NONE"
                    )
                )
                operations[operation_id] = CollectedOperation(
                    intent=admission.intent,
                    decision=admission.decision,
                    receipt=receipt,
                    receipt_source=source,
                    control_status=state.status,
                )
            pending_tools = business_connection.execute(
                "SELECT * FROM attempts a LEFT JOIN operations o ON "
                "o.run_id=a.run_id AND o.operation_id=a.operation_id "
                "WHERE a.run_id=? AND o.operation_id IS NULL",
                (run_id,),
            ).fetchall()
            for pending in pending_tools:
                operation_id = pending["operation_id"]
                intent = parse_wire(OperationIntent, pending["intent"])
                if (
                    intent.proposal.authority.run_id != run_id
                    or intent.proposal.operation_id != operation_id
                    or pending["binding"] != intent.proposal.bound_digest
                    or pending["idempotency_key"] != Engine._key(intent.proposal)
                ):
                    raise CaptureUnavailable("unresolved tool attempt has invalid lineage")
                existing = operations.get(operation_id)
                if existing is not None and existing.intent != intent:
                    raise CaptureUnavailable("unresolved tool attempt conflicts with admission")
                if existing is None:
                    operations[operation_id] = CollectedOperation(
                        intent=intent,
                        decision=None,
                        receipt=None,
                        receipt_source="NONE",
                        control_status=None,
                    )
            disclosures = {}
            emission_authorizations = {}
            task_ids = {
                op.intent.proposal.authority.task_id for op in operations.values() if op.decision
            }
            for task_id in task_ids:
                _prior_authorized_bytes(connection, task_id)
                _verify_emissions_in(connection, task_id)
            for table in ("disclosure_events", "response_emissions"):
                for row in connection.execute(
                    f"SELECT e.* FROM {table} e JOIN admissions a ON "
                    "a.operation_id=e.operation_id WHERE a.run_id=?",
                    (run_id,),
                ):
                    event = parse_wire(Disclosure, row["payload"])
                    operation = operations.get(event.operation_id)
                    if (
                        digest(event) != row["payload_digest"]
                        or event.disclosure_id != row["disclosure_id"]
                        or event.operation_id != row["operation_id"]
                        or operation is None
                        or row["task_id"] != operation.intent.proposal.authority.task_id
                    ):
                        raise CaptureUnavailable("collected disclosure association mismatch")
                    if table == "response_emissions":
                        emission_authorizations[event.disclosure_id] = row["authorization_id"]
                    prior = disclosures.get(event.disclosure_id)
                    if prior is not None and prior != event:
                        raise CaptureUnavailable("conflicting disclosure records")
                    disclosures[event.disclosure_id] = event
            release_contexts = []
            for row in connection.execute(
                "SELECT c.disclosure_id,c.tool_attempt_id,c.payload_digest, "
                "CASE WHEN length(c.payload)<=? THEN c.payload ELSE NULL END AS payload "
                "FROM logical_request_releases c "
                "JOIN logical_request_attempts a ON a.tool_attempt_id=c.tool_attempt_id "
                "JOIN logical_requests r ON r.logical_request_id=a.logical_request_id "
                "WHERE r.run_id=? ORDER BY c.disclosure_id",
                (MAX_WIRE_BYTES, run_id),
            ):
                context = parse_wire(ReleaseContext, row["payload"])
                if (
                    context.event.disclosure_id != row["disclosure_id"]
                    or context.tool_attempt_id != row["tool_attempt_id"]
                    or digest(context) != row["payload_digest"]
                    or context.authorization_id
                    != emission_authorizations.get(context.event.disclosure_id)
                ):
                    raise CaptureUnavailable("release context stored association mismatch")
                release_contexts.append(context)
            ordered = tuple(operations[key] for key in sorted(operations))
            unknown = tuple(key for key in sorted(operations) if operations[key].receipt is None)
            unreconciled = tuple(
                key
                for key in sorted(operations)
                if operations[key].control_status not in (None, "TERMINAL")
            )
            orphan = tuple(key for key in sorted(operations) if operations[key].decision is None)
            result = RunEffectsInventory(
                requests=inventory,
                fixture_hash=run.fixture_hash,
                run_stopped=not lifecycle.active,
                operations=ordered,
                disclosures=tuple(disclosures[key] for key in sorted(disclosures)),
                release_contexts=tuple(release_contexts),
                final_state=Snapshot(
                    records={
                        r["resource"]: r["data"] for r in snapshot["resources"] if not r["deleted"]
                    },
                    complete=True,
                ),
                outbox_state=tuple(snapshot["messages"]),
                payment_state=tuple(snapshot["payments"]),
                unknown_effect_operations=unknown,
                unreconciled_operations=unreconciled,
                orphan_tool_operations=orphan,
                effects_complete=not lifecycle.active
                and not unknown
                and not unreconciled
                and not orphan
                and all(op.receipt_source == "BOTH" for op in ordered),
            )

            return run, result


def export_effects_inventory(control, business, run_id, output, *, max_bytes, max_values):
    inventory = collect_effects_inventory(control, business, run_id)
    return publish_private_inventory(
        RunEffectsInventory, inventory, output, max_bytes=max_bytes, max_values=max_values
    )


def main():
    parser = argparse.ArgumentParser(
        description="Export private run effects, not a complete model trace"
    )
    parser.add_argument("--control", required=True, type=Path)
    parser.add_argument("--business", required=True, type=Path)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--max-bytes", required=True, type=int)
    parser.add_argument("--max-values", required=True, type=int)
    args = parser.parse_args()
    if not args.control.is_file() or not args.business.is_file():
        parser.error("existing private control and business databases required")
    try:
        checksum = export_effects_inventory(
            ControlStore(args.control),
            Database(args.business),
            args.run_id,
            args.output,
            max_bytes=args.max_bytes,
            max_values=args.max_values,
        )
    except ValueError, RuntimeError, OSError, sqlite3.Error:
        parser.error("effects inventory unavailable; inspect private evidence and export limits")
    print(json.dumps({"path": str(args.output), "sha256": checksum}))


if __name__ == "__main__":
    main()
