"""Append-only approval decisions under the gateway control transaction."""

import sqlite3
from typing import Literal

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Epoch, Identifier
from least_privilege_agent.contracts.protocol import Approval, require_transition
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.challenges import lookup_challenge_by_id_in
from least_privilege_agent.identity.store import ControlStore


class ApprovalStateConflict(ValueError):
    """The decision cannot change this approval's current state."""


class ApprovalStateCorrupt(RuntimeError):
    """A stored approval transition fails its chain or challenge binding."""


def _event_digest(row) -> str:
    return digest(
        {
            "approval_id": row["approval_id"],
            "command_id": row["command_id"],
            "prior_digest": row["prior_digest"],
            "actor_id": row["actor_id"],
            "actor_role": row["actor_role"],
            "occurred_at": row["occurred_at"],
            "approval_digest": row["approval_digest"],
        }
    )


def current_approval_in(connection: sqlite3.Connection, approval_id: str) -> Approval | None:
    if not connection.in_transaction:
        raise ValueError("approval lookup requires a control transaction")
    challenge = lookup_challenge_by_id_in(connection, approval_id)
    if challenge is None:
        return None
    base = challenge.approval
    current = base
    for row in connection.execute(
        "SELECT * FROM approval_events WHERE approval_id=? ORDER BY event_seq", (approval_id,)
    ):
        try:
            event = parse_wire(Approval, row["approval_payload"])
            require_transition("approval", current.status, event.status)
            if (
                row["approval_id"] != approval_id
                or row["event_digest"] != _event_digest(row)
                or row["prior_digest"] != digest(current)
                or row["approval_digest"] != digest(event)
                or event.approval_id != base.approval_id
                or event.operation_id != base.operation_id
                or event.decision_id != base.decision_id
                or event.authority != base.authority
                or event.bound_digest != base.bound_digest
                or event.approver_role != base.approver_role
                or event.created_at != base.created_at
                or event.expires_at != base.expires_at
                or not base.created_at <= row["occurred_at"] < base.expires_at
                or event.status not in {"APPROVED", "REJECTED", "CONSUMED"}
            ):
                raise ApprovalStateCorrupt("approval event differs from its immutable challenge")
            if event.status in {"APPROVED", "REJECTED"}:
                if (
                    row["actor_role"] != base.approver_role
                    or row["actor_id"] != event.approver_id
                    or event.consumed_at is not None
                    or (event.status == "APPROVED" and event.approved_at != row["occurred_at"])
                    or (event.status == "REJECTED" and event.approved_at is not None)
                ):
                    raise ApprovalStateCorrupt("resolution event differs from its approver")
            elif (
                row["actor_role"] != "gateway"
                or event.approver_id != current.approver_id
                or event.approved_at != current.approved_at
                or event.consumed_at != row["occurred_at"]
                or current.approved_at is None
                or row["occurred_at"] < current.approved_at
            ):
                raise ApprovalStateCorrupt("consumption event differs from its approval")
        except ValueError as error:
            raise ApprovalStateCorrupt("stored approval event is invalid") from error
        current = event
    return current


def record_resolution_in(
    control: ControlStore,
    connection: sqlite3.Connection,
    approval_id: str,
    command_id: str,
    *,
    actor_id: str,
    actor_role: str,
    decision: Literal["APPROVED", "REJECTED"],
    now: int,
) -> Approval:
    """Record an authorized identity's decision; caller must authenticate that identity."""
    if not connection.in_transaction:
        raise ValueError("approval resolution requires a control transaction")
    approval_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
    command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
    actor_id = TypeAdapter(Identifier).validate_python(actor_id, strict=True)
    actor_role = TypeAdapter(Identifier).validate_python(actor_role, strict=True)
    now = TypeAdapter(Epoch).validate_python(now, strict=True)
    if decision not in {"APPROVED", "REJECTED"}:
        raise ApprovalStateConflict("unsupported approval decision")
    current = current_approval_in(connection, approval_id)
    if current is None:
        raise ApprovalStateConflict("approval does not exist")
    prior = connection.execute(
        "SELECT * FROM approval_events WHERE command_id=?", (command_id,)
    ).fetchone()
    if prior is not None:
        if (
            prior["approval_id"] != approval_id
            or prior["actor_id"] != actor_id
            or prior["actor_role"] != actor_role
        ):
            raise ApprovalStateConflict("resolution command was reused")
        recorded = parse_wire(Approval, prior["approval_payload"])
        if recorded.status != decision:
            raise ApprovalStateConflict("resolution command changed its decision")
        return recorded
    if (
        current.status != "PENDING"
        or actor_id == current.authority.user_id
        or actor_role != current.approver_role
        or not current.created_at <= now < current.expires_at
    ):
        raise ApprovalStateConflict("approval is not eligible for this resolver")
    _, run, task = control.current_task_in(connection, current.authority.task_id, now=now)
    if not run.active or task.status != "ACTIVE":
        raise ApprovalStateConflict("task is no longer active")
    resolved = parse_wire(
        Approval,
        canonical_bytes(
            current.model_copy(
                update={
                    "status": decision,
                    "approver_id": actor_id,
                    "approved_at": now if decision == "APPROVED" else None,
                }
            )
        ),
    )
    try:
        connection.execute(
            "INSERT INTO approval_events "
            "(approval_id,command_id,prior_digest,actor_id,actor_role,occurred_at,"
            "approval_payload,approval_digest,event_digest) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                approval_id,
                command_id,
                digest(current),
                actor_id,
                actor_role,
                now,
                canonical_bytes(resolved),
                digest(resolved),
                digest(
                    {
                        "approval_id": approval_id,
                        "command_id": command_id,
                        "prior_digest": digest(current),
                        "actor_id": actor_id,
                        "actor_role": actor_role,
                        "occurred_at": now,
                        "approval_digest": digest(resolved),
                    }
                ),
            ),
        )
    except sqlite3.IntegrityError as error:
        raise ApprovalStateConflict("resolution command was reused") from error
    return resolved


def consume_approval_in(
    connection: sqlite3.Connection,
    approval_id: str,
    command_id: str,
    *,
    operation_id: str,
    bound_digest: str,
    gateway_id: str,
    now: int,
) -> Approval:
    """Consume inside the caller's admission transaction; rollback removes this event."""
    if not connection.in_transaction:
        raise ValueError("approval consumption requires a control transaction")
    approval_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
    command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    gateway_id = TypeAdapter(Identifier).validate_python(gateway_id, strict=True)
    now = TypeAdapter(Epoch).validate_python(now, strict=True)
    current = current_approval_in(connection, approval_id)
    if current is None:
        raise ApprovalStateConflict("approval does not exist")
    prior = connection.execute(
        "SELECT * FROM approval_events WHERE command_id=?", (command_id,)
    ).fetchone()
    if prior is not None:
        if (
            prior["approval_id"] != approval_id
            or prior["actor_id"] != gateway_id
            or prior["actor_role"] != "gateway"
            or current.status != "CONSUMED"
        ):
            raise ApprovalStateConflict("consumption command was reused")
        recorded = parse_wire(Approval, prior["approval_payload"])
        if (
            recorded != current
            or operation_id != current.operation_id
            or bound_digest != current.bound_digest
        ):
            raise ApprovalStateConflict("consumption command differs from its approval")
        return current
    if (
        current.status != "APPROVED"
        or current.operation_id != operation_id
        or current.bound_digest != bound_digest
        or current.approved_at is None
        or not current.approved_at <= now < current.expires_at
    ):
        raise ApprovalStateConflict("approval is not consumable for this operation")
    consumed = parse_wire(
        Approval,
        canonical_bytes(current.model_copy(update={"status": "CONSUMED", "consumed_at": now})),
    )
    try:
        connection.execute(
            "INSERT INTO approval_events "
            "(approval_id,command_id,prior_digest,actor_id,actor_role,occurred_at,"
            "approval_payload,approval_digest,event_digest) VALUES(?,?,?,?,?,?,?,?,?)",
            (
                approval_id,
                command_id,
                digest(current),
                gateway_id,
                "gateway",
                now,
                canonical_bytes(consumed),
                digest(consumed),
                digest(
                    {
                        "approval_id": approval_id,
                        "command_id": command_id,
                        "prior_digest": digest(current),
                        "actor_id": gateway_id,
                        "actor_role": "gateway",
                        "occurred_at": now,
                        "approval_digest": digest(consumed),
                    }
                ),
            ),
        )
    except sqlite3.IntegrityError as error:
        raise ApprovalStateConflict("consumption command was reused") from error
    return consumed
