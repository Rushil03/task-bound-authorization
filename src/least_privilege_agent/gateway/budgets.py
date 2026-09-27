"""Cumulative task reservation accounting inside a control transaction."""

import sqlite3

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Epoch
from least_privilege_agent.contracts.protocol import Proposal, Reservation
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.proposals import lookup_in
from least_privilege_agent.identity.store import ControlStore


class BudgetExceeded(ValueError):
    """A new operation would exceed a cumulative task limit."""


class BudgetUnavailable(ValueError):
    """Current task authority cannot accept a new reservation."""


class BudgetCorrupt(RuntimeError):
    """Stored reservation or its association cannot be trusted."""


def reservation_for(proposal: Proposal) -> Reservation:
    """Conservatively reserve all selected records and the maximum output."""
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    action = proposal.action.action
    message = action in ("send_internal", "send_external")
    read = action.startswith(("read_", "search_")) or action == "list_files"
    return Reservation(
        records=tuple(
            sorted(
                selection.resource
                for selection in proposal.constraints.resources
                if not selection.resource.startswith("collection:")
            )
        ),
        returned_bytes=proposal.constraints.max_result_bytes,
        mutations=0 if message or read else 1,
        messages=1 if message else 0,
    )


def _stored(row: sqlite3.Row) -> Reservation:
    try:
        reservation = parse_wire(Reservation, row["payload"])
        if digest(reservation) != row["payload_digest"]:
            raise BudgetCorrupt("reservation digest mismatch")
        return reservation
    except ValueError as error:
        raise BudgetCorrupt("stored reservation is invalid") from error


def record_baseline_reservation_in(
    connection: sqlite3.Connection, proposal: Proposal
) -> Reservation:
    """Record per-operation execution bounds without a cumulative task budget.

    This is evidence, not authorization. The admission caller must hold both
    state locks, validate current baseline authority and commit the ALLOW intent
    in this same transaction. Task-bound proposals cannot use this path.
    """
    if not connection.in_transaction:
        raise ValueError("baseline reservation requires a control transaction")
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    authority = proposal.authority
    if authority.configuration not in ("BROAD", "STATIC_ROLE"):
        raise BudgetUnavailable("baseline accounting cannot reserve task authority")
    if (
        lookup_in(
            connection,
            authority.run_id,
            authority.agent_id,
            proposal.idempotency_key,
            proposal.action,
        )
        != proposal
    ):
        raise BudgetUnavailable("proposal is not the immutable recorded candidate")
    reservation = reservation_for(proposal)
    row = connection.execute(
        "SELECT * FROM budget_reservations WHERE operation_id=?", (proposal.operation_id,)
    ).fetchone()
    if row is not None:
        if (
            row["run_id"] != authority.run_id
            or row["task_id"] != authority.task_id
            or row["bound_digest"] != proposal.bound_digest
            or _stored(row) != reservation
        ):
            raise BudgetCorrupt("baseline reservation differs from proposal")
        return reservation
    connection.execute(
        "INSERT INTO budget_reservations VALUES(?,?,?,?,?,?)",
        (
            proposal.operation_id,
            authority.run_id,
            authority.task_id,
            proposal.bound_digest,
            canonical_bytes(reservation),
            digest(reservation),
        ),
    )
    return reservation


def reserve_task_budget_in(
    store: ControlStore,
    connection: sqlite3.Connection,
    proposal: Proposal,
    *,
    now: Epoch,
) -> Reservation:
    """Reserve once under the admission transaction; this does not admit an action.

    A caller must hold the control write transaction, final business-state lock,
    and persist its decision and execution intent before committing that same
    control transaction. This helper does not perform those other checks.
    """
    if not connection.in_transaction:
        raise ValueError("task budget requires a caller-held control transaction")
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    now = TypeAdapter(Epoch).validate_python(now, strict=True)
    authority = proposal.authority
    if authority.configuration != "TASK_BOUND":
        raise BudgetUnavailable("task budgets apply only to task-bound authority")
    ledger = lookup_in(
        connection,
        authority.run_id,
        authority.agent_id,
        proposal.idempotency_key,
        proposal.action,
    )
    if ledger != proposal:
        raise BudgetUnavailable("proposal is not the immutable recorded candidate")
    row = connection.execute(
        "SELECT * FROM budget_reservations WHERE operation_id=?", (proposal.operation_id,)
    ).fetchone()
    if row is not None:
        if (
            row["run_id"] != authority.run_id
            or row["task_id"] != authority.task_id
            or row["bound_digest"] != proposal.bound_digest
        ):
            raise BudgetCorrupt("reservation association mismatch")
        stored = _stored(row)
        if stored != reservation_for(proposal):
            raise BudgetCorrupt("reservation differs from proposal")
        return stored
    bundle, run, state = store.current_task_in(connection, authority.task_id, now=now)
    task = bundle.task
    if (
        now < proposal.created_at
        or state.status != "ACTIVE"
        or not run.active
        or run.run_epoch != authority.principal_epoch
        or state.revocation_epoch != authority.task_epoch
        or task.run_id != authority.run_id
        or task.user_id != authority.user_id
        or task.agent_id != authority.agent_id
        or task.policy_hash != authority.policy_hash
        or task.configuration != authority.configuration
    ):
        raise BudgetUnavailable("task or run authority changed")
    reservation = reservation_for(proposal)
    records = set(reservation.records)
    returned_bytes = reservation.returned_bytes
    mutations = reservation.mutations
    messages = reservation.messages
    for prior in connection.execute(
        """SELECT b.*, p.payload AS proposal_payload,
                  p.payload_digest AS proposal_payload_digest
           FROM budget_reservations b
           JOIN proposals p ON p.operation_id=b.operation_id
           WHERE b.task_id=?""",
        (authority.task_id,),
    ):
        if prior["run_id"] != authority.run_id:
            raise BudgetCorrupt("reservation run association mismatch")
        prior_value = _stored(prior)
        try:
            prior_proposal = parse_wire(Proposal, prior["proposal_payload"])
        except ValueError as error:
            raise BudgetCorrupt("prior proposal is invalid") from error
        if (
            digest(prior_proposal) != prior["proposal_payload_digest"]
            or prior_proposal.operation_id != prior["operation_id"]
            or prior_proposal.authority.task_id != authority.task_id
            or prior_proposal.authority.run_id != authority.run_id
            or prior_proposal.bound_digest != prior["bound_digest"]
            or prior_value != reservation_for(prior_proposal)
        ):
            raise BudgetCorrupt("prior reservation differs from bound proposal")
        records.update(prior_value.records)
        returned_bytes += prior_value.returned_bytes
        mutations += prior_value.mutations
        messages += prior_value.messages
    limits = task.limits
    if (
        len(records) > limits.distinct_records
        or returned_bytes > limits.returned_bytes
        or mutations > limits.mutations
        or messages > limits.messages
    ):
        raise BudgetExceeded("cumulative task reservation exceeds limits")
    connection.execute(
        "INSERT INTO budget_reservations VALUES(?,?,?,?,?,?)",
        (
            proposal.operation_id,
            authority.run_id,
            authority.task_id,
            proposal.bound_digest,
            canonical_bytes(reservation),
            digest(reservation),
        ),
    )
    return reservation
