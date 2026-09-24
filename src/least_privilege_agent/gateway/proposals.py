"""Immutable per-principal idempotency records for normalized proposals."""

import sqlite3

from pydantic import TypeAdapter

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.protocol import Proposal
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire


class ProposalConflict(ValueError):
    """An idempotency key or operation ID is reused for different content."""


class ProposalCorrupt(RuntimeError):
    """Persisted proposal evidence cannot be trusted."""


def _connection_is_locked(connection: sqlite3.Connection) -> None:
    if not connection.in_transaction:
        raise ValueError("proposal ledger requires a caller-held control transaction")


def _stored(row: sqlite3.Row) -> Proposal:
    try:
        proposal = parse_wire(Proposal, row["payload"])
        if (
            digest(proposal) != row["payload_digest"]
            or proposal.client_digest != row["client_digest"]
            or proposal.operation_id != row["operation_id"]
            or proposal.idempotency_key != row["idempotency_key"]
            or proposal.authority.run_id != row["run_id"]
            or proposal.authority.agent_id != row["principal_id"]
        ):
            raise ProposalCorrupt("proposal digest or association mismatch")
        return proposal
    except ValueError as error:
        raise ProposalCorrupt("stored proposal is invalid") from error


def lookup_in(
    connection: sqlite3.Connection,
    run_id: Identifier,
    principal_id: Identifier,
    idempotency_key: Identifier,
    action: Action,
) -> Proposal | None:
    """Look up a key before resolving new versions; reject changed business content."""
    _connection_is_locked(connection)
    run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
    principal_id = TypeAdapter(Identifier).validate_python(principal_id, strict=True)
    idempotency_key = TypeAdapter(Identifier).validate_python(idempotency_key, strict=True)
    action = parse_wire(ACTION_ADAPTER, canonical_bytes(action))
    row = connection.execute(
        "SELECT * FROM proposals WHERE run_id=? AND principal_id=? AND idempotency_key=?",
        (run_id, principal_id, idempotency_key),
    ).fetchone()
    if row is None:
        return None
    proposal = _stored(row)
    if proposal.client_digest != digest(action):
        raise ProposalConflict("idempotency key reused with different action")
    return proposal


def record_in(connection: sqlite3.Connection, proposal: Proposal) -> Proposal:
    """Store a new proposal or return the immutable prior proposal for its key."""
    _connection_is_locked(connection)
    proposal = parse_wire(Proposal, canonical_bytes(proposal))
    authority = proposal.authority
    prior = lookup_in(
        connection,
        authority.run_id,
        authority.agent_id,
        proposal.idempotency_key,
        proposal.action,
    )
    if prior is not None:
        return prior
    try:
        connection.execute(
            "INSERT INTO proposals VALUES(?,?,?,?,?,?,?)",
            (
                authority.run_id,
                authority.agent_id,
                proposal.idempotency_key,
                proposal.operation_id,
                proposal.client_digest,
                canonical_bytes(proposal),
                digest(proposal),
            ),
        )
    except sqlite3.IntegrityError as error:
        raise ProposalConflict("operation or key already has a proposal") from error
    return proposal
