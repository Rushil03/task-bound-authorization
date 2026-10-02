"""Commit captured-attempt correlation with the evidence transaction it describes."""

from typing import Literal

from pydantic import model_validator

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Epoch, Identifier, VersionedModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire


class RequestLink(VersionedModel):
    tool_attempt_id: Identifier
    logical_request_id: Identifier
    stage: Literal["PROPOSAL", "CHALLENGE", "ADMISSION"]
    recorded_at: Epoch
    operation_id: Identifier
    decision_id: Identifier | None
    approval_id: Identifier | None

    @model_validator(mode="after")
    def stage_links(self):
        if self.stage == "PROPOSAL" and (self.decision_id or self.approval_id):
            raise ValueError("proposal link has no policy decision")
        if self.stage != "PROPOSAL" and self.decision_id is None:
            raise ValueError("policy link requires its actual decision")
        if self.stage == "CHALLENGE" and self.approval_id is None:
            raise ValueError("challenge link requires its actual approval")
        return self


def _record_request_link_in(connection, attempt_id, proposal, stage, *, now):
    """Optional only for callers of the low-level primitives without a capture.

    The production orchestrator always passes the captured attempt. Any failure
    rolls back the enclosing proposal/challenge/admission transaction.
    """
    if not connection.in_transaction:
        raise ValueError("request correlation requires a control transaction")
    if attempt_id is None:
        return
    # Local imports keep capture's admission/history verification independent.
    from least_privilege_agent.gateway.admissions import lookup_admission_in
    from least_privilege_agent.gateway.challenges import lookup_challenge_in
    from least_privilege_agent.gateway.proposals import lookup_in
    from least_privilege_agent.gateway.request_capture import (
        MAX_CAPTURE_BYTES,
        MAX_CAPTURE_TOTAL_BYTES,
        AttemptStart,
        CaptureUnavailable,
        load_initial_in,
        retained_capture_bytes_in,
    )

    row = connection.execute(
        "SELECT tool_attempt_id,logical_request_id,payload_digest, "
        "CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
        "FROM logical_request_attempts WHERE tool_attempt_id=?",
        (MAX_WIRE_BYTES, attempt_id),
    ).fetchone()
    if row is None:
        raise CaptureUnavailable("proposal attempt has no initial capture")
    start = parse_wire(AttemptStart, row["payload"])
    initial_row = connection.execute(
        "SELECT logical_request_id,run_id,principal_id,idempotency_key,payload_digest, "
        "CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
        "FROM logical_requests WHERE logical_request_id=?",
        (MAX_CAPTURE_BYTES, row["logical_request_id"]),
    ).fetchone()
    if initial_row is None:
        raise CaptureUnavailable("attempt has no initial observation")
    initial = load_initial_in(connection, initial_row)
    authority = proposal.authority
    if (
        digest(start) != row["payload_digest"]
        or start.tool_attempt_id != attempt_id
        or start.logical_request_id != initial.logical_request_id
        or not start.binding_matches
        or start.action_digest != initial.action_digest
        or start.max_result_bytes != initial.max_result_bytes
        or start.task_id != initial.task_id
        or now < start.started_at
        or authority.run_id != initial.run_id
        or authority.agent_id != initial.principal_id
        or authority.user_id != initial.user_id
        or authority.configuration != initial.configuration
        or authority.task_id != initial.task_id
        or proposal.idempotency_key != initial.idempotency_key
        or proposal.client_digest != initial.action_digest
        or proposal.constraints.max_result_bytes != initial.max_result_bytes
        or lookup_in(
            connection,
            authority.run_id,
            authority.agent_id,
            proposal.idempotency_key,
            proposal.action,
        )
        != proposal
    ):
        raise CaptureUnavailable("attempt/proposal correlation differs from trusted initial action")
    if stage != "PROPOSAL":
        parent = connection.execute(
            "SELECT payload_digest, CASE WHEN length(payload)<=? THEN payload ELSE NULL END "
            "AS payload FROM logical_request_links WHERE tool_attempt_id=? AND stage='PROPOSAL'",
            (MAX_WIRE_BYTES, attempt_id),
        ).fetchone()
        if parent is None:
            raise CaptureUnavailable("policy correlation lacks its attempt proposal link")
        parent_link = parse_wire(RequestLink, parent["payload"])
        if (
            digest(parent_link) != parent["payload_digest"]
            or parent_link.stage != "PROPOSAL"
            or parent_link.tool_attempt_id != attempt_id
            or parent_link.logical_request_id != initial.logical_request_id
            or parent_link.operation_id != proposal.operation_id
            or now < parent_link.recorded_at
        ):
            raise CaptureUnavailable("policy correlation differs from its proposal link")
    decision_id = approval_id = None
    if stage == "CHALLENGE":
        challenge = lookup_challenge_in(connection, proposal.operation_id)
        if challenge is None or challenge.approval.authority != authority:
            raise CaptureUnavailable("attempt challenge has no verified evidence")
        decision_id, approval_id = challenge.decision.decision_id, challenge.approval.approval_id
    elif stage == "ADMISSION":
        admitted = lookup_admission_in(connection, proposal.operation_id)
        if admitted is None or admitted.intent.proposal != proposal:
            raise CaptureUnavailable("attempt admission has no verified evidence")
        decision_id, approval_id = admitted.decision.decision_id, admitted.intent.approval_id
    link = RequestLink(
        tool_attempt_id=attempt_id,
        logical_request_id=initial.logical_request_id,
        stage=stage,
        recorded_at=now,
        operation_id=proposal.operation_id,
        decision_id=decision_id,
        approval_id=approval_id,
    )
    prior = connection.execute(
        "SELECT tool_attempt_id,stage,payload_digest, "
        "CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
        "FROM logical_request_links WHERE tool_attempt_id=? AND stage=?",
        (MAX_WIRE_BYTES, attempt_id, stage),
    ).fetchone()
    if prior is not None:
        stored = parse_wire(RequestLink, prior["payload"])
        if (
            digest(stored) != prior["payload_digest"]
            or stored.tool_attempt_id != prior["tool_attempt_id"]
            or stored.stage != prior["stage"]
            or now < stored.recorded_at
            or stored.model_copy(update={"recorded_at": now}) != link
        ):
            raise CaptureUnavailable("attempt has conflicting correlation evidence")
        return
    raw = canonical_bytes(link)
    if retained_capture_bytes_in(connection, initial.run_id) + len(raw) > MAX_CAPTURE_TOTAL_BYTES:
        raise CaptureUnavailable("run correlation inventory exceeds collector limits")
    connection.execute(
        "INSERT INTO logical_request_links(tool_attempt_id,stage,payload,payload_digest) "
        "VALUES(?,?,?,?)",
        (attempt_id, stage, raw, digest(link)),
    )


def record_request_link_in(connection, attempt_id, proposal, stage, *, now):
    from least_privilege_agent.gateway.request_capture import CaptureUnavailable

    try:
        return _record_request_link_in(connection, attempt_id, proposal, stage, now=now)
    except (ValueError, RuntimeError) as error:
        raise CaptureUnavailable("request correlation evidence is unavailable") from error
