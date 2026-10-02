"""Private lifecycle evidence at a release boundary, atomic with its actual event."""

from pydantic import model_validator

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Identifier, VersionedModel
from least_privilege_agent.contracts.protocol import Disclosure
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.request_capture import (
    MAX_CAPTURE_TOTAL_BYTES,
    AttemptStart,
    CaptureUnavailable,
    retained_capture_bytes_in,
)
from least_privilege_agent.gateway.request_links import RequestLink
from least_privilege_agent.identity.lifecycle import RunLifecycle, TaskLifecycle


class ReleaseContext(VersionedModel):
    tool_attempt_id: Identifier
    logical_request_id: Identifier
    event: Disclosure
    authorization_id: Identifier | None
    run: RunLifecycle
    task: TaskLifecycle

    @model_validator(mode="after")
    def consistent_boundary(self):
        if (
            self.event.stage == "HARNESS_OBSERVED"
            or self.event.run_id != self.run.run_id
            or self.task.run_id != self.run.run_id
            or self.run.updated_at > self.event.recorded_at
            or self.task.updated_at > self.event.recorded_at
            or self.event.stage == "RELEASE_AUTHORIZED"
            and self.authorization_id is not None
            or self.event.stage == "RESPONSE_EMITTED"
            and self.authorization_id is None
        ):
            raise ValueError("release lifecycle context differs from its actual boundary")
        return self


def _record_release_context_in(control, connection, event, attempt_id, *, authorization_id=None):
    if attempt_id is None:
        return  # Low-level primitives do not invent a captured transport.
    if not connection.in_transaction:
        raise CaptureUnavailable("release capture requires its event transaction")
    row = connection.execute(
        "SELECT logical_request_id,payload_digest,CASE WHEN length(payload)<=? THEN payload "
        "ELSE NULL END AS payload FROM logical_request_attempts WHERE tool_attempt_id=?",
        (MAX_WIRE_BYTES, attempt_id),
    ).fetchone()
    if row is None:
        raise CaptureUnavailable("release capture lacks its actual attempt")
    start = parse_wire(AttemptStart, row["payload"])
    link_row = connection.execute(
        "SELECT payload_digest,CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS payload "
        "FROM logical_request_links WHERE tool_attempt_id=? AND stage='ADMISSION'",
        (MAX_WIRE_BYTES, attempt_id),
    ).fetchone()
    if link_row is None:
        raise CaptureUnavailable("release capture lacks admission lineage")
    link = parse_wire(RequestLink, link_row["payload"])
    if (
        digest(start) != row["payload_digest"]
        or start.tool_attempt_id != attempt_id
        or start.logical_request_id != row["logical_request_id"]
        or not start.binding_matches
        or digest(link) != link_row["payload_digest"]
        or link.tool_attempt_id != attempt_id
        or link.logical_request_id != start.logical_request_id
        or link.stage != "ADMISSION"
        or link.operation_id != event.operation_id
        or link.recorded_at > event.recorded_at
    ):
        raise CaptureUnavailable("release capture differs from attempt admission")
    if authorization_id is not None:
        parent = connection.execute(
            "SELECT payload_digest,CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS "
            "payload FROM logical_request_releases WHERE disclosure_id=?",
            (MAX_WIRE_BYTES, authorization_id),
        ).fetchone()
        if parent is None:
            raise CaptureUnavailable("emission lacks its captured release authorization")
        context = parse_wire(ReleaseContext, parent["payload"])
        if (
            digest(context) != parent["payload_digest"]
            or context.tool_attempt_id != attempt_id
            or context.event.disclosure_id != authorization_id
            or context.event.stage != "RELEASE_AUTHORIZED"
            or context.event.operation_id != event.operation_id
            or context.event.recorded_at > event.recorded_at
        ):
            raise CaptureUnavailable("emission changed its captured release attempt")
    emission = connection.execute(
        "SELECT authorization_id,payload_digest,CASE WHEN length(payload)<=? THEN payload "
        "ELSE NULL END AS payload FROM response_emissions WHERE disclosure_id=?",
        (MAX_WIRE_BYTES, event.disclosure_id),
    ).fetchone()
    if emission is not None:
        stored = parse_wire(Disclosure, emission["payload"])
        if (
            stored != event
            or digest(stored) != emission["payload_digest"]
            or emission["authorization_id"] != authorization_id
        ):
            raise CaptureUnavailable("release capture differs from durable emission")
    elif authorization_id is not None or event.stage == "RESPONSE_EMITTED":
        raise CaptureUnavailable("release capture lacks durable emission")
    else:
        stored_row = connection.execute(
            "SELECT payload_digest,CASE WHEN length(payload)<=? THEN payload ELSE NULL END AS "
            "payload FROM disclosure_events WHERE disclosure_id=?",
            (MAX_WIRE_BYTES, event.disclosure_id),
        ).fetchone()
        if stored_row is None:
            raise CaptureUnavailable("release capture lacks durable disclosure")
        stored = parse_wire(Disclosure, stored_row["payload"])
        if stored != event or digest(stored) != stored_row["payload_digest"]:
            raise CaptureUnavailable("release capture differs from durable disclosure")

    from least_privilege_agent.gateway.admissions import lookup_admission_in

    admission = lookup_admission_in(connection, event.operation_id)
    if admission is None or admission.decision.decision_id != link.decision_id:
        raise CaptureUnavailable("release capture lacks actual admitted decision")
    _, run, task = control.current_task_in(
        connection, admission.intent.proposal.authority.task_id, now=event.recorded_at
    )
    observation = ReleaseContext(
        tool_attempt_id=attempt_id,
        logical_request_id=start.logical_request_id,
        event=event,
        authorization_id=authorization_id,
        run=run,
        task=task,
    )
    raw = canonical_bytes(observation)
    if retained_capture_bytes_in(connection, event.run_id) + len(raw) > MAX_CAPTURE_TOTAL_BYTES:
        raise CaptureUnavailable("release context exceeds retained collector limits")
    connection.execute(
        "INSERT INTO logical_request_releases VALUES(?,?,?,?)",
        (event.disclosure_id, attempt_id, raw, digest(observation)),
    )
    return observation


def record_release_context_in(control, connection, event, attempt_id, *, authorization_id=None):
    try:
        return _record_release_context_in(
            control, connection, event, attempt_id, authorization_id=authorization_id
        )
    except (ValueError, RuntimeError) as exc:
        raise CaptureUnavailable("release context cannot be verified or captured") from exc
