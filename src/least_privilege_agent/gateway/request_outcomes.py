"""Record prepared response metadata without claiming network delivery."""

from pydantic import model_validator

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Count,
    Digest,
    Epoch,
    Identifier,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.gateway.request_capture import (
    MAX_CAPTURE_TOTAL_BYTES,
    AttemptStart,
    CaptureUnavailable,
    retained_capture_bytes_in,
)
from least_privilege_agent.gateway.request_links import RequestLink


class PreparedResponseObservation(VersionedModel):
    tool_attempt_id: Identifier
    logical_request_id: Identifier
    recorded_at: Epoch
    response_metadata: ActionResponse
    correlation: RequestLink | None
    response_digest: Digest
    protected_result_digest: Digest | None
    protected_result_bytes: Count

    @model_validator(mode="after")
    def safe_metadata(self):
        if self.response_metadata.result is not None:
            raise ValueError("response observation must not duplicate protected content")
        if self.tool_attempt_id != self.response_metadata.tool_attempt_id:
            raise ValueError("response metadata differs from captured transport")
        if self.correlation is not None and (
            self.correlation.tool_attempt_id != self.tool_attempt_id
            or self.correlation.logical_request_id != self.logical_request_id
            or self.correlation.recorded_at > self.recorded_at
        ):
            raise ValueError("response correlation differs from captured attempt")
        if self.response_metadata.status == "executed":
            if self.protected_result_digest is None or self.protected_result_bytes == 0:
                raise ValueError("executed observation needs its result digest and byte count")
        elif self.protected_result_digest is not None or self.protected_result_bytes:
            raise ValueError("nonexecuted observation cannot claim a released result")
        return self


def record_prepared_response(control, response, *, now):
    response = parse_wire(ActionResponse, canonical_bytes(response))
    with control.transaction() as connection:
        row = connection.execute(
            "SELECT a.tool_attempt_id,a.logical_request_id,a.payload_digest,r.run_id, "
            "CASE WHEN length(a.payload)<=? THEN a.payload ELSE NULL END AS payload "
            "FROM logical_request_attempts a JOIN logical_requests r "
            "ON r.logical_request_id=a.logical_request_id WHERE a.tool_attempt_id=?",
            (MAX_WIRE_BYTES, response.tool_attempt_id),
        ).fetchone()
        if row is None:
            raise CaptureUnavailable("prepared response lacks its captured attempt")
        start = parse_wire(AttemptStart, row["payload"])
        if (
            digest(start) != row["payload_digest"]
            or start.tool_attempt_id != row["tool_attempt_id"]
            or start.logical_request_id != row["logical_request_id"]
            or now < start.started_at
        ):
            raise CaptureUnavailable("prepared response differs from captured attempt")
        links = {}
        for item in connection.execute(
            "SELECT stage,payload_digest, CASE WHEN length(payload)<=? THEN payload ELSE NULL END "
            "AS payload FROM logical_request_links WHERE tool_attempt_id=?",
            (MAX_WIRE_BYTES, response.tool_attempt_id),
        ):
            link = parse_wire(RequestLink, item["payload"])
            if (
                digest(link) != item["payload_digest"]
                or link.stage != item["stage"]
                or link.tool_attempt_id != start.tool_attempt_id
                or link.logical_request_id != start.logical_request_id
                or now < link.recorded_at
            ):
                raise CaptureUnavailable("prepared response has inconsistent correlation")
            links[link.stage] = link
        if response.operation_id is not None:
            proposal = links.get("PROPOSAL")
            if proposal is None or proposal.operation_id != response.operation_id:
                raise CaptureUnavailable("response operation lacks trusted proposal correlation")
        if response.decision_id is not None:
            policy = links.get(
                "CHALLENGE" if response.status == "approval_required" else "ADMISSION"
            )
            if (
                policy is None
                or policy.operation_id != response.operation_id
                or policy.decision_id != response.decision_id
                or response.approval_id is not None
                and policy.approval_id != response.approval_id
            ):
                raise CaptureUnavailable("response decision lacks trusted policy correlation")
        if response.status == "executed" and "ADMISSION" not in links:
            raise CaptureUnavailable("executed response lacks trusted admission correlation")
        if not start.binding_matches and links:
            raise CaptureUnavailable("incompatible attempt cannot have evidence links")
        if len({link.operation_id for link in links.values()}) > 1:
            raise CaptureUnavailable("attempt links refer to different operations")
        if response.status in ("executed", "result_withheld"):
            admission_link = links.get("ADMISSION")
            if admission_link is None:
                raise CaptureUnavailable("result response lacks its actual admission")
            admission = lookup_admission_in(connection, admission_link.operation_id)
            state = lookup_state_in(connection, admission_link.operation_id)
            if (
                admission is None
                or admission.decision.decision_id != admission_link.decision_id
                or state.status != "TERMINAL"
                or state.receipt.outcome != "COMMITTED"
            ):
                raise CaptureUnavailable("result response lacks verified terminal evidence")
            if response.status == "executed" and (
                response.decision_id != admission.decision.decision_id
                or digest(response.result) != digest(state.receipt.result)
                or len(canonical_bytes(response.result)) != state.receipt.result_bytes
            ):
                raise CaptureUnavailable("prepared result differs from terminal receipt")
        observation = PreparedResponseObservation(
            tool_attempt_id=start.tool_attempt_id,
            logical_request_id=start.logical_request_id,
            recorded_at=now,
            response_metadata=response.model_copy(update={"result": None}),
            correlation=links.get("ADMISSION") or links.get("CHALLENGE") or links.get("PROPOSAL"),
            response_digest=digest(response),
            protected_result_digest=digest(response.result)
            if response.status == "executed"
            else None,
            protected_result_bytes=len(canonical_bytes(response.result))
            if response.status == "executed"
            else 0,
        )
        raw = canonical_bytes(observation)
        if (
            retained_capture_bytes_in(connection, row["run_id"]) + len(raw)
            > MAX_CAPTURE_TOTAL_BYTES
        ):
            raise CaptureUnavailable("run response inventory exceeds collector limits")
        connection.execute(
            "INSERT INTO logical_request_responses VALUES(?,?,?)",
            (start.tool_attempt_id, raw, digest(observation)),
        )
    return observation
