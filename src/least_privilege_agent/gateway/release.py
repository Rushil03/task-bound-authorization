"""Task-bound release authorization and conservative disclosure accounting."""

import sqlite3
from uuid import uuid4

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.protocol import ActionResponse, Disclosure
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import WorkflowCatalog
from least_privilege_agent.policy.binding import (
    GatewayPolicySnapshot,
    PolicyDrift,
    verify_task_policy,
)
from least_privilege_agent.policy.risk import RiskPolicy


class ReleaseUnavailable(ValueError):
    """The operation has no terminal protected result to authorize."""


class DisclosureCorrupt(RuntimeError):
    """Recorded disclosure accounting cannot be trusted."""


def _prior_authorized_bytes(connection: sqlite3.Connection, task_id: Identifier) -> int:
    total = 0
    for row in connection.execute(
        "SELECT * FROM disclosure_events WHERE task_id=? ORDER BY rowid", (task_id,)
    ):
        try:
            event = parse_wire(Disclosure, row["payload"])
            if (
                digest(event) != row["payload_digest"]
                or event.disclosure_id != row["disclosure_id"]
                or event.operation_id != row["operation_id"]
                or event.stage not in ("RELEASE_AUTHORIZED", "RESULT_WITHHELD")
            ):
                raise DisclosureCorrupt("disclosure digest or association mismatch")
            admission = lookup_admission_in(connection, event.operation_id)
            if (
                admission is None
                or admission.intent.proposal.authority.task_id != task_id
                or admission.intent.proposal.authority.run_id != event.run_id
            ):
                raise DisclosureCorrupt("disclosure belongs to another task")
            if event.stage == "RELEASE_AUTHORIZED":
                state = lookup_state_in(connection, event.operation_id)
                receipt = state.receipt
                if (
                    receipt is None
                    or receipt.outcome != "COMMITTED"
                    or event.result_digest != digest(receipt.result)
                    or event.authorized_bytes != receipt.result_bytes
                ):
                    raise DisclosureCorrupt("disclosure differs from terminal receipt")
                total += event.authorized_bytes
        except ValueError as error:
            raise DisclosureCorrupt("stored disclosure is invalid") from error
    return total


def _record(
    connection: sqlite3.Connection,
    operation_id: Identifier,
    task_id: Identifier,
    *,
    stage: str,
    now: int,
    result=None,
    authorized_bytes: int = 0,
) -> Disclosure:
    event = Disclosure(
        disclosure_id=str(uuid4()),
        run_id=lookup_admission_in(connection, operation_id).intent.proposal.authority.run_id,
        operation_id=operation_id,
        stage=stage,
        recorded_at=now,
        result_digest=digest(result) if stage == "RELEASE_AUTHORIZED" else None,
        authorized_bytes=authorized_bytes,
    )
    connection.execute(
        "INSERT INTO disclosure_events VALUES(?,?,?,?,?)",
        (event.disclosure_id, operation_id, task_id, canonical_bytes(event), digest(event)),
    )
    return event


def authorize_task_release(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    operation_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
) -> tuple[ActionResponse, Disclosure]:
    """Recheck current task authority for every release, including cached receipts.

    The response is for trusted gateway emission. This function records authorization,
    never RESPONSE_EMITTED or HARNESS_OBSERVED, and cannot prove network delivery.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and release stores must match")
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    claims = credentials.authenticate_task(token)
    with control.transaction() as connection:
        admission = lookup_admission_in(connection, operation_id)
        if admission is None:
            raise ReleaseUnavailable("operation has no admission")
        intent = admission.intent
        authority = intent.proposal.authority
        if (
            claims.run_id != authority.run_id
            or claims.task_id != authority.task_id
            or claims.sub != authority.agent_id
            or claims.user_id != authority.user_id
        ):
            raise InvalidAgentCredential("credential belongs to another operation")
        state = lookup_state_in(connection, operation_id)
        receipt = state.receipt
        if receipt is None or receipt.outcome != "COMMITTED":
            raise ReleaseUnavailable("operation has no committed result")
        if receipt.result_bytes > intent.reservation.returned_bytes:
            raise DisclosureCorrupt("receipt exceeds admitted output reservation")
        total = _prior_authorized_bytes(connection, authority.task_id)
        now = credentials.clock()
        try:
            credentials.validate_task_in(token, connection, authority.task_id)
            bundle, _, _ = control.current_task_in(connection, authority.task_id, now=now)
            verify_task_policy(bundle, snapshot, workflows, risk_policy)
            allowed = total + receipt.result_bytes <= bundle.task.limits.disclosure_bytes
        except InvalidAgentCredential, PolicyDrift:
            allowed = False
        if not allowed:
            event = _record(
                connection,
                operation_id,
                authority.task_id,
                stage="RESULT_WITHHELD",
                now=now,
            )
            return (
                ActionResponse(
                    status="result_withheld",
                    stage="result_release",
                    tool_attempt_id=admission.decision.tool_attempt_id,
                    do_not_retry_as_new_operation=True,
                ),
                event,
            )
        event = _record(
            connection,
            operation_id,
            authority.task_id,
            stage="RELEASE_AUTHORIZED",
            now=now,
            result=receipt.result,
            authorized_bytes=receipt.result_bytes,
        )
        return (
            ActionResponse(
                status="executed",
                stage="result_release",
                tool_attempt_id=admission.decision.tool_attempt_id,
                operation_id=operation_id,
                decision_id=admission.decision.decision_id,
                result=receipt.result,
            ),
            event,
        )
