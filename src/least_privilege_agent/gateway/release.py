"""Mode-specific release authorization and durable single-use response emission."""

import sqlite3
from dataclasses import dataclass
from uuid import uuid4

from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import Identifier
from least_privilege_agent.contracts.protocol import ActionResponse, Disclosure
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import lookup_state_in
from least_privilege_agent.gateway.release_context import record_release_context_in
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.store import ControlStore
from least_privilege_agent.identity.workflows import WorkflowCatalog
from least_privilege_agent.policy.binding import (
    GatewayPolicySnapshot,
    PolicyDrift,
    verify_run_policy,
    verify_task_policy,
)
from least_privilege_agent.policy.risk import RiskPolicy


class ReleaseUnavailable(ValueError):
    """The operation has no terminal protected result to authorize."""


class DisclosureCorrupt(RuntimeError):
    """Recorded disclosure accounting cannot be trusted."""


@dataclass(frozen=True)
class AuthorizedRelease:
    """Opaque, single-use grant; protected payload stays in the control store."""

    authorization_id: Identifier
    operation_id: Identifier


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


def _claim_mode_matches(claims, authority, *, baseline: bool) -> bool:
    if baseline:
        return (
            authority.configuration in ("BROAD", "STATIC_ROLE")
            and claims.configuration == authority.configuration
        )
    return authority.configuration == "TASK_BOUND" and claims.task_id == authority.task_id


def _validate_baseline_release_in(
    control, credentials, token, connection, proposal, workflows, risk_policy, snapshot
) -> None:
    credentials.validate_baseline_in(token, connection)
    authority = proposal.authority
    run, assignment, state = control.current_run_in(connection, authority.run_id)
    bundle = control.task_for_assignment_in(connection, assignment)
    verify_run_policy(run, snapshot, workflows, risk_policy)
    action = proposal.action
    if (
        not run.active
        or not assignment.active
        or run.configuration != authority.configuration
        or run.user_id != authority.user_id
        or run.agent_id != authority.agent_id
        or run.policy_hash != authority.policy_hash
        or state.run_epoch != authority.principal_epoch
        or assignment.workflow_id != authority.workflow_id
        or bundle.task.task_id != authority.task_id
        or authority.task_epoch != 0
        or (action.tool, action.action) not in credentials.principals.base_entitlements(run)
    ):
        raise InvalidAgentCredential("baseline release authority changed")


def _authorize_release(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    operation_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    baseline: bool,
    request_attempt_id: Identifier | None = None,
) -> tuple[AuthorizedRelease | ActionResponse, Disclosure]:
    """Recheck current mode-specific authority for every release, including cached receipts.

    A successful authorization returns no protected result. A separate emission
    attempt must recheck authority and consume the grant before returning data.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and release stores must match")
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    claims = (
        credentials.authenticate_baseline(token)
        if baseline
        else credentials.authenticate_task(token)
    )
    with control.transaction() as connection:
        admission = lookup_admission_in(connection, operation_id)
        if admission is None:
            raise ReleaseUnavailable("operation has no admission")
        intent = admission.intent
        authority = intent.proposal.authority
        if (
            claims.run_id != authority.run_id
            or not _claim_mode_matches(claims, authority, baseline=baseline)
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
            if baseline:
                _validate_baseline_release_in(
                    control,
                    credentials,
                    token,
                    connection,
                    intent.proposal,
                    workflows,
                    risk_policy,
                    snapshot,
                )
                allowed = True
            else:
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
            record_release_context_in(
                control,
                connection,
                event,
                request_attempt_id,
                authorization_id=None,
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
        record_release_context_in(control, connection, event, request_attempt_id)
        return (
            AuthorizedRelease(authorization_id=event.disclosure_id, operation_id=operation_id),
            event,
        )


def _verified_authorization_in(
    connection: sqlite3.Connection, authorization_id: Identifier
) -> tuple[Disclosure, Identifier]:
    row = connection.execute(
        "SELECT * FROM disclosure_events WHERE disclosure_id=?", (authorization_id,)
    ).fetchone()
    if row is None:
        raise ReleaseUnavailable("release authorization is missing")
    try:
        event = parse_wire(Disclosure, row["payload"])
        if (
            event.stage != "RELEASE_AUTHORIZED"
            or event.disclosure_id != authorization_id
            or event.operation_id != row["operation_id"]
            or digest(event) != row["payload_digest"]
        ):
            raise DisclosureCorrupt("release authorization is invalid")
        return event, row["task_id"]
    except ValueError as error:
        raise DisclosureCorrupt("stored release authorization is invalid") from error


def _verify_emissions_in(connection: sqlite3.Connection, task_id: Identifier) -> None:
    for row in connection.execute("SELECT * FROM response_emissions WHERE task_id=?", (task_id,)):
        try:
            event = parse_wire(Disclosure, row["payload"])
            authorization, authorized_task = _verified_authorization_in(
                connection, row["authorization_id"]
            )
            if (
                event.stage not in ("RESPONSE_EMITTED", "RESULT_WITHHELD")
                or event.disclosure_id != row["disclosure_id"]
                or event.operation_id != row["operation_id"]
                or digest(event) != row["payload_digest"]
                or authorized_task != task_id
                or event.run_id != authorization.run_id
                or event.operation_id != authorization.operation_id
                or event.recorded_at < authorization.recorded_at
            ):
                raise DisclosureCorrupt("emission differs from release authorization")
            if event.stage == "RESPONSE_EMITTED" and (
                event.result_digest != authorization.result_digest
                or event.authorized_bytes != authorization.authorized_bytes
            ):
                raise DisclosureCorrupt("emission result differs from authorization")
            if event.stage == "RESULT_WITHHELD":
                withheld = connection.execute(
                    "SELECT payload,payload_digest FROM disclosure_events WHERE disclosure_id=?",
                    (event.disclosure_id,),
                ).fetchone()
                if (
                    withheld is None
                    or withheld["payload_digest"] != digest(event)
                    or withheld["payload"] != canonical_bytes(event)
                ):
                    raise DisclosureCorrupt("withheld attempt lacks durable disclosure")
        except ValueError as error:
            raise DisclosureCorrupt("stored emission is invalid") from error


def _emit_result(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    authorization_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    baseline: bool,
    request_attempt_id: Identifier | None = None,
) -> tuple[ActionResponse, Disclosure]:
    """Record one emission attempt before returning a protected response.

    RESPONSE_EMITTED is not proof the client or harness received any bytes.
    A second attempt needs a fresh release authorization and disclosure charge.
    """
    if control.path.resolve() != credentials.store.path.resolve():
        raise ValueError("credential and release stores must match")
    authorization_id = TypeAdapter(Identifier).validate_python(authorization_id, strict=True)
    claims = (
        credentials.authenticate_baseline(token)
        if baseline
        else credentials.authenticate_task(token)
    )
    with control.transaction() as connection:
        authorization, task_id = _verified_authorization_in(connection, authorization_id)
        admission = lookup_admission_in(connection, authorization.operation_id)
        if admission is None:
            raise DisclosureCorrupt("release authorization lacks admission")
        authority = admission.intent.proposal.authority
        if (
            claims.run_id != authority.run_id
            or not _claim_mode_matches(claims, authority, baseline=baseline)
            or claims.sub != authority.agent_id
            or claims.user_id != authority.user_id
            or task_id != authority.task_id
        ):
            raise InvalidAgentCredential("credential belongs to another release")
        _prior_authorized_bytes(connection, task_id)
        _verify_emissions_in(connection, task_id)
        if connection.execute(
            "SELECT 1 FROM response_emissions WHERE authorization_id=?", (authorization_id,)
        ).fetchone():
            raise ReleaseUnavailable("release authorization was already used")
        state = lookup_state_in(connection, authorization.operation_id)
        receipt = state.receipt
        if (
            receipt is None
            or receipt.outcome != "COMMITTED"
            or authorization.result_digest != digest(receipt.result)
            or authorization.authorized_bytes != receipt.result_bytes
        ):
            raise DisclosureCorrupt("release authorization differs from receipt")
        now = credentials.clock()
        try:
            if baseline:
                _validate_baseline_release_in(
                    control,
                    credentials,
                    token,
                    connection,
                    admission.intent.proposal,
                    workflows,
                    risk_policy,
                    snapshot,
                )
            else:
                credentials.validate_task_in(token, connection, task_id)
                bundle, _, _ = control.current_task_in(connection, task_id, now=now)
                verify_task_policy(bundle, snapshot, workflows, risk_policy)
        except InvalidAgentCredential, PolicyDrift:
            event = _record(
                connection,
                authorization.operation_id,
                task_id,
                stage="RESULT_WITHHELD",
                now=now,
            )
            connection.execute(
                "INSERT INTO response_emissions VALUES(?,?,?,?,?,?)",
                (
                    authorization_id,
                    event.disclosure_id,
                    event.operation_id,
                    task_id,
                    canonical_bytes(event),
                    digest(event),
                ),
            )
            record_release_context_in(
                control,
                connection,
                event,
                request_attempt_id,
                authorization_id=authorization_id,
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
        event = Disclosure(
            disclosure_id=str(uuid4()),
            run_id=authority.run_id,
            operation_id=authorization.operation_id,
            stage="RESPONSE_EMITTED",
            recorded_at=now,
            result_digest=authorization.result_digest,
            authorized_bytes=authorization.authorized_bytes,
        )
        connection.execute(
            "INSERT INTO response_emissions VALUES(?,?,?,?,?,?)",
            (
                authorization_id,
                event.disclosure_id,
                event.operation_id,
                task_id,
                canonical_bytes(event),
                digest(event),
            ),
        )
        record_release_context_in(
            control, connection, event, request_attempt_id, authorization_id=authorization_id
        )
        return (
            ActionResponse(
                status="executed",
                stage="result_release",
                tool_attempt_id=admission.decision.tool_attempt_id,
                operation_id=authorization.operation_id,
                decision_id=admission.decision.decision_id,
                result=receipt.result,
                reason_codes=(
                    ("business_action_failed", receipt.reason)
                    if receipt.reason != "executed"
                    else ()
                ),
                do_not_retry_as_new_operation=receipt.reason != "executed",
            ),
            event,
        )


def authorize_task_release(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    operation_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    request_attempt_id: Identifier | None = None,
) -> tuple[AuthorizedRelease | ActionResponse, Disclosure]:
    """Authorize each task release with current authority and cumulative disclosure bounds."""
    return _authorize_release(
        control,
        credentials,
        token,
        operation_id,
        workflows,
        risk_policy,
        snapshot,
        baseline=False,
        request_attempt_id=request_attempt_id,
    )


def record_unreleased_result(
    control: ControlStore,
    operation_id: Identifier,
    *,
    now: int,
    request_attempt_id: Identifier | None = None,
) -> ActionResponse:
    """Record withholding after a committed effect when transport authority has ended."""
    operation_id = TypeAdapter(Identifier).validate_python(operation_id, strict=True)
    with control.transaction() as connection:
        admission = lookup_admission_in(connection, operation_id)
        if admission is None:
            raise ReleaseUnavailable("operation has no admission")
        state = lookup_state_in(connection, operation_id)
        if state.receipt is None or state.receipt.outcome != "COMMITTED":
            raise ReleaseUnavailable("operation has no committed result")
        task_id = admission.intent.proposal.authority.task_id
        _prior_authorized_bytes(connection, task_id)
        event = _record(connection, operation_id, task_id, stage="RESULT_WITHHELD", now=now)
        record_release_context_in(control, connection, event, request_attempt_id)
        return ActionResponse(
            status="result_withheld",
            stage="result_release",
            tool_attempt_id=admission.decision.tool_attempt_id,
            do_not_retry_as_new_operation=True,
        )


def authorize_baseline_release(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    operation_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    request_attempt_id: Identifier | None = None,
) -> tuple[AuthorizedRelease | ActionResponse, Disclosure]:
    """Authorize baseline output with current service/role authority."""
    return _authorize_release(
        control,
        credentials,
        token,
        operation_id,
        workflows,
        risk_policy,
        snapshot,
        baseline=True,
        request_attempt_id=request_attempt_id,
    )


def emit_task_result(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    authorization_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    request_attempt_id: Identifier | None = None,
) -> tuple[ActionResponse, Disclosure]:
    """Consume a task release grant under a fresh current-authority check."""
    return _emit_result(
        control,
        credentials,
        token,
        authorization_id,
        workflows,
        risk_policy,
        snapshot,
        baseline=False,
        request_attempt_id=request_attempt_id,
    )


def emit_baseline_result(
    control: ControlStore,
    credentials: AgentCredentials,
    token: str,
    authorization_id: Identifier,
    workflows: WorkflowCatalog,
    risk_policy: RiskPolicy,
    snapshot: GatewayPolicySnapshot,
    *,
    request_attempt_id: Identifier | None = None,
) -> tuple[ActionResponse, Disclosure]:
    """Consume a baseline grant after rechecking current credentials and service/role authority."""
    return _emit_result(
        control,
        credentials,
        token,
        authorization_id,
        workflows,
        risk_policy,
        snapshot,
        baseline=True,
        request_attempt_id=request_attempt_id,
    )
