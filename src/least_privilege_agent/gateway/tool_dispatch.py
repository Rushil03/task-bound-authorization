"""Durable gateway dispatch and same-operation tool reconciliation."""

import time
from collections.abc import Callable

import httpx
from pydantic import TypeAdapter

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Epoch, Identifier
from least_privilege_agent.contracts.protocol import OperationIntent, Receipt
from least_privilege_agent.contracts.serialization import WireError, canonical_bytes, parse_wire
from least_privilege_agent.gateway.admissions import lookup_admission_in
from least_privilege_agent.gateway.recovery_state import (
    OperationState,
    RecoveryConflict,
    lookup_state_in,
    mark_unknown_in,
    record_terminal_in,
    start_dispatch_in,
    start_expired_seal_in,
)
from least_privilege_agent.identity.store import ControlStore


class ToolOutcomeUnknown(RuntimeError):
    """No matching terminal receipt was obtained; retain the run barrier."""


class ToolClient:
    """Internal tool HTTP adapter; credentials come only from trusted gateway wiring."""

    def __init__(
        self,
        client: httpx.Client,
        token_for_run: Callable[[Identifier], str],
        *,
        timeout_seconds: float,
    ):
        if not 0 < timeout_seconds <= 300:
            raise ValueError("a finite tool request timeout is required")
        self.client = client
        self.token_for_run = token_for_run
        self.timeout_seconds = timeout_seconds

    def _request(
        self, method: str, path: str, run_id: Identifier, intent: OperationIntent | None
    ) -> Receipt | None:
        token = self.token_for_run(run_id)
        if not isinstance(token, str) or not token or len(token) > 4096:
            raise ToolOutcomeUnknown("tool credential unavailable")
        headers = {"Authorization": f"Bearer {token}"}
        payload = None
        if intent is not None:
            headers["Content-Type"] = "application/json"
            payload = canonical_bytes(intent)
        try:
            with self.client.stream(
                method,
                path,
                headers=headers,
                content=payload,
                follow_redirects=False,
                timeout=self.timeout_seconds,
            ) as response:
                if response.status_code == 404 and method == "GET":
                    return None
                if response.status_code != 200:
                    raise ToolOutcomeUnknown("tool did not return a terminal receipt")
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                        raise ToolOutcomeUnknown("tool receipt exceeds wire limit")
                    raw.extend(chunk)
                return parse_wire(Receipt, bytes(raw))
        except (httpx.HTTPError, WireError, ValueError) as error:
            raise ToolOutcomeUnknown("tool receipt unavailable") from error

    def execute(self, intent: OperationIntent) -> Receipt:
        result = self._request("POST", "/v1/operations", intent.proposal.authority.run_id, intent)
        assert result is not None
        return result

    def receipt(self, run_id: Identifier, operation_id: Identifier) -> Receipt | None:
        return self._request("GET", f"/v1/operations/{operation_id}", run_id, None)

    def seal(self, intent: OperationIntent) -> Receipt:
        result = self._request(
            "POST",
            f"/v1/operations/{intent.proposal.operation_id}/seal",
            intent.proposal.authority.run_id,
            intent,
        )
        assert result is not None
        return result


class ToolDispatcher:
    """Never resubmit an in-flight operation; reconciliation uses lookup and seal."""

    def __init__(
        self, control: ControlStore, tool: ToolClient, *, clock: Callable[[], Epoch] | None = None
    ):
        self.control = control
        self.tool = tool
        self.clock = clock or (lambda: int(time.time()))

    def _intent_and_state(self, operation_id: Identifier) -> tuple[OperationIntent, OperationState]:
        with self.control.transaction() as connection:
            admission = lookup_admission_in(connection, operation_id)
            if admission is None:
                raise RecoveryConflict("operation has no admission")
            return admission.intent, lookup_state_in(connection, operation_id)

    def _settle(self, operation_id: Identifier, receipt: Receipt) -> OperationState:
        with self.control.transaction() as connection:
            return record_terminal_in(connection, operation_id, receipt, now=self.clock())

    def _unknown(self, operation_id: Identifier) -> OperationState:
        with self.control.transaction() as connection:
            state = lookup_state_in(connection, operation_id)
            if state.status == "TERMINAL":
                return state
            return mark_unknown_in(connection, operation_id, now=self.clock())

    def dispatch(self, operation_id: Identifier) -> OperationState:
        intent, state = self._intent_and_state(operation_id)
        if state.status != "PENDING":
            raise RecoveryConflict("operation is not pending; reconcile by ID")
        with self.control.transaction() as connection:
            now = self.clock()
            expired = now >= intent.execution_deadline
            if expired:
                start_expired_seal_in(connection, operation_id, now=now)
            else:
                start_dispatch_in(connection, operation_id, now=now)
        try:
            receipt = self.tool.seal(intent) if expired else self.tool.execute(intent)
            return self._settle(operation_id, receipt)
        except ToolOutcomeUnknown, RecoveryConflict:
            return self._unknown(operation_id)

    def reconcile(self, operation_id: Identifier) -> OperationState:
        intent, state = self._intent_and_state(operation_id)
        if state.status == "TERMINAL":
            return state
        if state.status not in ("IN_FLIGHT", "UNKNOWN"):
            raise RecoveryConflict("operation has not been dispatched")
        try:
            receipt = self.tool.receipt(state.run_id, operation_id)
            if receipt is None:
                # Only the tool service can prove the ID was never attempted; its seal is atomic.
                receipt = self.tool.seal(intent)
            return self._settle(operation_id, receipt)
        except ToolOutcomeUnknown, RecoveryConflict:
            return self._unknown(operation_id)

    def recover_run(self, run_id: Identifier) -> tuple[OperationState, ...]:
        """Inspect durable states on startup and reconcile each unresolved operation."""
        run_id = TypeAdapter(Identifier).validate_python(run_id, strict=True)
        with self.control.transaction() as connection:
            operation_ids = [
                row["operation_id"]
                for row in connection.execute(
                    "SELECT operation_id FROM admissions WHERE run_id=? ORDER BY operation_id",
                    (run_id,),
                )
                if lookup_state_in(connection, row["operation_id"]).status
                in ("IN_FLIGHT", "UNKNOWN")
            ]
        return tuple(self.reconcile(operation_id) for operation_id in operation_ids)
