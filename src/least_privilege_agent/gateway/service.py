"""Bounded authenticated HTTP surface for the composed mode-specific action paths."""

import sqlite3
from collections.abc import Callable
from uuid import uuid4

from fastapi import FastAPI, Request
from pydantic import TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Identifier, PositiveCount
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.serialization import WireError, canonical_bytes, parse_wire
from least_privilege_agent.gateway.approval_state import ApprovalStateCorrupt
from least_privilege_agent.gateway.baseline_action import BaselineActionOrchestrator
from least_privilege_agent.gateway.challenges import ChallengeCorrupt
from least_privilege_agent.gateway.task_action import TaskActionOrchestrator
from least_privilege_agent.identity.credentials import InvalidAgentCredential

MAX_ACTION_RESULT_BYTES = 60_000


def _response(value: ActionResponse) -> Response:
    statuses = {
        "executed": 200,
        "approval_required": 202,
        "invalid_credential": 401,
        "denied": 403,
        "result_withheld": 403,
        "conflict": 409,
        "invalid_request": 422,
        "unavailable": 503,
        "outcome_unknown": 503,
    }
    return Response(
        canonical_bytes(value),
        status_code=statuses[value.status],
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


def _error(status: str) -> Response:
    return _response(
        ActionResponse(
            status=status,
            stage="admission",
            tool_attempt_id=str(uuid4()),
        )
    )


def create_app(
    orchestrator: TaskActionOrchestrator | BaselineActionOrchestrator,
    *,
    per_operation_result_bytes: PositiveCount,
    readiness: Callable[[], bool] | None = None,
) -> FastAPI:
    """Expose the common action contract; runtime wiring supplies trusted policy and tool origin."""
    per_operation_result_bytes = TypeAdapter(PositiveCount).validate_python(
        per_operation_result_bytes, strict=True
    )
    if per_operation_result_bytes > MAX_ACTION_RESULT_BYTES:
        raise ValueError("per-operation result limit exceeds safe response envelope")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    async def ready_now() -> bool:
        if readiness is None:
            return True
        try:
            return await run_in_threadpool(readiness)
        except Exception:
            return False

    if readiness is not None:

        @app.get("/ready")
        async def ready():
            available = await ready_now()
            return Response(
                canonical_bytes({"status": "ready" if available else "unavailable"}),
                status_code=200 if available else 503,
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )

    @app.post("/v1/actions/execute")
    async def execute(request: Request):
        authorization = request.headers.getlist("authorization")
        if len(authorization) != 1:
            return _error("invalid_credential")
        parts = authorization[0].split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return _error("invalid_credential")
        token = parts[1]
        try:
            # Reject unauthenticated requests before reading action bytes or key metadata.
            orchestrator.authenticate(token)
        except InvalidAgentCredential:
            return _error("invalid_credential")
        except sqlite3.Error, RuntimeError:
            return _error("unavailable")
        if not await ready_now():
            return _error("unavailable")
        keys = request.headers.getlist("idempotency-key")
        try:
            if len(keys) != 1:
                raise ValueError("one idempotency key is required")
            idempotency_key = TypeAdapter(Identifier).validate_python(keys[0], strict=True)
            if request.headers.getlist("content-type") != ["application/json"]:
                raise ValueError("application/json is required")
            if request.headers.getlist("content-encoding"):
                raise ValueError("content encoding is unsupported")
            lengths = request.headers.getlist("content-length")
            if len(lengths) > 1 or (
                lengths
                and (not lengths[0].isascii() or not lengths[0].isdigit() or len(lengths[0]) > 5)
            ):
                raise ValueError("invalid content length")
            if lengths and int(lengths[0]) > MAX_WIRE_BYTES:
                raise ValueError("request exceeds wire limit")
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                    raise ValueError("request exceeds wire limit")
                raw.extend(chunk)
            if lengths and int(lengths[0]) != len(raw):
                raise ValueError("content length differs from body")
            action = parse_wire(ACTION_ADAPTER, bytes(raw))
        except ValueError, ValidationError, WireError:
            return _error("invalid_request")
        result = await run_in_threadpool(
            orchestrator.execute,
            token,
            idempotency_key,
            action,
            max_result_bytes=per_operation_result_bytes,
        )
        return _response(result)

    if isinstance(orchestrator, TaskActionOrchestrator):

        @app.get("/v1/approvals/{approval_id}")
        async def approval_status(request: Request, approval_id: str):
            authorization = request.headers.getlist("authorization")
            if len(authorization) != 1:
                return Response(status_code=401, headers={"Cache-Control": "no-store"})
            parts = authorization[0].split(" ")
            if len(parts) != 2 or parts[0].lower() != "bearer":
                return Response(status_code=401, headers={"Cache-Control": "no-store"})
            try:
                valid_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
                status = await run_in_threadpool(orchestrator.approval_status, parts[1], valid_id)
            except InvalidAgentCredential:
                return Response(status_code=401, headers={"Cache-Control": "no-store"})
            except ValidationError:
                return Response(status_code=404, headers={"Cache-Control": "no-store"})
            except ApprovalStateCorrupt, ChallengeCorrupt, sqlite3.Error:
                return Response(status_code=503, headers={"Cache-Control": "no-store"})
            if status is None:
                return Response(status_code=404, headers={"Cache-Control": "no-store"})
            return Response(
                canonical_bytes({"schema_version": 1, "status": status}),
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )

    return app
