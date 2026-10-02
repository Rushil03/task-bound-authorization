"""Authenticated internal API. Agent-facing admission/release belongs to the gateway."""

import sqlite3
from typing import Literal

from fastapi import FastAPI, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES
from least_privilege_agent.contracts.metadata import MetadataRequest
from least_privilege_agent.contracts.protocol import OperationIntent
from least_privilege_agent.contracts.serialization import WireError, canonical_bytes, parse_wire

from .admin import Administration, ResetRequest, StopRequest
from .auth import ADMIN, GATEWAY, METADATA, Credentials, InvalidCredential
from .database import ID_ADAPTER, MissingRun, StateConflict
from .engine import Engine
from .models import Fixture


class RequestFailure(ValueError):
    def __init__(self, status, code):
        self.status = status
        self.code = code


def response(value, status=200):
    return Response(
        content=canonical_bytes(value),
        status_code=status,
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


def create_app(
    engine: Engine,
    credentials: Credentials,
    *,
    listener_plane: Literal["combined", "execution", "control"] = "combined",
) -> FastAPI:
    if listener_plane not in {"combined", "execution", "control"}:
        raise ValueError("invalid tool listener plane")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    administration = Administration(engine.database, clock=engine.clock)

    def route(method, path, plane):
        if listener_plane in {"combined", plane}:
            return getattr(app, method)(path)
        return lambda endpoint: endpoint

    def authenticate(request, audience, *, run_id=None):
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            raise InvalidCredential("invalid credential")
        parts = values[0].split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise InvalidCredential("invalid credential")
        claims = credentials.authenticate(parts[1], audience)
        if run_id is not None and claims.run_id != run_id:
            raise InvalidCredential("invalid credential")
        return claims

    async def body(request, schema):
        if request.headers.getlist("content-type") != ["application/json"]:
            raise RequestFailure(415, "unsupported_media_type")
        if request.headers.getlist("content-encoding"):
            raise RequestFailure(415, "unsupported_content_encoding")
        lengths = request.headers.getlist("content-length")
        if len(lengths) > 1 or (lengths and not lengths[0].isascii()):
            raise RequestFailure(400, "invalid_length")
        if lengths and (
            len(lengths[0]) > 5 or not lengths[0].isdigit() or int(lengths[0]) > MAX_WIRE_BYTES
        ):
            raise RequestFailure(413, "request_too_large")
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                raise RequestFailure(413, "request_too_large")
            raw.extend(chunk)
        if lengths and int(lengths[0]) != len(raw):
            raise RequestFailure(400, "invalid_length")
        return parse_wire(schema, bytes(raw))

    async def operation(method, *args, **kwargs):
        try:
            return response(await run_in_threadpool(method, *args, **kwargs))
        except StateConflict, MissingRun, ValidationError, WireError:
            raise
        except Exception:
            # The gateway reconciles by ID. Never echo fault details or suggest a new operation.
            return response(
                {"status": "outcome_unknown", "do_not_retry_as_new_operation": True}, 503
            )

    @app.exception_handler(InvalidCredential)
    async def invalid_credential(request, exc):
        return response({"status": "invalid_credential"}, 401)

    @app.exception_handler(RequestFailure)
    async def request_failure(request, exc):
        return response({"status": exc.code}, exc.status)

    @app.exception_handler(ValidationError)
    @app.exception_handler(WireError)
    async def invalid_request(request, exc):
        # Never echo Pydantic inputs or validation contexts containing protected data.
        return response({"status": "invalid_request"}, 422)

    @app.exception_handler(StateConflict)
    async def conflict(request, exc):
        return response({"status": "conflict"}, 409)

    @app.exception_handler(MissingRun)
    async def missing_run(request, exc):
        return response({"status": "unknown_run"}, 404)

    @app.exception_handler(sqlite3.Error)
    async def database_unavailable(request, exc):
        return response({"status": "outcome_unknown", "do_not_retry_as_new_operation": True}, 503)

    @app.get("/health")
    async def health():
        return response({"status": "ready"})

    @route("post", "/v1/operations", "execution")
    async def execute(request: Request):
        claims = authenticate(request, GATEWAY)
        intent = await body(request, OperationIntent)
        if claims.run_id != intent.proposal.authority.run_id:
            raise InvalidCredential("invalid credential")
        return await operation(engine.execute, intent)

    @route("post", "/v1/metadata", "control")
    async def metadata(request: Request):
        claims = authenticate(request, METADATA)
        selection = await body(request, MetadataRequest)
        return await operation(engine.database.metadata, claims.run_id, selection)

    @route("get", "/v1/operations/{operation_id}", "execution")
    async def receipt(operation_id: str, request: Request):
        claims = authenticate(request, GATEWAY)
        ID_ADAPTER.validate_python(operation_id)
        result = await run_in_threadpool(engine.receipt, claims.run_id, operation_id)
        if result is None:
            return response(
                {"status": "outcome_unknown", "do_not_retry_as_new_operation": True}, 404
            )
        return response(result)

    @route("post", "/v1/operations/{operation_id}/seal", "execution")
    async def seal(operation_id: str, request: Request):
        claims = authenticate(request, GATEWAY)
        intent = await body(request, OperationIntent)
        if (
            claims.run_id != intent.proposal.authority.run_id
            or operation_id != intent.proposal.operation_id
        ):
            raise InvalidCredential("invalid credential")
        return await operation(engine.seal, intent)

    @route("post", "/v1/runs/{run_id}/seed", "control")
    async def seed(run_id: str, request: Request):
        authenticate(request, ADMIN, run_id=run_id)
        ID_ADAPTER.validate_python(run_id)
        fixture = await body(request, Fixture)
        await run_in_threadpool(engine.database.seed, run_id, fixture)
        return response(
            {"schema_version": 1, "run_id": run_id, "fixture_hash": fixture.fixture_hash}, 201
        )

    @route("post", "/v1/runs/{run_id}/stop", "control")
    async def stop(run_id: str, request: Request):
        authenticate(request, ADMIN, run_id=run_id)
        stop_request = await body(request, StopRequest)
        return response(await run_in_threadpool(administration.stop, run_id, stop_request))

    @route("post", "/v1/runs/{run_id}/reset", "control")
    async def reset(run_id: str, request: Request):
        claims = authenticate(request, ADMIN, run_id=run_id)
        reset_request = await body(request, ResetRequest)
        return await operation(administration.reset, run_id, reset_request, actor=claims.sub)

    @route("get", "/v1/runs/{run_id}/archive", "control")
    async def archive(run_id: str, request: Request):
        authenticate(request, ADMIN, run_id=run_id)
        return response(await run_in_threadpool(administration.archive, run_id))

    return app
