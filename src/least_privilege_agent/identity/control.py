"""Authenticated controller task-creation API; no agent-facing credential issuance."""

import base64
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

import jwt
from fastapi import FastAPI, Request
from pydantic import Field, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Epoch,
    Identifier,
    ResourceID,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.metadata import MetadataRequest, MetadataResponse
from least_privilege_agent.contracts.protocol import TrustedTaskInput
from least_privilege_agent.contracts.serialization import (
    WireError,
    canonical_bytes,
    decode_json,
    parse_wire,
)
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.compile import TaskCompilationDenied, compile_task
from least_privilege_agent.identity.derivation import ScopeDerivationError, resolve_links
from least_privilege_agent.identity.initiation import (
    InitiationDenied,
    WorkflowStartRule,
    authorize_initiation,
)
from least_privilege_agent.identity.store import ControlConflict, ControlCorrupt, ControlStore
from least_privilege_agent.identity.workflows import WorkflowCatalog, WorkflowCatalogError

MAX_CONTROLLER_TOKEN_BYTES = 4096
MAX_CONTROLLER_LIFETIME = 300


class InvalidControllerCredential(ValueError):
    pass


class ControllerClaims(StrictModel):
    iss: str = Field(min_length=1, max_length=256)
    aud: Literal["lpa-controller"]
    sub: Identifier
    run_id: Identifier
    jti: Identifier
    token_use: Literal["controller"]
    iat: Epoch
    nbf: Epoch
    exp: Epoch


@dataclass(frozen=True)
class ControllerKey:
    key_id: str
    secret: bytes = field(repr=False)

    def __post_init__(self):
        if not self.key_id or not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("controller key needs an ID and at least 32 secret bytes")


class ControllerCredentials:
    def __init__(self, *, issuer: str, key: ControllerKey, clock=None):
        if not issuer or len(issuer) > 256:
            raise ValueError("controller issuer is required")
        self.issuer = issuer
        self.key = key
        self.clock = clock or (lambda: int(time.time()))

    def authenticate(self, token: str) -> ControllerClaims:
        try:
            if (
                not isinstance(token, str)
                or not token.isascii()
                or len(token) > MAX_CONTROLLER_TOKEN_BYTES
            ):
                raise InvalidControllerCredential("invalid controller credential")
            segments = token.split(".")
            if len(segments) != 3 or any(not segment for segment in segments):
                raise InvalidControllerCredential("invalid controller credential")

            def decoded(segment):
                return base64.b64decode(
                    segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
                )

            header = decode_json(decoded(segments[0]))
            claims = parse_wire(ControllerClaims, decoded(segments[1]))
            if header != {
                "alg": "HS256",
                "typ": "lpa-controller+jwt",
                "kid": self.key.key_id,
            }:
                raise InvalidControllerCredential("invalid controller credential")
            jwt.decode(
                token,
                self.key.secret,
                algorithms=["HS256"],
                issuer=self.issuer,
                audience="lpa-controller",
                options={
                    "require": [
                        "iss",
                        "aud",
                        "sub",
                        "run_id",
                        "jti",
                        "token_use",
                        "iat",
                        "nbf",
                        "exp",
                    ],
                    "strict_aud": True,
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
            now = self.clock()
            if not claims.iat <= claims.nbf <= now < claims.exp:
                raise InvalidControllerCredential("invalid controller credential")
            if not 0 < claims.exp - claims.iat <= MAX_CONTROLLER_LIFETIME:
                raise InvalidControllerCredential("invalid controller credential")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidControllerCredential("invalid controller credential") from exc


class TaskCreateCommand(VersionedModel):
    command_id: Identifier
    workflow_id: Identifier
    source_request: ResourceID


class TaskCreateResult(VersionedModel):
    task_id: Identifier
    run_id: Identifier
    status: Literal["CREATED"]
    expires_at: Epoch


class Controller:
    def __init__(
        self,
        *,
        store: ControlStore,
        principals: PrincipalCatalog,
        workflows: WorkflowCatalog,
        fetch_metadata: Callable[[str, MetadataRequest], MetadataResponse],
        clock=None,
        task_id_factory=None,
    ):
        self.store = store
        self.principals = parse_wire(PrincipalCatalog, canonical_bytes(principals))
        self.workflows = parse_wire(WorkflowCatalog, canonical_bytes(workflows))
        self.fetch_metadata = fetch_metadata
        self.clock = clock or (lambda: int(time.time()))
        self.task_id_factory = task_id_factory or (lambda: "task-" + uuid4().hex)

    def create(self, claims: ControllerClaims, command: TaskCreateCommand) -> TaskCreateResult:
        claims = parse_wire(ControllerClaims, canonical_bytes(claims))
        command = parse_wire(TaskCreateCommand, canonical_bytes(command))
        run, assignment = self.store.context(claims.run_id)
        request = TrustedTaskInput(
            run_id=run.run_id,
            user_id=run.user_id,
            agent_id=run.agent_id,
            workflow_id=command.workflow_id,
            source_request=command.source_request,
        )
        policy = self.workflows.policy(request.workflow_id)
        authorize_initiation(
            request,
            run,
            assignment,
            WorkflowStartRule(
                workflow_id=policy.workflow_id,
                allowed_start_roles=policy.allowed_start_roles,
            ),
            self.principals,
        )
        prior = self.store.retry(
            run,
            assignment,
            command.command_id,
            request,
            claims.sub,
            self.principals.catalog_hash,
            self.workflows.catalog_hash,
        )
        if prior is None:
            links = resolve_links(
                request, lambda selection: self.fetch_metadata(run.run_id, selection)
            )
            bundle = compile_task(
                request,
                run,
                assignment,
                self.principals,
                self.workflows,
                links,
                authenticated_creator=claims.sub,
                created_at=self.clock(),
                task_id=self.task_id_factory(),
            )
            prior = self.store.create(command.command_id, bundle)
        return TaskCreateResult(
            task_id=prior.task.task_id,
            run_id=prior.task.run_id,
            status="CREATED",
            expires_at=prior.task.expires_at,
        )


def create_control_app(controller: Controller, credentials: ControllerCredentials) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def response(value, status=200):
        return Response(
            content=canonical_bytes(value),
            status_code=status,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    @app.post("/v1/control/tasks")
    async def create_task(request: Request):
        try:
            values = request.headers.getlist("authorization")
            if len(values) != 1:
                raise InvalidControllerCredential("invalid controller credential")
            parts = values[0].split(" ")
            if len(parts) != 2 or parts[0].lower() != "bearer":
                raise InvalidControllerCredential("invalid controller credential")
            claims = credentials.authenticate(parts[1])
            if request.headers.getlist("content-type") != ["application/json"]:
                return response({"status": "unsupported_media_type"}, 415)
            if request.headers.getlist("content-encoding"):
                return response({"status": "unsupported_content_encoding"}, 415)
            lengths = request.headers.getlist("content-length")
            if len(lengths) > 1 or (
                lengths
                and (
                    not lengths[0].isascii()
                    or not lengths[0].isdigit()
                    or len(lengths[0]) > 5
                    or int(lengths[0]) > MAX_WIRE_BYTES
                )
            ):
                return response({"status": "invalid_length"}, 400)
            raw = bytearray()
            async for chunk in request.stream():
                if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                    return response({"status": "request_too_large"}, 413)
                raw.extend(chunk)
            if lengths and int(lengths[0]) != len(raw):
                return response({"status": "invalid_length"}, 400)
            command = parse_wire(TaskCreateCommand, bytes(raw))
            result = await run_in_threadpool(controller.create, claims, command)
            return response(result, 201)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except (
            ControlConflict,
            InitiationDenied,
            TaskCompilationDenied,
            ScopeDerivationError,
            WorkflowCatalogError,
        ):
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    return app
