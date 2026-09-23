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
from least_privilege_agent.identity.credentials import AgentCredentials, InvalidAgentCredential
from least_privilege_agent.identity.derivation import ScopeDerivationError, resolve_links
from least_privilege_agent.identity.initiation import (
    InitiationDenied,
    WorkflowStartRule,
    authorize_initiation,
)
from least_privilege_agent.identity.lifecycle import (
    LifecycleDenied,
    RunLifecycle,
    RunStop,
    TaskLifecycle,
    TaskTransition,
)
from least_privilege_agent.identity.store import ControlConflict, ControlCorrupt, ControlStore
from least_privilege_agent.identity.workflows import WorkflowCatalog, WorkflowCatalogError

MAX_CONTROLLER_TOKEN_BYTES = 4096
MAX_CONTROLLER_LIFETIME = 300


class InvalidControllerCredential(ValueError):
    pass


class ControlRequestError(ValueError):
    def __init__(self, status: str, code: int):
        super().__init__(status)
        self.status = status
        self.code = code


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


class TaskCredentialRequest(VersionedModel):
    task_id: Identifier


class BaselineCredentialRequest(VersionedModel):
    run_id: Identifier


class AgentCredentialResult(VersionedModel):
    token: str = Field(min_length=1, max_length=MAX_CONTROLLER_TOKEN_BYTES, repr=False)


class Controller:
    def __init__(
        self,
        *,
        store: ControlStore,
        principals: PrincipalCatalog,
        workflows: WorkflowCatalog,
        fetch_metadata: Callable[[str, MetadataRequest], MetadataResponse],
        agent_credentials: AgentCredentials | None = None,
        clock=None,
        task_id_factory=None,
    ):
        self.store = store
        self.principals = parse_wire(PrincipalCatalog, canonical_bytes(principals))
        self.workflows = parse_wire(WorkflowCatalog, canonical_bytes(workflows))
        self.fetch_metadata = fetch_metadata
        if agent_credentials is not None and (
            agent_credentials.principals.catalog_hash != self.principals.catalog_hash
            or agent_credentials.store is not self.store
        ):
            raise ValueError("controller and agent issuer must share control state and principals")
        self.agent_credentials = agent_credentials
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

    def transition(self, claims: ControllerClaims, command: TaskTransition) -> TaskLifecycle:
        claims = parse_wire(ControllerClaims, canonical_bytes(claims))
        command = parse_wire(TaskTransition, canonical_bytes(command))
        run, state = self.store.lifecycle(command.task_id)
        if run.run_id != claims.run_id or state.run_id != claims.run_id:
            raise ControlConflict("task is outside credential run")
        now = self.clock()
        self.store.transition(command, actor=claims.sub, now=now)
        return self.store.lifecycle_at(command.task_id, now=now)[1]

    def stop_run(self, claims: ControllerClaims, command: RunStop) -> RunLifecycle:
        claims = parse_wire(ControllerClaims, canonical_bytes(claims))
        command = parse_wire(RunStop, canonical_bytes(command))
        if command.run_id != claims.run_id:
            raise ControlConflict("run is outside credential scope")
        return self.store.stop_run(command, actor=claims.sub, now=self.clock())

    def issue_task_credential(
        self, claims: ControllerClaims, command: TaskCredentialRequest
    ) -> AgentCredentialResult:
        claims = parse_wire(ControllerClaims, canonical_bytes(claims))
        command = parse_wire(TaskCredentialRequest, canonical_bytes(command))
        if self.agent_credentials is None:
            raise ControlCorrupt("agent credential issuer is not configured")
        run, _ = self.store.lifecycle(command.task_id)
        if run.run_id != claims.run_id:
            raise ControlConflict("task is outside credential run")
        return AgentCredentialResult(token=self.agent_credentials.issue_task(command.task_id))

    def issue_baseline_credential(
        self, claims: ControllerClaims, command: BaselineCredentialRequest
    ) -> AgentCredentialResult:
        claims = parse_wire(ControllerClaims, canonical_bytes(claims))
        command = parse_wire(BaselineCredentialRequest, canonical_bytes(command))
        if self.agent_credentials is None:
            raise ControlCorrupt("agent credential issuer is not configured")
        if command.run_id != claims.run_id:
            raise ControlConflict("run is outside credential scope")
        return AgentCredentialResult(token=self.agent_credentials.issue_baseline(command.run_id))


def create_control_app(controller: Controller, credentials: ControllerCredentials) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def response(value, status=200):
        return Response(
            content=canonical_bytes(value),
            status_code=status,
            media_type="application/json",
            headers={"Cache-Control": "no-store"},
        )

    def authenticate(request: Request) -> ControllerClaims:
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            raise InvalidControllerCredential("invalid controller credential")
        parts = values[0].split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise InvalidControllerCredential("invalid controller credential")
        return credentials.authenticate(parts[1])

    async def parse_command(request: Request, model):
        if request.headers.getlist("content-type") != ["application/json"]:
            raise ControlRequestError("unsupported_media_type", 415)
        if request.headers.getlist("content-encoding"):
            raise ControlRequestError("unsupported_content_encoding", 415)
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
            raise ControlRequestError("invalid_length", 400)
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                raise ControlRequestError("request_too_large", 413)
            raw.extend(chunk)
        if lengths and int(lengths[0]) != len(raw):
            raise ControlRequestError("invalid_length", 400)
        return parse_wire(model, bytes(raw))

    @app.post("/v1/control/tasks")
    async def create_task(request: Request):
        try:
            claims = authenticate(request)
            command = await parse_command(request, TaskCreateCommand)
            result = await run_in_threadpool(controller.create, claims, command)
            return response(result, 201)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ControlRequestError as exc:
            return response({"status": exc.status}, exc.code)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except (
            ControlConflict,
            InitiationDenied,
            TaskCompilationDenied,
            ScopeDerivationError,
            WorkflowCatalogError,
            LifecycleDenied,
        ):
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    @app.post("/v1/control/tasks/{task_id}/transition")
    async def transition_task(request: Request, task_id: str):
        try:
            claims = authenticate(request)
            command = await parse_command(request, TaskTransition)
            if command.task_id != task_id:
                raise ControlConflict("path and command task disagree")
            result = await run_in_threadpool(controller.transition, claims, command)
            return response(result)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ControlRequestError as exc:
            return response({"status": exc.status}, exc.code)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except ControlConflict, LifecycleDenied:
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    @app.post("/v1/control/runs/{run_id}/stop")
    async def stop_run(request: Request, run_id: str):
        try:
            claims = authenticate(request)
            command = await parse_command(request, RunStop)
            if command.run_id != run_id:
                raise ControlConflict("path and command run disagree")
            result = await run_in_threadpool(controller.stop_run, claims, command)
            return response(result)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ControlRequestError as exc:
            return response({"status": exc.status}, exc.code)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except ControlConflict, LifecycleDenied:
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    @app.post("/v1/control/credentials/task")
    async def issue_task_credential(request: Request):
        try:
            claims = authenticate(request)
            command = await parse_command(request, TaskCredentialRequest)
            result = await run_in_threadpool(controller.issue_task_credential, claims, command)
            return response(result)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ControlRequestError as exc:
            return response({"status": exc.status}, exc.code)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except ControlConflict, InvalidAgentCredential:
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    @app.post("/v1/control/credentials/baseline")
    async def issue_baseline_credential(request: Request):
        try:
            claims = authenticate(request)
            command = await parse_command(request, BaselineCredentialRequest)
            result = await run_in_threadpool(controller.issue_baseline_credential, claims, command)
            return response(result)
        except InvalidControllerCredential:
            return response({"status": "invalid_credential"}, 401)
        except ControlRequestError as exc:
            return response({"status": exc.status}, exc.code)
        except ValidationError, WireError:
            return response({"status": "invalid_request"}, 422)
        except ControlConflict, InvalidAgentCredential:
            return response({"status": "conflict"}, 409)
        except ControlCorrupt:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    return app
