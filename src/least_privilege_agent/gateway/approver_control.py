"""Separate authenticated control surface for reviewing HIGH-risk proposals."""

import base64
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

import jwt
from fastapi import FastAPI, Request
from pydantic import TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.responses import Response

from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Epoch,
    Identifier,
    StrictModel,
    VersionedModel,
)
from least_privilege_agent.contracts.protocol import Proposal
from least_privilege_agent.contracts.serialization import (
    WireError,
    canonical_bytes,
    decode_json,
    parse_wire,
)
from least_privilege_agent.gateway.approval_state import (
    ApprovalStateConflict,
    ApprovalStateCorrupt,
    current_approval_in,
    record_resolution_in,
)
from least_privilege_agent.gateway.challenges import ChallengeCorrupt, lookup_challenge_by_id_in
from least_privilege_agent.identity.lifecycle import LifecycleDenied
from least_privilege_agent.identity.store import ControlConflict, ControlCorrupt, ControlStore

MAX_APPROVER_TOKEN_BYTES = 4096
MAX_APPROVER_LIFETIME = 300


class InvalidApproverCredential(ValueError):
    pass


class ApproverClaims(StrictModel):
    iss: str
    aud: Literal["lpa-approver"]
    sub: Identifier
    role: Identifier
    run_id: Identifier
    jti: Identifier
    token_use: Literal["approver"]
    iat: Epoch
    nbf: Epoch
    exp: Epoch


@dataclass(frozen=True)
class ApproverKey:
    key_id: str
    secret: bytes = field(repr=False)

    def __post_init__(self):
        if not self.key_id or not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("approver key needs an ID and at least 32 secret bytes")


class ApproverCredentials:
    def __init__(self, *, issuer: str, key: ApproverKey, clock=None):
        if not issuer or len(issuer) > 256:
            raise ValueError("approver issuer is required")
        self.issuer = issuer
        self.key = key
        self.clock = clock or (lambda: int(time.time()))

    def authenticate(self, token: str) -> ApproverClaims:
        try:
            if (
                not isinstance(token, str)
                or not token.isascii()
                or len(token) > MAX_APPROVER_TOKEN_BYTES
            ):
                raise InvalidApproverCredential("invalid approver credential")
            segments = token.split(".")
            if len(segments) != 3 or any(not segment for segment in segments):
                raise InvalidApproverCredential("invalid approver credential")

            def decoded(segment):
                return base64.b64decode(
                    segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
                )

            header = decode_json(decoded(segments[0]))
            claims = parse_wire(ApproverClaims, decoded(segments[1]))
            if header != {"alg": "HS256", "typ": "lpa-approver+jwt", "kid": self.key.key_id}:
                raise InvalidApproverCredential("invalid approver credential")
            jwt.decode(
                token,
                self.key.secret,
                algorithms=["HS256"],
                issuer=self.issuer,
                audience="lpa-approver",
                options={
                    "require": [
                        "iss",
                        "aud",
                        "sub",
                        "role",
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
                raise InvalidApproverCredential("invalid approver credential")
            if not 0 < claims.exp - claims.iat <= MAX_APPROVER_LIFETIME:
                raise InvalidApproverCredential("invalid approver credential")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as error:
            raise InvalidApproverCredential("invalid approver credential") from error


class ApprovalDecisionCommand(VersionedModel):
    command_id: Identifier
    decision: Literal["APPROVED", "REJECTED"]


class ApproverControl:
    """Eligibility is an injected, current authoritative lookup, never a token-only role grant."""

    def __init__(
        self,
        *,
        store: ControlStore,
        eligible: Callable[[str, str, str], bool],
        clock=None,
    ):
        self.store = store
        self.eligible = eligible
        self.clock = clock or (lambda: int(time.time()))

    def _authorized_in(
        self,
        connection: sqlite3.Connection,
        claims: ApproverClaims,
        approval_id: str,
        *,
        require_active: bool,
    ):
        challenge = lookup_challenge_by_id_in(connection, approval_id)
        if challenge is None:
            return None
        approval = current_approval_in(connection, approval_id)
        assert approval is not None
        authority = approval.authority
        if (
            claims.run_id != authority.run_id
            or claims.role != approval.approver_role
            or claims.sub == authority.user_id
            or self.eligible(claims.sub, claims.role, authority.workflow_id) is not True
        ):
            return None
        if require_active:
            bundle, run, state = self.store.current_task_in(
                connection, authority.task_id, now=self.clock()
            )
            if (
                not run.active
                or state.status != "ACTIVE"
                or bundle.task.run_id != claims.run_id
                or bundle.task.workflow_id != authority.workflow_id
            ):
                return None
        return approval, challenge

    def review(self, claims: ApproverClaims, approval_id: str):
        with self.store.transaction() as connection:
            authorized = self._authorized_in(connection, claims, approval_id, require_active=True)
            if authorized is None:
                return None
            approval, challenge = authorized
            row = connection.execute(
                "SELECT payload FROM proposals WHERE operation_id=?", (approval.operation_id,)
            ).fetchone()
            if row is None:
                raise ChallengeCorrupt("approval proposal is missing")
            proposal = parse_wire(Proposal, row["payload"])
            return {
                "schema_version": 1,
                "approval": approval.model_dump(mode="json"),
                "decision": challenge.decision.model_dump(mode="json"),
                "proposal": proposal.model_dump(mode="json"),
            }

    def resolve(self, claims: ApproverClaims, approval_id: str, command: ApprovalDecisionCommand):
        with self.store.transaction() as connection:
            authorized = self._authorized_in(connection, claims, approval_id, require_active=False)
            if authorized is None:
                return None
            approval, _ = authorized
            if approval.status == "PENDING":
                if (
                    self._authorized_in(connection, claims, approval_id, require_active=True)
                    is None
                ):
                    return None
            return record_resolution_in(
                self.store,
                connection,
                approval_id,
                command.command_id,
                actor_id=claims.sub,
                actor_role=claims.role,
                decision=command.decision,
                now=self.clock(),
            )


def create_approver_app(control: ApproverControl, credentials: ApproverCredentials) -> FastAPI:
    """This app must be mounted on the approver control listener, not the agent listener."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def response(value, status=200):
        return Response(
            canonical_bytes(value),
            status_code=status,
            media_type="application/json",
            headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
        )

    def authenticate(request: Request):
        values = request.headers.getlist("authorization")
        if len(values) != 1:
            raise InvalidApproverCredential("invalid approver credential")
        parts = values[0].split(" ")
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise InvalidApproverCredential("invalid approver credential")
        return credentials.authenticate(parts[1])

    async def parse_command(request: Request):
        if request.headers.getlist("content-type") != [
            "application/json"
        ] or request.headers.getlist("content-encoding"):
            raise ValueError("invalid content headers")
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
            raise ValueError("invalid content length")
        raw = bytearray()
        async for chunk in request.stream():
            if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                raise ValueError("request too large")
            raw.extend(chunk)
        if lengths and int(lengths[0]) != len(raw):
            raise ValueError("content length differs from body")
        return parse_wire(ApprovalDecisionCommand, bytes(raw))

    @app.get("/v1/approver/approvals/{approval_id}")
    async def review(request: Request, approval_id: str):
        try:
            claims = authenticate(request)
            valid_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
            result = await run_in_threadpool(control.review, claims, valid_id)
            return (
                response(result) if result is not None else response({"status": "not_found"}, 404)
            )
        except InvalidApproverCredential:
            return response({"status": "invalid_credential"}, 401)
        except ValidationError:
            return response({"status": "not_found"}, 404)
        except ControlConflict, LifecycleDenied:
            return response({"status": "not_found"}, 404)
        except ApprovalStateCorrupt, ChallengeCorrupt, ControlCorrupt, sqlite3.Error:
            return response({"status": "control_unavailable"}, 503)
        except Exception:
            return response({"status": "control_unavailable"}, 503)

    @app.post("/v1/approver/approvals/{approval_id}/decision")
    async def resolve(request: Request, approval_id: str):
        try:
            claims = authenticate(request)
            valid_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
            command = await parse_command(request)
            result = await run_in_threadpool(control.resolve, claims, valid_id, command)
            return (
                response(result) if result is not None else response({"status": "not_found"}, 404)
            )
        except InvalidApproverCredential:
            return response({"status": "invalid_credential"}, 401)
        except ApprovalStateConflict:
            return response({"status": "conflict"}, 409)
        except ControlConflict, LifecycleDenied:
            return response({"status": "not_found"}, 404)
        except ValidationError, WireError, ValueError:
            return response({"status": "invalid_request"}, 422)
        except ApprovalStateCorrupt, ChallengeCorrupt, ControlCorrupt, sqlite3.Error:
            return response(
                {"status": "control_unavailable", "do_not_retry_as_new_command": True}, 503
            )
        except Exception:
            return response({"status": "outcome_unknown", "do_not_retry_as_new_command": True}, 503)

    return app
