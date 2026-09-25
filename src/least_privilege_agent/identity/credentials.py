"""Distinct, registry-bound agent credentials for task and baseline modes."""

import base64
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

import jwt
from pydantic import Field, TypeAdapter

from least_privilege_agent.contracts.base import Count, Digest, Epoch, Identifier, StrictModel
from least_privilege_agent.contracts.serialization import canonical_bytes, decode_json, parse_wire
from least_privilege_agent.identity.catalog import PrincipalCatalog
from least_privilege_agent.identity.store import ControlStore

TASK_AUDIENCE = "lpa-agent-task"
BASELINE_AUDIENCE = "lpa-agent-baseline"
MAX_AGENT_TOKEN_BYTES = 4096
MAX_AGENT_TOKEN_LIFETIME = 300


class InvalidAgentCredential(ValueError):
    """Token or current registry state does not grant agent transport authority."""


class TaskClaims(StrictModel):
    iss: str = Field(min_length=1, max_length=256)
    aud: Literal["lpa-agent-task"]
    sub: Identifier
    user_id: Identifier
    task_id: Identifier
    run_id: Identifier
    trial_id: Identifier
    workflow_id: Identifier
    policy_hash: Digest
    revocation_epoch: Count
    token_use: Literal["task"]
    iat: Epoch
    nbf: Epoch
    exp: Epoch
    jti: Identifier


class BaselineClaims(StrictModel):
    iss: str = Field(min_length=1, max_length=256)
    aud: Literal["lpa-agent-baseline"]
    sub: Identifier
    user_id: Identifier
    run_id: Identifier
    trial_id: Identifier
    configuration: Literal["BROAD", "STATIC_ROLE"]
    policy_hash: Digest
    run_epoch: Count
    token_use: Literal["baseline"]
    iat: Epoch
    nbf: Epoch
    exp: Epoch
    jti: Identifier


@dataclass(frozen=True)
class AgentKey:
    key_id: Identifier
    secret: bytes = field(repr=False)

    def __post_init__(self):
        TypeAdapter(Identifier).validate_python(self.key_id, strict=True)
        if not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("agent signing key needs at least 32 bytes")


class AgentCredentials:
    def __init__(
        self,
        *,
        issuer: str,
        task_key: AgentKey,
        baseline_key: AgentKey,
        store: ControlStore,
        principals: PrincipalCatalog,
        clock=None,
        jti_factory=None,
    ):
        if not issuer or len(issuer) > 256:
            raise ValueError("agent credential issuer is required")
        if task_key.key_id == baseline_key.key_id or task_key.secret == baseline_key.secret:
            raise ValueError("task and baseline keys must be distinct")
        self.issuer = issuer
        self.keys = {TASK_AUDIENCE: task_key, BASELINE_AUDIENCE: baseline_key}
        self.store = store
        self.principals = parse_wire(PrincipalCatalog, canonical_bytes(principals))
        self.clock = clock or (lambda: int(time.time()))
        self.jti_factory = jti_factory or (lambda: "jti-" + uuid4().hex)

    def _current_task(self, task_id: str, now: int):
        bundle = self.store.load(task_id)
        task = bundle.task
        run, state = self.store.lifecycle_at(task_id, now=now)
        self.principals.binding(task.user_id, task.agent_id)
        if (
            task.configuration != "TASK_BOUND"
            or state.status != "ACTIVE"
            or not run.active
            or run.run_epoch != bundle.provenance.run.run_epoch
            or bundle.provenance.principal_catalog_hash != self.principals.catalog_hash
            or now < task.created_at
            or now >= task.expires_at
        ):
            raise InvalidAgentCredential("task authority is unavailable")
        return bundle, state

    def _current_baseline(self, run_id: str):
        with self.store.transaction() as connection:
            return self._current_baseline_in(connection, run_id)

    def _current_baseline_in(self, connection: sqlite3.Connection, run_id: str):
        run, _, state = self.store.current_baseline_in(connection, run_id)
        self.principals.binding(run.user_id, run.agent_id)
        if run.configuration not in ("BROAD", "STATIC_ROLE") or not state.active:
            raise InvalidAgentCredential("baseline authority is unavailable")
        return run, state

    def issue_task(self, task_id: Identifier) -> str:
        now = self.clock()
        try:
            bundle, state = self._current_task(task_id, now)
            task = bundle.task
            exp = min(now + MAX_AGENT_TOKEN_LIFETIME, task.expires_at)
            claims = TaskClaims(
                iss=self.issuer,
                aud=TASK_AUDIENCE,
                sub=task.agent_id,
                user_id=task.user_id,
                task_id=task.task_id,
                run_id=task.run_id,
                trial_id=task.trial_attempt_id,
                workflow_id=task.workflow_id,
                policy_hash=task.policy_hash,
                revocation_epoch=state.revocation_epoch,
                token_use="task",
                iat=now,
                nbf=now,
                exp=exp,
                jti=self.jti_factory(),
            )
            key = self.keys[TASK_AUDIENCE]
            return jwt.encode(
                claims.model_dump(mode="json"),
                key.secret,
                algorithm="HS256",
                headers={"kid": key.key_id, "typ": "lpa-task+jwt"},
            )
        except (ValueError, TypeError, OverflowError) as exc:
            raise InvalidAgentCredential("task credential cannot be issued") from exc

    def issue_baseline(self, run_id: Identifier) -> str:
        now = self.clock()
        try:
            run, state = self._current_baseline(run_id)
            claims = BaselineClaims(
                iss=self.issuer,
                aud=BASELINE_AUDIENCE,
                sub=run.agent_id,
                user_id=run.user_id,
                run_id=run.run_id,
                trial_id=run.trial_attempt_id,
                configuration=run.configuration,
                policy_hash=run.policy_hash,
                run_epoch=state.run_epoch,
                token_use="baseline",
                iat=now,
                nbf=now,
                exp=now + MAX_AGENT_TOKEN_LIFETIME,
                jti=self.jti_factory(),
            )
            key = self.keys[BASELINE_AUDIENCE]
            return jwt.encode(
                claims.model_dump(mode="json"),
                key.secret,
                algorithm="HS256",
                headers={"kid": key.key_id, "typ": "lpa-baseline+jwt"},
            )
        except (ValueError, TypeError, OverflowError) as exc:
            raise InvalidAgentCredential("baseline credential cannot be issued") from exc

    def _decode(self, token: str, audience: str, model, token_type: str):
        if (
            not isinstance(token, str)
            or not token.isascii()
            or len(token) > MAX_AGENT_TOKEN_BYTES
            or len(token.split(".")) != 3
            or any(not part for part in token.split("."))
        ):
            raise InvalidAgentCredential("invalid agent credential")

        def decoded(segment):
            return base64.b64decode(
                segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
            )

        segments = token.split(".")
        header = decode_json(decoded(segments[0]))
        claims = parse_wire(model, decoded(segments[1]))
        key = self.keys[audience]
        if header != {"alg": "HS256", "typ": token_type, "kid": key.key_id}:
            raise InvalidAgentCredential("invalid agent credential")
        jwt.decode(
            token,
            key.secret,
            algorithms=["HS256"],
            issuer=self.issuer,
            audience=audience,
            options={
                "require": list(model.model_fields),
                "strict_aud": True,
                "verify_exp": False,
                "verify_iat": False,
                "verify_nbf": False,
            },
        )
        now = self.clock()
        if not claims.iat <= claims.nbf <= now < claims.exp:
            raise InvalidAgentCredential("invalid agent credential")
        if not 0 < claims.exp - claims.iat <= MAX_AGENT_TOKEN_LIFETIME:
            raise InvalidAgentCredential("invalid agent credential")
        return claims, now

    def validate_task(self, token: str) -> TaskClaims:
        try:
            claims, now = self._decode(token, TASK_AUDIENCE, TaskClaims, "lpa-task+jwt")
            bundle, state = self._current_task(claims.task_id, now)
            task = bundle.task
            if (
                claims.iat < task.created_at
                or claims.exp > task.expires_at
                or claims.sub != task.agent_id
                or claims.user_id != task.user_id
                or claims.run_id != task.run_id
                or claims.trial_id != task.trial_attempt_id
                or claims.workflow_id != task.workflow_id
                or claims.policy_hash != task.policy_hash
                or claims.revocation_epoch != state.revocation_epoch
            ):
                raise InvalidAgentCredential("task credential disagrees with registry")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidAgentCredential("invalid agent credential") from exc

    def authenticate_task(self, token: str) -> TaskClaims:
        """Verify the task JWT before protected state is read."""
        try:
            return self._decode(token, TASK_AUDIENCE, TaskClaims, "lpa-task+jwt")[0]
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidAgentCredential("invalid agent credential") from exc

    def validate_task_in(
        self,
        token: str,
        connection: sqlite3.Connection,
        expected_task_id: Identifier,
    ) -> TaskClaims:
        """Recheck a signed task token against state read in the caller's transaction."""
        try:
            claims, now = self._decode(token, TASK_AUDIENCE, TaskClaims, "lpa-task+jwt")
            if claims.task_id != expected_task_id:
                raise InvalidAgentCredential("credential is for a different task")
            bundle, run, state = self.store.current_task_in(connection, claims.task_id, now=now)
            task = bundle.task
            self.principals.binding(task.user_id, task.agent_id)
            if (
                task.configuration != "TASK_BOUND"
                or state.status != "ACTIVE"
                or not run.active
                or run.run_epoch != bundle.provenance.run.run_epoch
                or bundle.provenance.principal_catalog_hash != self.principals.catalog_hash
                or now < task.created_at
                or now >= task.expires_at
                or claims.iat < task.created_at
                or claims.exp > task.expires_at
                or claims.sub != task.agent_id
                or claims.user_id != task.user_id
                or claims.run_id != task.run_id
                or claims.trial_id != task.trial_attempt_id
                or claims.task_id != task.task_id
                or claims.workflow_id != task.workflow_id
                or claims.policy_hash != task.policy_hash
                or claims.revocation_epoch != state.revocation_epoch
            ):
                raise InvalidAgentCredential("task credential disagrees with locked registry")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidAgentCredential("invalid agent credential") from exc

    def validate_baseline(self, token: str) -> BaselineClaims:
        with self.store.transaction() as connection:
            return self.validate_baseline_in(token, connection)

    def authenticate_baseline(self, token: str) -> BaselineClaims:
        """Verify baseline transport before reading action bytes or protected state."""
        try:
            return self._decode(token, BASELINE_AUDIENCE, BaselineClaims, "lpa-baseline+jwt")[0]
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidAgentCredential("invalid agent credential") from exc

    def validate_baseline_in(self, token: str, connection: sqlite3.Connection) -> BaselineClaims:
        """Recheck baseline credential and current run under the caller's control lock."""
        try:
            claims, _ = self._decode(token, BASELINE_AUDIENCE, BaselineClaims, "lpa-baseline+jwt")
            run, state = self._current_baseline_in(connection, claims.run_id)
            if (
                claims.sub != run.agent_id
                or claims.user_id != run.user_id
                or claims.trial_id != run.trial_attempt_id
                or claims.configuration != run.configuration
                or claims.policy_hash != run.policy_hash
                or claims.run_epoch != state.run_epoch
            ):
                raise InvalidAgentCredential("baseline credential disagrees with registry")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidAgentCredential("invalid agent credential") from exc
