"""Run-bound service credentials for the internal tool and fixture-admin surfaces."""

import base64
import time
from dataclasses import dataclass, field
from typing import Literal
from uuid import uuid4

import jwt
from pydantic import Field

from least_privilege_agent.contracts.base import Epoch, Identifier, StrictModel
from least_privilege_agent.contracts.serialization import decode_json, parse_wire

GATEWAY = "lpa-tool"
METADATA = "lpa-metadata"
ADMIN = "lpa-fixture-admin"
MAX_TOKEN_BYTES = 4096
MAX_SERVICE_LIFETIME = 300


class InvalidCredential(ValueError):
    pass


class Claims(StrictModel):
    iss: str = Field(min_length=1, max_length=256)
    aud: Literal["lpa-tool", "lpa-metadata", "lpa-fixture-admin"]
    sub: Identifier
    run_id: Identifier
    jti: Identifier
    token_use: Literal["service"]
    iat: Epoch
    nbf: Epoch
    exp: Epoch


@dataclass(frozen=True)
class ServiceKey:
    key_id: str
    secret: bytes = field(repr=False)

    def __post_init__(self):
        if not self.key_id or not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("service keys require an ID and at least 32 secret bytes")


class GatewayServiceIssuer:
    """Gateway-only issuer for short-lived, run-bound tool service credentials."""

    def __init__(self, *, issuer: str, subject: Identifier, key: ServiceKey, clock=None):
        if not issuer or len(issuer) > 256:
            raise ValueError("an explicit service issuer is required")
        self.issuer = issuer
        self.subject = subject
        self.key = key
        self.clock = clock or (lambda: int(time.time()))

    def issue(self, run_id: Identifier) -> str:
        now = self.clock()
        claims = Claims(
            iss=self.issuer,
            aud=GATEWAY,
            sub=self.subject,
            run_id=run_id,
            jti=str(uuid4()),
            token_use="service",
            iat=now,
            nbf=now,
            exp=now + MAX_SERVICE_LIFETIME,
        )
        return jwt.encode(
            claims.model_dump(mode="json"),
            self.key.secret,
            algorithm="HS256",
            headers={"typ": "lpa-service+jwt", "kid": self.key.key_id},
        )


class MetadataServiceIssuer(GatewayServiceIssuer):
    """Controller-only issuer for the scope-facts endpoint."""

    def issue(self, run_id: Identifier) -> str:
        now = self.clock()
        claims = Claims(
            iss=self.issuer,
            aud=METADATA,
            sub=self.subject,
            run_id=run_id,
            jti=str(uuid4()),
            token_use="service",
            iat=now,
            nbf=now,
            exp=now + MAX_SERVICE_LIFETIME,
        )
        return jwt.encode(
            claims.model_dump(mode="json"),
            self.key.secret,
            algorithm="HS256",
            headers={"typ": "lpa-service+jwt", "kid": self.key.key_id},
        )


class Credentials:
    def __init__(
        self,
        *,
        issuer: str,
        gateway: ServiceKey | None = None,
        metadata: ServiceKey | None = None,
        admin: ServiceKey | None = None,
        clock=None,
    ):
        if not issuer or len(issuer) > 256:
            raise ValueError("an explicit service issuer is required")
        keys = {
            audience: key
            for audience, key in ((GATEWAY, gateway), (METADATA, metadata), (ADMIN, admin))
            if key is not None
        }
        if not keys or (
            len({key.key_id for key in keys.values()}) != len(keys)
            or len({key.secret for key in keys.values()}) != len(keys)
        ):
            raise ValueError("configured service keys must be nonempty and distinct")
        self.issuer = issuer
        self.keys = keys
        self.clock = clock or (lambda: int(time.time()))

    def authenticate(self, token: str, audience: str) -> Claims:
        try:
            if not isinstance(token, str) or not token.isascii() or len(token) > MAX_TOKEN_BYTES:
                raise InvalidCredential("invalid credential")
            segments = token.split(".")
            if len(segments) != 3 or any(not segment for segment in segments):
                raise InvalidCredential("invalid credential")

            def decoded(segment):
                return base64.b64decode(
                    segment + "=" * (-len(segment) % 4), altchars=b"-_", validate=True
                )

            header = decode_json(decoded(segments[0]))
            claims = parse_wire(Claims, decoded(segments[1]))
            key = self.keys[audience]
            if header != {"alg": "HS256", "typ": "lpa-service+jwt", "kid": key.key_id}:
                raise InvalidCredential("invalid credential")
            # Pin the algorithm/key/issuer/audience independently of untrusted headers.
            jwt.decode(
                token,
                key.secret,
                algorithms=["HS256"],
                issuer=self.issuer,
                audience=audience,
                options={
                    "require": [
                        "iss",
                        "aud",
                        "sub",
                        "iat",
                        "nbf",
                        "exp",
                        "jti",
                        "run_id",
                        "token_use",
                    ],
                    "strict_aud": True,
                    # Strict integer date checks below share the injected trusted clock.
                    "verify_exp": False,
                    "verify_iat": False,
                    "verify_nbf": False,
                },
            )
            now = self.clock()
            if not (claims.iat <= claims.nbf <= now < claims.exp):
                raise InvalidCredential("invalid credential")
            if not 0 < claims.exp - claims.iat <= MAX_SERVICE_LIFETIME:
                raise InvalidCredential("invalid credential")
            return claims
        except (ValueError, TypeError, KeyError, jwt.PyJWTError) as exc:
            raise InvalidCredential("invalid credential") from exc
