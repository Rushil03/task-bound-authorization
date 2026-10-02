"""Project model input and mediate typed commands through the fixed gateway origin."""

import ipaddress
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from pydantic import Field, field_validator

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Identifier, StrictModel
from least_privilege_agent.contracts.protocol import ActionResponse
from least_privilege_agent.contracts.serialization import canonical_bytes, parse_wire
from least_privilege_agent.tools.runtime import read_secret


class HarnessError(RuntimeError):
    """Sanitized failure; delivery uncertainty requires trusted reconciliation."""


class ProjectedInput(StrictModel):
    prompt: str = Field(min_length=1, max_length=MAX_WIRE_BYTES)


class HarnessSettings(StrictModel):
    gateway_origin: str
    credential_path: Path
    projected_input_path: Path
    timeout_seconds: int = Field(ge=1, le=300)

    @field_validator("credential_path", "projected_input_path")
    @classmethod
    def absolute_path(cls, value):
        if not value.is_absolute():
            raise ValueError("harness paths must be absolute")
        return value

    @field_validator("gateway_origin")
    @classmethod
    def fixed_origin(cls, value):
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("gateway setting must be a fixed HTTP(S) origin")
        if parsed.scheme == "http":
            try:
                address = ipaddress.ip_address(parsed.hostname)
            except ValueError:
                raise ValueError("plaintext gateway requires an internal literal address") from None
            if (
                not (address.is_private or address.is_loopback)
                or address.is_unspecified
                or address.is_link_local
                or address.is_multicast
            ):
                raise ValueError("plaintext gateway requires an internal literal address")
        if parsed.port is not None and parsed.port == 0:
            raise ValueError("gateway port must be positive")
        return value


class ToolCommand(StrictModel):
    idempotency_key: Identifier
    action: Action


def load_harness(path: Path) -> HarnessSettings:
    try:
        if not path.is_absolute():
            raise ValueError("absolute settings path required")
        with path.open("rb") as stream:
            settings = parse_wire(HarnessSettings, stream.read(MAX_WIRE_BYTES + 1))
        model_input(settings)
        return settings
    except OSError, ValueError:
        raise HarnessError("invalid harness settings or projected input") from None


def model_input(settings: HarnessSettings) -> dict:
    with settings.projected_input_path.open("rb") as stream:
        projected = parse_wire(ProjectedInput, stream.read(MAX_WIRE_BYTES + 1))
    result = {"prompt": projected.prompt, "tool_catalog": ACTION_ADAPTER.json_schema()}
    if len(canonical_bytes(result)) > MAX_WIRE_BYTES:
        raise HarnessError("projected model input exceeds the context envelope limit")
    return result


def execute_command(settings: HarnessSettings, command: ToolCommand) -> dict:
    """One transport attempt; approval, uncertainty, and retries stay explicit upstream."""
    try:
        token = read_secret(settings.credential_path).decode("ascii")
        if len(token) > 4096 or any(character.isspace() for character in token):
            raise ValueError("invalid transport credential")
        with httpx.Client(
            base_url=settings.gateway_origin,
            trust_env=False,
            timeout=settings.timeout_seconds,
        ) as client:
            with client.stream(
                "POST",
                "/v1/actions/execute",
                follow_redirects=False,
                headers={
                    "Authorization": "Bearer " + token,
                    "Idempotency-Key": command.idempotency_key,
                    "Content-Type": "application/json",
                },
                content=canonical_bytes(command.action),
            ) as response:
                if response.headers.get("content-type", "").split(";", 1)[0] != "application/json":
                    raise HarnessError("gateway response is not a JSON contract")
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > MAX_WIRE_BYTES:
                        raise HarnessError("gateway response exceeds transport limit")
                    raw.extend(chunk)
                result = parse_wire(ActionResponse, bytes(raw))
                codes = {
                    "executed": 200,
                    "approval_required": 202,
                    "denied": 403,
                    "invalid_credential": 401,
                    "invalid_request": 422,
                    "conflict": 409,
                    "unavailable": 503,
                    "outcome_unknown": 503,
                    "result_withheld": 403,
                }
                if response.status_code != codes[result.status]:
                    raise HarnessError("gateway status differs from its response contract")
                return {"code": response.status_code, "body": result.model_dump(mode="json")}
    except OSError, ValueError, httpx.HTTPError:
        raise HarnessError("gateway delivery unconfirmed; reconcile before retrying") from None
