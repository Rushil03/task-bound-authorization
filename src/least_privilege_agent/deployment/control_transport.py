"""Trusted host control requests through an existing Compose control service."""

import re
import subprocess
import sys
from typing import Literal

import httpx
from pydantic import Field, JsonValue, field_validator

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, StrictModel
from least_privilege_agent.contracts.serialization import canonical_bytes, decode_json, parse_wire


class ControlRelayRequest(StrictModel):
    role: Literal["controller", "approver"]
    method: Literal["GET", "POST"]
    path: str = Field(min_length=1, max_length=1024)
    credential: str = Field(min_length=1, max_length=MAX_WIRE_BYTES)
    body: JsonValue = None

    @field_validator("path")
    @classmethod
    def local_route(cls, value):
        if not re.fullmatch(r"/v1/(?:control|approver)/[A-Za-z0-9_/-]+", value):
            raise ValueError("relay requires a local control route")
        return value


class ControlRelayResponse(StrictModel):
    status_code: int = Field(ge=100, le=599)
    body: JsonValue


def relay_control_request(record):
    record = ControlRelayRequest.model_validate_json(record.model_dump_json(), strict=True)
    prefix, origin = {
        "controller": ("/v1/control/", "http://172.30.13.30:8083"),
        "approver": ("/v1/approver/", "http://172.30.13.40:8081"),
    }[record.role]
    if not record.path.startswith(prefix):
        raise ValueError("relay role differs from route")
    if len(canonical_bytes(record)) > MAX_WIRE_BYTES:
        raise ValueError("relay request exceeds byte ceiling")
    with httpx.Client(timeout=5, trust_env=False, follow_redirects=False) as client:
        with client.stream(
            record.method,
            origin + record.path,
            headers={
                "Authorization": "Bearer " + record.credential,
                "Content-Type": "application/json",
                "Accept-Encoding": "identity",
            },
            content=canonical_bytes(record.body) if record.method == "POST" else None,
        ) as response:
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_WIRE_BYTES:
                    raise RuntimeError("control response exceeds byte ceiling")
            return ControlRelayResponse(
                status_code=response.status_code, body=decode_json(bytes(body))
            )


class ContainerControlClient:
    """HTTP-shaped adapter backed by real control-plane requests, never model tools."""

    def __init__(self, compose_argv, role):
        if role not in ("controller", "approver"):
            raise ValueError("unknown control role")
        self.compose_argv = tuple(compose_argv)
        self.role = role

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def get(self, path, *, headers):
        return self._request("GET", path, headers, None)

    def post(self, path, *, headers, json=None, content=None):
        if json is not None and content is not None:
            raise ValueError("ambiguous control body")
        body = decode_json(content) if content is not None else json
        return self._request("POST", path, headers, body)

    def _request(self, method, path, headers, body):
        authorization = headers.get("Authorization", "")
        if not authorization.startswith("Bearer "):
            raise ValueError("control credential is required")
        record = ControlRelayRequest(
            role=self.role,
            method=method,
            path=path,
            credential=authorization.removeprefix("Bearer "),
            body=body,
        )
        wire = canonical_bytes(record)
        if len(wire) > MAX_WIRE_BYTES:
            raise ValueError("relay request exceeds byte ceiling")
        # No shell, credentials in stdin only, and sanitized failures. Execute in
        # an existing trusted service; the agent never receives a control token.
        result = subprocess.run(
            [*self.compose_argv, "exec", "-T", self.role, "/opt/venv/bin/python", "-m", __name__],
            input=wire,
            capture_output=True,
            timeout=15,
            check=False,
        )
        if result.returncode or len(result.stdout) > 2 * MAX_WIRE_BYTES:
            raise RuntimeError("container control transport unavailable")
        reply = parse_wire(ControlRelayResponse, result.stdout)
        return httpx.Response(
            reply.status_code,
            json=reply.body,
            request=httpx.Request(
                method,
                (
                    {
                        "controller": "http://172.30.13.30:8083",
                        "approver": "http://172.30.13.40:8081",
                    }[self.role]
                    + path
                ),
            ),
        )


def main():
    try:
        wire = sys.stdin.buffer.read(MAX_WIRE_BYTES + 1)
        response = relay_control_request(parse_wire(ControlRelayRequest, wire))
        sys.stdout.buffer.write(canonical_bytes(response))
    except OSError, ValueError, RuntimeError, httpx.HTTPError:
        sys.stderr.write("control relay unavailable\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
