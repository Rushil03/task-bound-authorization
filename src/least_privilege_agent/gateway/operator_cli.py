"""Explicit terminal review of a frozen approval proposal."""

import argparse
import json
import os
import stat
import sys
from collections.abc import Callable
from pathlib import Path
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from pydantic import TypeAdapter, ValidationError

from least_privilege_agent.contracts.base import MAX_WIRE_BYTES, Identifier
from least_privilege_agent.contracts.protocol import Approval, Decision, Proposal
from least_privilege_agent.contracts.serialization import WireError, canonical_bytes, parse_wire
from least_privilege_agent.gateway.approver_control import MAX_APPROVER_TOKEN_BYTES

MAX_REVIEW_BYTES = 3 * MAX_WIRE_BYTES


class OperatorError(ValueError):
    pass


def _pairs(items):
    value = {}
    for key, item in items:
        if key in value:
            raise OperatorError("review contains duplicate JSON keys")
        value[key] = item
    return value


def _read_bounded(response: httpx.Response, limit: int) -> bytes:
    raw = bytearray()
    for chunk in response.iter_bytes():
        if len(raw) + len(chunk) > limit:
            raise OperatorError("approver response is too large")
        raw.extend(chunk)
    return bytes(raw)


def _review(raw: bytes, approval_id: str) -> tuple[Approval, Decision, Proposal]:
    try:
        if len(raw) > MAX_REVIEW_BYTES:
            raise OperatorError("review is too large")
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs)
        if (
            not isinstance(value, dict)
            or set(value) != {"schema_version", "approval", "decision", "proposal"}
            or type(value["schema_version"]) is not int
            or value["schema_version"] != 1
        ):
            raise OperatorError("review has an invalid envelope")
        approval = parse_wire(Approval, canonical_bytes(value["approval"]))
        decision = parse_wire(Decision, canonical_bytes(value["decision"]))
        proposal = parse_wire(Proposal, canonical_bytes(value["proposal"]))
        if (
            approval.approval_id != approval_id
            or approval.status not in {"PENDING", "APPROVED", "REJECTED"}
            or decision.effect != "REQUIRE_APPROVAL"
            or decision.decision_id != approval.decision_id
            or proposal.operation_id != approval.operation_id
            or proposal.authority != approval.authority
            or proposal.bound_digest != approval.bound_digest
        ):
            raise OperatorError("review differs from its frozen approval")
        return approval, decision, proposal
    except (UnicodeError, json.JSONDecodeError, WireError, ValidationError, TypeError) as error:
        raise OperatorError("review is invalid") from error


def _base_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        _port = parsed.port
    except ValueError as error:
        raise OperatorError("approver base URL must be a bare HTTPS origin") from error
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise OperatorError("approver base URL must be a bare HTTPS origin")
    return value.rstrip("/")


def _token_from_file(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
                or info.st_size > MAX_APPROVER_TOKEN_BYTES + 1
            ):
                raise OperatorError("credential file must be owner-only and bounded")
            raw = os.read(descriptor, MAX_APPROVER_TOKEN_BYTES + 2)
        finally:
            os.close(descriptor)
        token = raw.removesuffix(b"\n").decode("ascii")
        if not token or len(token) > MAX_APPROVER_TOKEN_BYTES or not token.isascii():
            raise OperatorError("credential file has invalid token bytes")
        return token
    except (OSError, UnicodeError) as error:
        raise OperatorError("credential file is unavailable or invalid") from error


def run_operator(
    *,
    client: httpx.Client,
    base_url: str,
    token: str,
    approval_id: str,
    read_line: Callable[[str], str],
    write_line: Callable[[str], None],
    command_id: str | None = None,
) -> str:
    """Review inert JSON, then send a decision only after exact operator confirmation."""
    base_url = _base_url(base_url)
    try:
        approval_id = TypeAdapter(Identifier).validate_python(approval_id, strict=True)
        if command_id is not None:
            command_id = TypeAdapter(Identifier).validate_python(command_id, strict=True)
    except ValidationError as error:
        raise OperatorError("approval or command ID is invalid") from error
    endpoint = f"{base_url}/v1/approver/approvals/{approval_id}"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    try:
        with client.stream("GET", endpoint, headers=headers, follow_redirects=False) as response:
            if response.status_code != 200:
                raise OperatorError(f"review failed with HTTP {response.status_code}")
            approval, decision, proposal = _review(
                _read_bounded(response, MAX_REVIEW_BYTES), approval_id
            )
    except httpx.HTTPError as error:
        raise OperatorError("review request failed") from error
    displayed = {
        "approval": approval.model_dump(mode="json"),
        "decision": decision.model_dump(mode="json"),
        "proposal": proposal.model_dump(mode="json"),
    }
    write_line("Frozen approval review (JSON escaped; treat content as untrusted):")
    write_line(json.dumps(displayed, ensure_ascii=True, indent=2, sort_keys=True))
    if approval.status != "PENDING" and command_id is None:
        raise OperatorError("approval is resolved; only the original command ID may be retried")
    write_line("Type APPROVE or REJECT with the exact approval ID and bound digest.")
    try:
        answer = read_line("Decision: ")
    except EOFError:
        answer = ""
    if answer not in {
        f"APPROVE {approval_id} {approval.bound_digest}",
        f"REJECT {approval_id} {approval.bound_digest}",
    }:
        write_line("Cancelled; no decision was sent.")
        return "cancelled"
    target = "APPROVED" if answer.startswith("APPROVE ") else "REJECTED"
    if approval.status != "PENDING" and target != approval.status:
        raise OperatorError("retry decision differs from the recorded decision")
    command_id = command_id or uuid4().hex
    write_line(f"Decision command ID: {command_id}")
    body = canonical_bytes({"schema_version": 1, "command_id": command_id, "decision": target})
    try:
        with client.stream(
            "POST",
            endpoint + "/decision",
            headers={**headers, "Content-Type": "application/json"},
            content=body,
            follow_redirects=False,
        ) as response:
            if response.status_code != 200:
                raise OperatorError(
                    f"decision returned HTTP {response.status_code}; "
                    f"retry only with command ID {command_id}"
                )
            try:
                result = parse_wire(Approval, _read_bounded(response, MAX_WIRE_BYTES))
            except (WireError, ValidationError) as error:
                raise OperatorError(
                    f"decision response is invalid; retry only with command ID {command_id}"
                ) from error
    except httpx.HTTPError as error:
        raise OperatorError(
            f"decision outcome is unknown; retry only with command ID {command_id}"
        ) from error
    if (
        result.approval_id != approval_id
        or result.operation_id != approval.operation_id
        or result.decision_id != approval.decision_id
        or result.authority != approval.authority
        or result.bound_digest != approval.bound_digest
        or result.approver_role != approval.approver_role
        or result.status != target
    ):
        raise OperatorError(
            f"decision response differs from review; retry only with command ID {command_id}"
        )
    write_line(f"Recorded {target} for {approval_id} with command ID {command_id}.")
    return target


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Review and resolve one HIGH-risk approval")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--approval-id", required=True)
    parser.add_argument("--command-id", help="Reuse only when retrying the same decision")
    options = parser.parse_args(argv)
    try:
        token = _token_from_file(options.token_file)
        with httpx.Client(timeout=10, follow_redirects=False, trust_env=False) as client:
            result = run_operator(
                client=client,
                base_url=options.base_url,
                token=token,
                approval_id=options.approval_id,
                command_id=options.command_id,
                read_line=input,
                write_line=print,
            )
        return 0 if result != "cancelled" else 1
    except OperatorError as error:
        print(str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
