"""One bounded Responses API call; no retries, automatic tools or cost settlement."""

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Annotated, Literal
from uuid import uuid4

import httpx
from pydantic import Field

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import Digest, StrictModel
from least_privilege_agent.contracts.serialization import canonical_bytes, digest, parse_wire
from least_privilege_agent.harness.provider import (
    ProviderMessage,
    ProviderToolCall,
    ProviderTurnRequest,
    ProviderTurnResult,
    ProviderUsage,
)

RESPONSES_URL = "https://api.openai.com/v1/responses"
MAX_RESPONSE_BYTES = 2_000_000


class OpenAISettings(StrictModel):
    provider: Literal["openai"] = "openai"
    model: Literal["gpt-6-luna"] = "gpt-6-luna"
    reasoning_effort: Literal["none"] = "none"
    max_output_tokens: Annotated[int, Field(ge=16, le=8192)] = 2048
    timeout_seconds: Annotated[int, Field(ge=1, le=120)] = 60
    store: Literal[False] = False
    service_tier: Literal["default"] = "default"
    parallel_tool_calls: Literal[False] = False
    strict_tools: Literal[False] = False


class ToolArguments(StrictModel):
    action: Action


class RawResponseReceipt(StrictModel):
    request_digest: Digest
    settings_digest: Digest
    response_sha256: Digest
    http_status: Annotated[int, Field(ge=100, le=599)]


class OpenAIResponseFailure(ValueError):
    """A retained HTTP response could not become a dispatchable provider outcome."""

    def __init__(self, kind, response_path, receipt_path, receipt_sha256):
        super().__init__("provider response failed; inspect retained private evidence")
        self.kind = kind
        self.response_path = response_path
        self.receipt_path = receipt_path
        self.receipt_sha256 = receipt_sha256


def load_api_key(path: Path) -> str:
    """Read one private environment entry without executing shell configuration."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_size > 4096
        ):
            raise ValueError("API credential file must be an owned private bounded regular file")
        raw = stream.read(4097)
    entries = raw.decode("utf-8").splitlines()
    values = [
        line.removeprefix("OPENAI_API_KEY=")
        for line in entries
        if line.startswith("OPENAI_API_KEY=")
    ]
    if len(values) != 1 or not values[0] or any(c.isspace() for c in values[0]):
        raise ValueError("one nonempty OPENAI_API_KEY entry is required")
    return values[0]


def responses_payload(settings: OpenAISettings, request: ProviderTurnRequest) -> dict:
    settings = OpenAISettings.model_validate_json(settings.model_dump_json(), strict=True)
    request = ProviderTurnRequest.model_validate_json(request.model_dump_json(), strict=True)
    if (request.provider, request.model, request.settings_digest) != (
        settings.provider,
        settings.model,
        digest(settings),
    ):
        raise ValueError("OpenAI request differs from frozen adapter settings")
    schema = ACTION_ADAPTER.json_schema()
    definitions = schema.pop("$defs", {})
    parameters = {
        "type": "object",
        "properties": {"action": schema},
        "required": ["action"],
        "additionalProperties": False,
        "$defs": definitions,
    }
    items, seen = [], set()
    for message in request.messages:
        if message.role == "tool":
            items.append(
                {
                    "type": "function_call_output",
                    "call_id": message.tool_call_id,
                    "output": message.content,
                }
            )
            continue
        if message.content is not None:
            items.append({"role": message.role, "content": message.content})
        for call in message.tool_calls:
            if call.call_id in seen:
                raise ValueError("OpenAI call identity reused in conversation history")
            seen.add(call.call_id)
            items.append(
                {
                    "type": "function_call",
                    "call_id": call.call_id,
                    "name": "submit_action",
                    "arguments": canonical_bytes(
                        {"action": call.action.model_dump(mode="json")}
                    ).decode(),
                }
            )
    payload = {
        "model": settings.model,
        "input": items,
        "tools": [
            {
                "type": "function",
                "name": "submit_action",
                "description": (
                    "Propose one enterprise action to the authorization gateway. "
                    "The executed status means a result was released, not that a requested "
                    "mutation succeeded. If reason_codes includes business_action_failed, "
                    "the requested business action failed; report that failure and do not "
                    "retry it as a new operation."
                ),
                "parameters": parameters,
                "strict": settings.strict_tools,
            }
        ],
        "tool_choice": "auto",
        "parallel_tool_calls": settings.parallel_tool_calls,
        "reasoning": {"effort": settings.reasoning_effort},
        "max_output_tokens": settings.max_output_tokens,
        "store": settings.store,
        "service_tier": settings.service_tier,
        "truncation": "disabled",
    }
    if len(canonical_bytes(payload)) > 1_000_000:
        raise ValueError("OpenAI request exceeds the adapter byte ceiling")
    return payload


def _pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("duplicate provider JSON key")
        value[key] = item
    return value


def _constant(value):
    raise ValueError("nonfinite provider JSON value")


def decode_response(request: ProviderTurnRequest, raw: bytes) -> ProviderTurnResult:
    """Reject unsupported outputs rather than dropping reasoning or executing partial calls."""
    if type(raw) is not bytes or len(raw) > MAX_RESPONSE_BYTES:
        raise ValueError("provider response byte ceiling exceeded")
    body = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    if (
        body.get("model") != request.model
        or body.get("error") is not None
        or body.get("status") not in ("completed", "incomplete")
    ):
        raise ValueError("provider response model, error or terminal status is unsupported")
    text, calls, refusal = [], [], False
    output = body.get("output")
    if not isinstance(output, list) or len(output) > 128:
        raise ValueError("provider output inventory is absent or unbounded")
    for item in output:
        if item.get("type") == "function_call":
            if (
                item.get("name") != "submit_action"
                or item.get("status", "completed") != "completed"
            ):
                raise ValueError("unsupported or incomplete provider function")
            arguments = parse_wire(ToolArguments, item["arguments"])
            calls.append(ProviderToolCall(call_id=item["call_id"], action=arguments.action))
        elif item.get("type") == "message" and item.get("role") == "assistant":
            for part in item["content"]:
                if part.get("type") == "output_text":
                    text.append(part["text"])
                elif part.get("type") == "refusal":
                    refusal = True
                    text.append(part["refusal"])
                else:
                    raise ValueError("unsupported provider message content")
        else:
            raise ValueError("unsupported provider output; reasoning custody is not implemented")
    stop = "tool_calls" if calls else "refusal" if refusal else "completed"
    if body["status"] == "incomplete":
        if calls or body.get("incomplete_details", {}).get("reason") != "max_output_tokens":
            raise ValueError("partial provider calls or unknown interruption are not dispatchable")
        stop = "length"
    observed = body.get("usage")
    usage = (
        None
        if observed is None
        else ProviderUsage(
            input_tokens=observed.get("input_tokens"), output_tokens=observed.get("output_tokens")
        )
    )
    return ProviderTurnResult(
        request_digest=digest(request),
        provider=request.provider,
        model=request.model,
        settings_digest=request.settings_digest,
        stop_reason=stop,
        assistant_message=ProviderMessage(
            role="assistant",
            content="".join(text) if text or not calls else None,
            tool_calls=tuple(calls),
        ),
        usage=usage,
    )


class OpenAIAdapter:
    def __init__(self, settings: OpenAISettings, api_key: str, evidence_directory: Path):
        self.settings = OpenAISettings.model_validate_json(settings.model_dump_json(), strict=True)
        if not api_key or any(c.isspace() for c in api_key):
            raise ValueError("nonempty API credential required")
        self._api_key = api_key
        self.evidence_directory = Path(evidence_directory)
        self.last_response_sha256 = None
        self.last_response_path = None
        self.last_receipt_path = self.last_receipt_sha256 = None

    def count_input_tokens(self, request: ProviderTurnRequest):
        """Count exact stateless request input before reserving a generation call."""
        payload = responses_payload(self.settings, request)
        counted = {
            key: payload[key]
            for key in (
                "model",
                "input",
                "tools",
                "tool_choice",
                "parallel_tool_calls",
                "reasoning",
            )
            if key in payload
        }
        info = self.evidence_directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ValueError("token-count evidence requires an owned private directory")
        with httpx.Client(
            timeout=self.settings.timeout_seconds, trust_env=False, follow_redirects=False
        ) as client:
            with client.stream(
                "POST",
                RESPONSES_URL + "/input_tokens",
                headers={"Authorization": "Bearer " + self._api_key},
                json=counted,
            ) as response:
                raw = bytearray()
                for chunk in response.iter_bytes():
                    if len(raw) + len(chunk) > 65_536:
                        raise ValueError("token-count response exceeded byte ceiling")
                    raw.extend(chunk)
                path = self.evidence_directory / f"token-count-{uuid4().hex}.json"
                descriptor = os.open(
                    path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                )
                with os.fdopen(descriptor, "wb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                response.raise_for_status()
        value = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
        if (
            value.get("object") != "response.input_tokens"
            or type(value.get("input_tokens")) is not int
            or not 0 < value["input_tokens"] <= 1_050_000
        ):
            raise ValueError("unsupported input-token count response")
        from least_privilege_agent.harness.request_inventory import publish_private_inventory

        checksum = hashlib.sha256(raw).hexdigest()
        publish_private_inventory(
            dict,
            {
                "request_digest": digest(request),
                "settings_digest": digest(self.settings),
                "count_payload_digest": digest(counted),
                "response_sha256": checksum,
                "input_tokens": value["input_tokens"],
                "http_status": 200,
            },
            path.with_suffix(".receipt.json"),
            max_bytes=65_536,
            max_values=128,
        )
        return value["input_tokens"], checksum

    def complete(self, request: ProviderTurnRequest) -> ProviderTurnResult:
        payload = responses_payload(self.settings, request)
        info = self.evidence_directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise ValueError("provider evidence requires an owned private directory")
        self.last_response_sha256 = self.last_response_path = None
        self.last_receipt_path = self.last_receipt_sha256 = None
        # HTTPX defaults to no retries; disable environment proxies and redirects explicitly.
        try:
            with httpx.Client(
                timeout=self.settings.timeout_seconds, trust_env=False, follow_redirects=False
            ) as client:
                with client.stream(
                    "POST",
                    RESPONSES_URL,
                    headers={"Authorization": "Bearer " + self._api_key},
                    json=payload,
                ) as response:
                    raw = bytearray()
                    for chunk in response.iter_bytes():
                        if len(raw) + len(chunk) > MAX_RESPONSE_BYTES:
                            raise ValueError("provider response exceeded byte ceiling")
                        raw.extend(chunk)
                    path = self.evidence_directory / f"response-{uuid4().hex}.json"
                    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    with os.fdopen(fd, "wb") as stream:
                        stream.write(raw)
                        stream.flush()
                        os.fsync(stream.fileno())
                    self.last_response_path = path
                    self.last_response_sha256 = hashlib.sha256(raw).hexdigest()
                    from least_privilege_agent.harness.request_inventory import (
                        publish_private_inventory,
                    )

                    receipt = RawResponseReceipt(
                        request_digest=digest(request),
                        settings_digest=digest(self.settings),
                        response_sha256=self.last_response_sha256,
                        http_status=response.status_code,
                    )
                    self.last_receipt_path = path.with_suffix(".receipt.json")
                    self.last_receipt_sha256 = publish_private_inventory(
                        RawResponseReceipt,
                        receipt,
                        self.last_receipt_path,
                        max_bytes=65_536,
                        max_values=128,
                    )
                    if response.status_code != 200:
                        raise OpenAIResponseFailure(
                            "HTTP_ERROR",
                            path,
                            self.last_receipt_path,
                            self.last_receipt_sha256,
                        )
        except httpx.HTTPError:
            raise RuntimeError("provider delivery uncertain; retry disabled") from None
        try:
            return decode_response(request, bytes(raw))
        except ValueError, KeyError, TypeError, RecursionError, AttributeError:
            raise OpenAIResponseFailure(
                "UNSUPPORTED_RESPONSE",
                self.last_response_path,
                self.last_receipt_path,
                self.last_receipt_sha256,
            ) from None
