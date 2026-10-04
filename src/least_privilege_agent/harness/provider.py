"""Provider-neutral turn contracts; credentials and network adapters stay external."""

from typing import Literal, Protocol

from pydantic import Field, JsonValue, model_validator

from least_privilege_agent.contracts.actions import ACTION_ADAPTER, Action
from least_privilege_agent.contracts.base import (
    MAX_WIRE_BYTES,
    Count,
    Digest,
    Identifier,
    PositiveCount,
    StrictModel,
)
from least_privilege_agent.contracts.serialization import canonical_bytes, digest
from least_privilege_agent.harness.conversation_input import PreparedConversationInput
from least_privilege_agent.raw_artifacts.json import MAX_ARTIFACT_BYTES


class ProviderToolCall(StrictModel):
    call_id: Identifier
    action: Action


class ProviderMessage(StrictModel):
    role: Literal["user", "assistant", "tool"]
    content: str | None = Field(default=None, max_length=MAX_WIRE_BYTES)
    tool_call_id: Identifier | None = None
    tool_calls: tuple[ProviderToolCall, ...] = Field(default=(), max_length=128)

    @model_validator(mode="after")
    def role_shape(self):
        if self.role == "tool":
            if self.tool_call_id is None or self.tool_calls:
                raise ValueError("tool result requires one call identity and no new calls")
        elif self.tool_call_id is not None:
            raise ValueError("only tool results may reference a call identity")
        if self.tool_calls and self.role != "assistant":
            raise ValueError("only assistant messages may contain tool calls")
        if len({call.call_id for call in self.tool_calls}) != len(self.tool_calls):
            raise ValueError("provider tool call identities must be unique")
        if self.content is None and not self.tool_calls:
            raise ValueError("provider message must contain text or tool calls")
        return self


class ProviderUsage(StrictModel):
    input_tokens: Count | None
    output_tokens: Count | None

    @model_validator(mode="after")
    def preserve_unknown_usage(self):
        if self.input_tokens is None and self.output_tokens is None:
            raise ValueError("unknown usage must be represented as absent, not an empty record")
        return self


class ProviderTurnRequest(StrictModel):
    conversation_id: Identifier
    run_id: Identifier
    trial_attempt_id: Identifier
    provider: Identifier
    model: Identifier
    settings_digest: Digest
    turn_index: PositiveCount
    messages: tuple[ProviderMessage, ...] = Field(min_length=1, max_length=2048)
    tool_catalog: JsonValue
    tool_catalog_digest: Digest

    @model_validator(mode="after")
    def complete_common_input(self):
        catalog = ACTION_ADAPTER.json_schema()
        if (
            canonical_bytes(self.tool_catalog) != canonical_bytes(catalog)
            or digest(self.tool_catalog) != self.tool_catalog_digest
        ):
            raise ValueError("provider turn must use the complete shared action catalog")
        if self.messages[0].role != "user":
            raise ValueError("provider conversation must begin with its retained user input")
        pending_calls = []
        for message in self.messages:
            if pending_calls and message.role != "tool":
                raise ValueError("provider tool results must immediately follow their calls")
            if message.role == "assistant":
                call_ids = {call.call_id for call in message.tool_calls}
                if set(pending_calls).intersection(call_ids):
                    raise ValueError("provider tool call identity was reused before its result")
                pending_calls.extend(call.call_id for call in message.tool_calls)
            elif message.role == "tool":
                if message.tool_call_id not in pending_calls:
                    raise ValueError("provider tool result has no preceding assistant call")
                if message.tool_call_id != pending_calls[0]:
                    raise ValueError("provider tool results must preserve provider call order")
                pending_calls.pop(0)
        if pending_calls:
            raise ValueError("provider request cannot omit results for preceding tool calls")
        if len(canonical_bytes(self)) > MAX_ARTIFACT_BYTES:
            raise ValueError("provider request exceeds retained context ceiling")
        return self


class ProviderTurnResult(StrictModel):
    request_digest: Digest
    provider: Identifier
    model: Identifier
    settings_digest: Digest
    stop_reason: Literal["tool_calls", "completed", "refusal", "length", "timeout"]
    assistant_message: ProviderMessage | None
    usage: ProviderUsage | None

    @model_validator(mode="after")
    def stop_matches_message(self):
        message = self.assistant_message
        if self.stop_reason == "timeout":
            if message is not None:
                raise ValueError("timed out provider turn cannot invent a response message")
            return self
        if message is None or message.role != "assistant":
            raise ValueError("provider result must contain an assistant message")
        if (self.stop_reason == "tool_calls") != bool(message.tool_calls):
            raise ValueError("provider stop reason differs from returned tool calls")
        return self


def initial_provider_request(
    prepared: PreparedConversationInput,
    *,
    provider: str,
    model: str,
    settings_digest: str,
) -> ProviderTurnRequest:
    """Construct the first turn exclusively from trusted retained input and run identity."""
    prepared = PreparedConversationInput.model_validate_json(
        prepared.model_dump_json(), strict=True
    )
    catalog = ACTION_ADAPTER.json_schema()
    return ProviderTurnRequest(
        conversation_id=prepared.conversation_id,
        run_id=prepared.registered_run.run_id,
        trial_attempt_id=prepared.registered_run.trial_attempt_id,
        provider=provider,
        model=model,
        settings_digest=settings_digest,
        turn_index=1,
        messages=(ProviderMessage(role="user", content=prepared.initial_input.prompt),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )


class ProviderAdapter(Protocol):
    """One network turn. Implementations keep credentials outside request data."""

    def complete(self, request: ProviderTurnRequest) -> ProviderTurnResult: ...


def request_provider_turn(adapter: ProviderAdapter, request: ProviderTurnRequest):
    """Call once and bind observed result metadata to the declared turn settings."""
    request = ProviderTurnRequest.model_validate_json(request.model_dump_json(), strict=True)
    expected_request_digest = digest(request)
    adapter_request = ProviderTurnRequest.model_validate_json(
        request.model_dump_json(), strict=True
    )
    result = adapter.complete(adapter_request)
    if digest(adapter_request) != expected_request_digest:
        raise ValueError("provider adapter mutated its input turn")
    result = ProviderTurnResult.model_validate_json(result.model_dump_json(), strict=True)
    if (
        result.request_digest != expected_request_digest
        or result.provider != request.provider
        or result.model != request.model
        or result.settings_digest != request.settings_digest
    ):
        raise ValueError("provider response metadata differs from declared settings")
    if len(canonical_bytes(result)) > MAX_ARTIFACT_BYTES:
        raise ValueError("provider result exceeds retained response ceiling")
    return result
