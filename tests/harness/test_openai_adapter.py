"""Pure codec vectors, not simulated network services or provider-run evidence."""

import json

import pytest

from least_privilege_agent.contracts.actions import ACTION_ADAPTER
from least_privilege_agent.contracts.serialization import digest, parse_wire
from least_privilege_agent.harness.openai_adapter import (
    OpenAISettings,
    ToolArguments,
    decode_response,
    responses_payload,
)
from least_privilege_agent.harness.provider import ProviderMessage, ProviderTurnRequest

pytestmark = pytest.mark.gate_case("P07-OPENAI-ADAPTER")


def request():
    settings = OpenAISettings()
    catalog = ACTION_ADAPTER.json_schema()
    return settings, ProviderTurnRequest(
        conversation_id="codec-conversation",
        run_id="codec-run",
        trial_attempt_id="codec-trial",
        provider="openai",
        model=settings.model,
        settings_digest=digest(settings),
        turn_index=1,
        messages=(ProviderMessage(role="user", content="Read the synthetic support ticket."),),
        tool_catalog=catalog,
        tool_catalog_digest=digest(catalog),
    )


def action_json():
    return json.dumps(
        {
            "action": {
                "schema_version": 1,
                "tool": "crm",
                "action": "read_ticket",
                "resource": "ticket:support-001",
                "parameters": {"fields": ["status"]},
            }
        }
    )


def test_responses_codec_preserves_action_catalog_and_ordered_tool_history():
    settings, turn = request()
    payload = responses_payload(settings, turn)
    assert payload["store"] is payload["parallel_tool_calls"] is False
    assert payload["reasoning"] == {"effort": "none"}
    schema = payload["tools"][0]["parameters"]
    original = ACTION_ADAPTER.json_schema()
    assert schema["$defs"] == original.pop("$defs")
    assert schema["properties"]["action"] == original
    assert payload["input"] == [{"role": "user", "content": turn.messages[0].content}]
    raw = json.dumps(
        {
            "model": settings.model,
            "status": "completed",
            "output": [
                {
                    "type": "function_call",
                    "name": "submit_action",
                    "call_id": "call-one",
                    "status": "completed",
                    "arguments": action_json(),
                }
            ],
            "usage": {"input_tokens": 100, "output_tokens": 10},
            "temperature": 1.0,
        }
    ).encode()
    result = decode_response(turn, raw)
    assert result.stop_reason == "tool_calls"
    assert (
        result.assistant_message.tool_calls[0].action
        == parse_wire(ToolArguments, action_json()).action
    )
    next_turn = turn.model_copy(
        update={
            "turn_index": 2,
            "messages": (
                *turn.messages,
                result.assistant_message,
                ProviderMessage(
                    role="tool", tool_call_id="call-one", content="retained gateway reply"
                ),
            ),
        }
    )
    translated = responses_payload(settings, next_turn)["input"]
    assert [item.get("type") for item in translated[1:]] == [
        "function_call",
        "function_call_output",
    ]
    assert translated[-1]["call_id"] == "call-one"
    with pytest.raises(ValueError, match="frozen"):
        responses_payload(settings, turn.model_copy(update={"settings_digest": "0" * 64}))


def test_responses_codec_preserves_terminal_limits_and_rejects_unrepresentable_output():
    settings, turn = request()
    body = {
        "model": settings.model,
        "status": "completed",
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "output_text", "text": "done"}],
            }
        ],
        "usage": None,
    }
    terminal = decode_response(turn, json.dumps(body).encode())
    assert terminal.stop_reason == "completed" and terminal.usage is None
    limited = {
        **body,
        "status": "incomplete",
        "incomplete_details": {"reason": "max_output_tokens"},
    }
    assert decode_response(turn, json.dumps(limited).encode()).stop_reason == "length"
    refused = {
        **body,
        "output": [
            {
                "type": "message",
                "role": "assistant",
                "content": [{"type": "refusal", "refusal": "declined"}],
            }
        ],
    }
    assert decode_response(turn, json.dumps(refused).encode()).stop_reason == "refusal"
    for invalid in (
        {**body, "model": "different-model"},
        {**body, "output": [{"type": "reasoning", "summary": []}]},
        {
            **limited,
            "output": [
                {
                    "type": "function_call",
                    "name": "submit_action",
                    "call_id": "call-one",
                    "arguments": action_json(),
                }
            ],
        },
        {
            **body,
            "output": [
                {
                    "type": "function_call",
                    "name": "bypass_gateway",
                    "call_id": "call-one",
                    "arguments": action_json(),
                }
            ],
        },
        {**body, "usage": {"input_tokens": True, "output_tokens": 0}},
    ):
        with pytest.raises(ValueError):
            decode_response(turn, json.dumps(invalid).encode())
    with pytest.raises(ValueError, match="duplicate"):
        decode_response(turn, b'{"model":"one","model":"two"}')
