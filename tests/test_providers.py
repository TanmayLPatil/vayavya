"""Tests for provider adapters, including the text-protocol fallback.

Everything here runs offline against the mock provider. The text-protocol tests
in particular encode real model misbehaviour — unfenced JSON, extra prose,
stringified arguments — because that is what breaks in production.
"""

from __future__ import annotations

import asyncio


from vayavya.core.kernel.types import ChatRequest, Message, Role, ToolCallBlock, ToolSpec
from vayavya.core.providers.anthropic import messages_to_anthropic
from vayavya.core.providers.mock import MockProvider, scripted, text, tool_call
from vayavya.core.providers.openai_compat import messages_to_openai
from vayavya.core.providers.text_protocol import (
    TextProtocolProvider,
    extract_tool_calls,
)


def run(coro):
    return asyncio.run(coro)


def request_with(tools: list[ToolSpec] | None = None) -> ChatRequest:
    return ChatRequest(messages=[Message.user("do the thing")], tools=tools or [])


# --------------------------------------------------------------------------- #
# mock provider
# --------------------------------------------------------------------------- #


def test_mock_returns_scripted_text() -> None:
    provider = MockProvider(["hello there"])
    turn = run(provider.complete(request_with()))
    assert turn.text == "hello there"
    assert turn.stop_reason == "stop"


def test_mock_emits_tool_calls() -> None:
    provider = scripted(tool_call("fs_read", path="/tmp/x"))
    turn = run(provider.complete(request_with()))
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0].name == "fs_read"
    assert turn.tool_calls[0].arguments == {"path": "/tmp/x"}


def test_mock_advances_through_script_then_stops() -> None:
    provider = scripted(tool_call("fs_read", path="/a"), text("done"))
    first = run(provider.complete(request_with()))
    second = run(provider.complete(request_with()))
    assert first.tool_calls and not first.text
    assert second.text == "done" and not second.tool_calls


# --------------------------------------------------------------------------- #
# message translation
# --------------------------------------------------------------------------- #


def test_openai_translation_preserves_tool_calls() -> None:
    history = [
        Message.user("read the file"),
        Message.assistant(
            ToolCallBlock("c1", "fs_read", {"path": "/tmp/x"}),  # type: ignore[arg-type]
        ),
    ]
    from vayavya.core.kernel.types import ToolResultBlock

    history.append(Message.tool_result(ToolResultBlock("c1", "contents", False)))

    translated = messages_to_openai(history)
    assert translated[0] == {"role": "user", "content": "read the file"}
    assert translated[1]["tool_calls"][0]["id"] == "c1"
    assert translated[2]["role"] == "tool"
    assert translated[2]["tool_call_id"] == "c1"


def test_anthropic_translation_splits_system() -> None:
    history = [
        Message.system("you are an operator"),
        Message.user("scan the target"),
    ]
    system, messages = messages_to_anthropic(history)
    assert system == "you are an operator"
    assert all(m["role"] != "system" for m in messages)
    assert messages[0]["role"] == "user"


def test_anthropic_translation_maps_tool_results_to_user() -> None:
    from vayavya.core.kernel.types import ToolResultBlock

    history = [
        Message.user("go"),
        Message.assistant(ToolCallBlock("c1", "dns_lookup", {"host": "a.test"})),  # type: ignore[arg-type]
        Message.tool_result(ToolResultBlock("c1", "1.2.3.4", False)),
    ]
    _, messages = messages_to_anthropic(history)
    assert messages[-1]["role"] == "user"
    assert messages[-1]["content"][0]["type"] == "tool_result"
    assert messages[-1]["content"][0]["tool_use_id"] == "c1"


# --------------------------------------------------------------------------- #
# text-protocol parsing
# --------------------------------------------------------------------------- #


def test_extract_fenced_tool_call() -> None:
    raw = (
        "Let me resolve that host.\n\n"
        "```tool_call\n"
        '{"name": "dns_lookup", "arguments": {"host": "lab.test"}}\n'
        "```\n"
    )
    clean, calls = extract_tool_calls(raw)
    assert len(calls) == 1
    assert calls[0].name == "dns_lookup"
    assert calls[0].arguments == {"host": "lab.test"}
    assert "tool_call" not in clean


def test_extract_multiple_tool_calls() -> None:
    raw = (
        "```tool_call\n"
        '{"name": "dns_lookup", "arguments": {"host": "a.test"}}\n'
        "```\n"
        "```tool_call\n"
        '{"name": "dns_lookup", "arguments": {"host": "b.test"}}\n'
        "```\n"
    )
    _, calls = extract_tool_calls(raw)
    assert len(calls) == 2
    assert [c.arguments["host"] for c in calls] == ["a.test", "b.test"]


def test_extract_accepts_alternative_key_names() -> None:
    """Weaker models emit `args`/`params`/`tool` instead of the documented keys."""
    raw = '```tool_call\n{"tool": "fs_read", "args": {"path": "/x"}}\n```'
    _, calls = extract_tool_calls(raw)
    assert calls[0].name == "fs_read"
    assert calls[0].arguments == {"path": "/x"}


def test_extract_parses_stringified_arguments() -> None:
    """A very common failure: arguments double-encoded as a JSON string."""
    raw = (
        "```tool_call\n"
        '{"name": "fs_read", "arguments": "{\\"path\\": \\"/x\\"}"}\n'
        "```"
    )
    _, calls = extract_tool_calls(raw)
    assert calls[0].arguments == {"path": "/x"}


def test_extract_handles_bare_unfenced_json() -> None:
    raw = 'I will look that up now. {"name": "dns_lookup", "arguments": {"host": "a.test"}}'
    _, calls = extract_tool_calls(raw)
    assert len(calls) == 1
    assert calls[0].name == "dns_lookup"


def test_extract_ignores_prose_without_calls() -> None:
    clean, calls = extract_tool_calls("The scan is complete. No issues found.")
    assert calls == []
    assert "scan is complete" in clean


def test_extract_tolerates_malformed_json() -> None:
    raw = "```tool_call\nthis is not json at all\n```"
    _, calls = extract_tool_calls(raw)
    assert calls == []


def test_balanced_json_respects_strings() -> None:
    from vayavya.core.providers.text_protocol import _extract_balanced_json

    text = 'prefix {"name": "t", "arguments": {"s": "has } brace"}} suffix'
    extracted = _extract_balanced_json(text)
    assert extracted is not None
    import json

    assert json.loads(extracted)["name"] == "t"


# --------------------------------------------------------------------------- #
# text-protocol provider end to end
# --------------------------------------------------------------------------- #


def test_text_protocol_provider_emits_tool_calls() -> None:
    base = MockProvider([
        "Resolving.\n```tool_call\n"
        '{"name": "dns_lookup", "arguments": {"host": "lab.test"}}\n'
        "```\n"
    ])
    provider = TextProtocolProvider(base)
    turn = run(provider.complete(request_with()))
    assert len(turn.tool_calls) == 1
    assert turn.tool_calls[0].name == "dns_lookup"
    assert turn.stop_reason == "tool_use"


def test_text_protocol_injects_tools_into_prompt() -> None:
    base = MockProvider(["done"])
    provider = TextProtocolProvider(base)
    spec = ToolSpec(
        "dns_lookup",
        "Resolve a host.",
        {"type": "object", "properties": {"host": {"type": "string"}}},
    )
    run(provider.complete(request_with([spec])))

    sent = base.calls[0]
    system_text = sent.messages[0].text
    assert "tool_call" in system_text
    assert "dns_lookup" in system_text
    # Native schemas must never be forwarded to a text-only path.
    assert sent.tools == []


def test_text_protocol_renders_tool_results_as_text() -> None:
    from vayavya.core.kernel.types import ToolResultBlock

    base = MockProvider(["done"])
    provider = TextProtocolProvider(base)
    history = ChatRequest(
        messages=[
            Message.user("resolve it"),
            Message.tool_result(ToolResultBlock("c1", "1.2.3.4", False)),
        ]
    )
    run(provider.complete(history))
    rendered = base.calls[0].messages[-1]
    assert rendered.role is Role.USER
    assert "1.2.3.4" in rendered.text
    assert "tool_result" in rendered.text


def test_text_protocol_passes_usage_through() -> None:
    base = MockProvider([{"text": "ok", "usage": (100, 20)}])
    provider = TextProtocolProvider(base)
    turn = run(provider.complete(request_with()))
    assert turn.usage.input_tokens == 100
    assert turn.usage.output_tokens == 20
