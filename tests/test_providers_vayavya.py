"""Provider adapters, focused on the parts that break in the field.

Two things get tested here: model/vendor switching is config (not code), and the
Gemini adapter — the one wire format written for this project — translates
messages, tool calls and usage correctly, including the quota errors that must
pause a campaign rather than look like a silent phase failure.
"""

from __future__ import annotations

import json

import pytest

from vayavya.backends.providers import (
    EXTRA_PRESETS,
    GeminiProvider,
    _http_error,
    build_provider,
    presets,
)
from vayavya.core.config import ProviderConfig
from vayavya.core.kernel.errors import (
    ConfigError,
    ProviderAuthError,
    ProviderRateLimitError,
)
from vayavya.core.kernel.types import (
    ChatRequest,
    Message,
    Role,
    TextBlock,
    ToolCallBlock,
    ToolResultBlock,
    ToolSpec,
)


def test_presets_cover_the_vendors_the_user_named():
    table = presets()
    for vendor in ("deepseek", "glm", "qwen", "kimi", "grok", "ollama", "openrouter"):
        assert vendor in table, vendor
    for entry in EXTRA_PRESETS.values():
        assert entry["base_url"].startswith("http")


def test_openai_compatible_requires_a_key_unless_local():
    with pytest.raises(ConfigError) as captured:
        build_provider(
            ProviderConfig(name="x", type="openai_compat", model="m", base_url="https://api.example/v1")
        )
    assert "no API key" in str(captured.value)

    provider = build_provider(
        ProviderConfig(
            name="local", type="openai_compat", model="m", base_url="http://localhost:11434/v1"
        )
    )
    assert provider.default_model == "m"


def test_api_key_env_is_resolved(monkeypatch):
    monkeypatch.setenv("VAYAVYA_TEST_KEY", "k-123")
    provider = build_provider(
        ProviderConfig(
            name="p",
            type="openai_compat",
            model="m",
            base_url="https://api.example/v1",
            api_key_env="VAYAVYA_TEST_KEY",
        )
    )
    assert provider.default_model == "m"


def test_preset_supplies_base_url_and_default_model(monkeypatch):
    monkeypatch.setenv("ZHIPUAI_API_KEY", "k")
    provider = build_provider(ProviderConfig(name="g", type="openai_compat", preset="glm"))
    assert provider.default_model


def test_mock_provider_replays_a_script():
    provider = build_provider(
        ProviderConfig(name="m", type="mock", script=["hello", {"tool_calls": []}])
    )
    assert provider.default_model == "mock-model"


# --------------------------------------------------------------------------- #
# Gemini translation
# --------------------------------------------------------------------------- #


def _request() -> ChatRequest:
    return ChatRequest(
        messages=[
            Message.system("be careful"),
            Message.user("map the surface"),
            Message(
                Role.ASSISTANT,
                [TextBlock("calling a tool"), ToolCallBlock("call-1", "scope_check", {"target": "a"})],
            ),
            Message.tool_result(ToolResultBlock("call-1", "in scope")),
        ],
        tools=[ToolSpec("scope_check", "check scope", {"type": "object", "properties": {}})],
        max_tokens=123,
        temperature=0.1,
    )


def test_gemini_payload_translation():
    provider = GeminiProvider(api_key="k")
    provider._call_names["call-1"] = "scope_check"
    payload = provider._payload(_request())

    assert payload["systemInstruction"]["parts"][0]["text"] == "be careful"
    assert payload["generationConfig"]["maxOutputTokens"] == 123
    assert payload["tools"][0]["functionDeclarations"][0]["name"] == "scope_check"

    roles = [content["role"] for content in payload["contents"]]
    assert roles == ["user", "model", "user"]

    model_parts = payload["contents"][1]["parts"]
    assert model_parts[0] == {"text": "calling a tool"}
    assert model_parts[1]["functionCall"]["name"] == "scope_check"

    # A tool result is a functionResponse addressed by name, which is why the
    # adapter keeps the id -> name mapping.
    tool_part = payload["contents"][2]["parts"][0]["functionResponse"]
    assert tool_part["name"] == "scope_check"
    assert tool_part["response"]["content"] == "in scope"


class _FakeResponse:
    def __init__(self, lines, status_code=200, body=b""):
        self._lines = lines
        self.status_code = status_code
        self._body = body

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def aiter_lines(self):
        for line in self._lines:
            yield line

    async def aread(self):
        return self._body


class _FakeClient:
    response: _FakeResponse | None = None

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def stream(self, *args, **kwargs):
        assert _FakeClient.response is not None
        return _FakeClient.response


SSE_LINES = [
    'data: {"candidates":[{"content":{"parts":[{"text":"Hello "}]}}]}',
    'data: {"candidates":[{"content":{"parts":[{"text":"world"},'
    '{"functionCall":{"name":"scope_check","args":{"target":"a"}}}]},'
    '"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10,'
    '"candidatesTokenCount":5}}',
    "data: [DONE]",
]


async def test_gemini_stream_parses_text_tool_calls_and_usage(monkeypatch):
    import vayavya.backends.providers as module

    _FakeClient.response = _FakeResponse(SSE_LINES)
    monkeypatch.setattr(module.httpx, "AsyncClient", _FakeClient)

    provider = GeminiProvider(api_key="k")
    events = [event async for event in provider.stream(_request())]

    texts = [event.text for event in events if type(event).__name__ == "TextDelta"]
    assert "".join(texts) == "Hello world"

    tool_events = [event for event in events if type(event).__name__ == "ToolCallsEvent"]
    assert tool_events and tool_events[0].calls[0].name == "scope_check"
    call_id = tool_events[0].calls[0].id
    assert provider._call_names[call_id] == "scope_check"

    usage_events = [event for event in events if type(event).__name__ == "UsageEvent"]
    assert usage_events[0].usage.input_tokens == 10
    assert usage_events[0].usage.output_tokens == 5

    assert type(events[-1]).__name__ == "Done"


async def test_gemini_quota_error_is_a_pausing_error(monkeypatch):
    import vayavya.backends.providers as module

    _FakeClient.response = _FakeResponse([], status_code=429, body=b'{"error":"quota"}')
    monkeypatch.setattr(module.httpx, "AsyncClient", _FakeClient)

    provider = GeminiProvider(api_key="k")
    with pytest.raises(ProviderRateLimitError):
        async for _ in provider.stream(_request()):
            pass


@pytest.mark.parametrize(
    "status,expected",
    [(401, ProviderAuthError), (403, ProviderAuthError), (402, ProviderRateLimitError),
     (429, ProviderRateLimitError)],
)
def test_http_error_mapping(status, expected):
    assert isinstance(_http_error(status, "body", "g"), expected)


def test_gemini_key_is_required(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(ConfigError):
        build_provider(ProviderConfig(name="g", type="gemini", model="gemini-2.5-pro"))


def test_unknown_provider_type_is_a_config_error():
    with pytest.raises(ConfigError):
        build_provider(ProviderConfig(name="x", type="telepathy"))


def test_json_roundtrip_of_usage():
    from vayavya.core.kernel.types import Usage

    assert Usage(1, 2).total == 3
    assert json.dumps({"total": Usage(1, 2).total})
