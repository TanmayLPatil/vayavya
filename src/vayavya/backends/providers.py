"""Provider construction: every model vendor behind one config entry.

Three wire formats cover essentially everything a bug-bounty campaign needs:

* **OpenAI-compatible chat completions** — DeepSeek, GLM/Z.ai, Qwen/DashScope,
  Kimi/Moonshot, Grok/xAI, Groq, OpenRouter, Together, Fireworks, Ollama, LM
  Studio, vLLM, and any custom `base_url`.
* **Anthropic Messages** — Claude.
* **Gemini generateContent** — Google, implemented here because it is the one
  widely used format the vendored core does not already cover.

The point is not vendor support for its own sake: a campaign must be able to
switch models without touching the engine, and an operator must be able to point
Vayavya at a local model when a hosted API runs out of credit. A 402 should cost
a config edit, not a rewrite.
"""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator

import httpx

from ..core.kernel.errors import (
    ConfigError,
    ProviderAuthError,
    ProviderError,
    ProviderRateLimitError,
)
from ..core.kernel.types import (
    ChatRequest,
    Message,
    Role,
    TextBlock,
    ToolCallBlock,
    new_call_id,
)
from ..core.providers.anthropic import AnthropicProvider
from ..core.providers.base import (
    Done,
    Provider,
    TextDelta,
    ToolCallsEvent,
    UsageEvent,
)
from ..core.providers.mock import MockProvider
from ..core.config import ProviderConfig
from ..core.kernel.types import Usage

#: Vendors not in the core preset table. Same shape: base_url, default model,
#: and the environment variable that normally carries the key.
EXTRA_PRESETS: dict[str, dict[str, str]] = {
    "glm": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4.6",
        "env": "ZHIPUAI_API_KEY",
    },
    "zhipu": {
        "base_url": "https://open.bigmodel.cn/api/paas/v4",
        "model": "glm-4.6",
        "env": "ZHIPUAI_API_KEY",
    },
    "qwen": {
        "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1",
        "model": "qwen3-max",
        "env": "DASHSCOPE_API_KEY",
    },
    "kimi": {
        "base_url": "https://api.moonshot.cn/v1",
        "model": "kimi-k2-turbo-preview",
        "env": "MOONSHOT_API_KEY",
    },
    "grok": {
        "base_url": "https://api.x.ai/v1",
        "model": "grok-4",
        "env": "XAI_API_KEY",
    },
    "fireworks": {
        "base_url": "https://api.fireworks.ai/inference/v1",
        "model": "accounts/fireworks/models/llama-v3p3-70b-instruct",
        "env": "FIREWORKS_API_KEY",
    },
}


def presets() -> dict[str, dict[str, Any]]:
    from ..core.providers.openai_compat import PRESETS

    merged: dict[str, dict[str, Any]] = dict(PRESETS)
    merged.update(EXTRA_PRESETS)
    return merged


def build_provider(
    config: ProviderConfig,
    *,
    model: str = "",
    base_provider: Provider | None = None,
) -> Provider:
    """Build a provider from configuration.

    `model` overrides the configured model (per-phase model choice); everything
    else comes from the profile so one campaign can mix a cheap model for triage
    and a strong one for validation.
    """
    kind = (config.type or "openai_compat").strip().lower()

    if kind == "mock":
        return MockProvider(script=config.script, model=model or config.model or "mock-model")

    if kind == "openai_compat":
        preset = presets().get(config.preset or "", {})
        base_url = config.base_url or str(preset.get("base_url", "https://api.openai.com/v1"))
        chosen_model = model or config.model or str(preset.get("model", ""))
        api_key = config.resolve_api_key()
        if not api_key and preset.get("env"):
            api_key = os.environ.get(str(preset["env"]), "")
        if not api_key and not _is_local(base_url):
            raise ConfigError(
                f"profile {config.name!r} has no API key: set "
                f"{config.api_key_env or preset.get('env') or 'the api_key_env variable'}"
            )
        from ..core.providers.openai_compat import OpenAICompatProvider

        return OpenAICompatProvider(
            base_url=base_url,
            api_key=api_key,
            model=chosen_model,
            timeout=config.timeout,
            name=config.name,
            extra_body=dict(config.extra.get("extra_body") or {}),
        )

    if kind == "anthropic":
        api_key = config.resolve_api_key()
        if not api_key:
            raise ConfigError(
                f"profile {config.name!r} has no API key: set "
                f"{config.api_key_env or 'ANTHROPIC_API_KEY'}"
            )
        return AnthropicProvider(
            api_key=api_key,
            model=model or config.model,
            max_tokens=config.max_tokens,
            timeout=config.timeout,
            name=config.name,
        )

    if kind == "gemini":
        api_key = config.resolve_api_key() or os.environ.get("GEMINI_API_KEY", "")
        if not api_key:
            raise ConfigError(
                f"profile {config.name!r} has no API key: set "
                f"{config.api_key_env or 'GEMINI_API_KEY'}"
            )
        return GeminiProvider(
            api_key=api_key,
            model=model or config.model or "gemini-2.5-pro",
            timeout=config.timeout,
            name=config.name,
        )

    if kind == "text_protocol":
        if base_provider is None:
            raise ConfigError(
                "text_protocol wraps another provider; set `base_profile` and let "
                "Vayavya build the base first"
            )
        from ..core.providers.text_protocol import TextProtocolProvider

        return TextProtocolProvider(base=base_provider)

    raise ConfigError(
        f"unknown provider type {config.type!r}; use openai_compat, anthropic, "
        "gemini, text_protocol, or mock"
    )


def _is_local(base_url: str) -> bool:
    return any(
        host in base_url for host in ("localhost", "127.0.0.1", "0.0.0.0", "host.docker")
    )


# --------------------------------------------------------------------------- #
# Gemini
# --------------------------------------------------------------------------- #


class GeminiProvider(Provider):
    """Google Gemini `streamGenerateContent` over SSE.

    Kept deliberately small: message translation, SSE parsing, tool calls, usage.
    The one non-obvious part is that Gemini identifies a function response by
    name, not by call id, so the adapter remembers the id -> name mapping it
    created while streaming.
    """

    name = "gemini"

    def __init__(
        self,
        *,
        api_key: str,
        model: str = "gemini-2.5-pro",
        base_url: str = "https://generativelanguage.googleapis.com/v1beta",
        timeout: float = 120.0,
        name: str | None = None,
    ) -> None:
        self.api_key = api_key
        self.default_model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.name = name or f"gemini:{model}"
        self._call_names: dict[str, str] = {}

    # -- translation ------------------------------------------------------- #

    def _payload(self, request: ChatRequest) -> dict[str, Any]:
        system_parts: list[str] = []
        contents: list[dict[str, Any]] = []

        for message in request.messages:
            if message.role is Role.SYSTEM:
                system_parts.append(message.text)
                continue

            if message.role is Role.TOOL:
                tool_parts: list[dict[str, Any]] = []
                for result in message.tool_results:
                    tool_parts.append(
                        {
                            "functionResponse": {
                                "name": self._call_names.get(
                                    result.tool_call_id, result.tool_call_id
                                ),
                                "response": {"content": result.content},
                            }
                        }
                    )
                if tool_parts:
                    contents.append({"role": "user", "parts": tool_parts})
                continue

            role = "model" if message.role is Role.ASSISTANT else "user"
            message_parts: list[dict[str, Any]] = []
            for block in message.blocks:
                if isinstance(block, TextBlock) and block.text:
                    message_parts.append({"text": block.text})
                elif isinstance(block, ToolCallBlock):
                    message_parts.append(
                        {"functionCall": {"name": block.name, "args": block.arguments}}
                    )
            if message_parts:
                contents.append({"role": role, "parts": message_parts})

        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "maxOutputTokens": request.max_tokens,
                "temperature": request.temperature,
            },
        }
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}
        if request.tools:
            payload["tools"] = [
                {
                    "functionDeclarations": [
                        {
                            "name": tool.name,
                            "description": tool.description,
                            "parameters": tool.input_schema,
                        }
                        for tool in request.tools
                    ]
                }
            ]
        return payload

    # -- streaming --------------------------------------------------------- #

    async def stream(self, request: ChatRequest) -> AsyncIterator[Any]:
        model = request.model or self.default_model
        url = f"{self.base_url}/models/{model}:streamGenerateContent"
        headers = {
            "x-goog-api-key": self.api_key,
            "content-type": "application/json",
        }
        usage = Usage()
        stop_reason = "stop"
        saw_text = False

        async with httpx.AsyncClient(timeout=self.timeout) as client:
            async with client.stream(
                "POST",
                url,
                params={"alt": "sse"},
                headers=headers,
                json=self._payload(request),
            ) as response:
                if response.status_code >= 400:
                    body = (await response.aread()).decode("utf-8", "replace")[:800]
                    raise _http_error(response.status_code, body, self.name)

                async for line in response.aiter_lines():
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data or data == "[DONE]":
                        continue
                    try:
                        event = json.loads(data)
                    except json.JSONDecodeError:
                        continue

                    metadata = event.get("usageMetadata") or {}
                    if metadata:
                        usage = Usage(
                            int(metadata.get("promptTokenCount", 0) or 0),
                            int(metadata.get("candidatesTokenCount", 0) or 0),
                        )

                    for candidate in event.get("candidates") or []:
                        finish = candidate.get("finishReason")
                        if finish == "MAX_TOKENS":
                            stop_reason = "length"
                        parts = ((candidate.get("content") or {}).get("parts")) or []
                        calls: list[ToolCallBlock] = []
                        for part in parts:
                            text = part.get("text")
                            if text:
                                saw_text = True
                                yield TextDelta(text)
                            call = part.get("functionCall")
                            if call:
                                name = str(call.get("name") or "")
                                args = call.get("args") or {}
                                call_id = new_call_id()
                                self._call_names[call_id] = name
                                calls.append(ToolCallBlock(call_id, name, dict(args)))
                        if calls:
                            yield ToolCallsEvent(calls)

        if usage.total:
            yield UsageEvent(usage)
        yield Done(stop_reason=stop_reason if saw_text or usage.total else stop_reason)


def _http_error(status: int, body: str, provider: str) -> Exception:
    if status in (401, 403):
        return ProviderAuthError(f"{provider}: authentication failed ({status}): {body}")
    if status in (402, 429):
        return ProviderRateLimitError(f"{provider}: quota or rate limit ({status}): {body}")
    return ProviderError(f"{provider}: HTTP {status}: {body}")


# Imported late to keep the module importable without private attributes.
__all__ = ["build_provider", "presets", "GeminiProvider", "EXTRA_PRESETS"]

_ = Message  # re-exported for type checkers that follow translation helpers
