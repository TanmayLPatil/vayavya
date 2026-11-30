"""OpenAI-compatible provider.

One adapter, many vendors. DeepSeek, OpenAI, Groq, Together, Fireworks,
OpenRouter, Perplexity, and any local server exposing the OpenAI schema
(vLLM, Ollama, LM Studio, llama.cpp) all speak this protocol. Switching vendors
is therefore a base_url + api_key + model change, never a code change.

That property is the whole reason this is the default adapter: it is the
broadest single lever we have for staying provider-independent.
"""

from __future__ import annotations

import json
import os
from typing import Any, AsyncIterator

import httpx

from .base import (
    Done,
    Provider,
    ProviderEvent,
    ReasoningDelta,
    TextDelta,
    ToolCallsEvent,
    UsageEvent,
    register_provider,
    tools_to_openai,
)
from ..kernel.errors import (
    ProviderAuthError,
    ProviderError,
    ProviderProtocolError,
    ProviderRateLimitError,
)
from ..kernel.types import (
    ChatRequest,
    Message,
    Role,
    ToolCallBlock,
    new_call_id,
)


# --------------------------------------------------------------------------- #
# Message translation
# --------------------------------------------------------------------------- #


def messages_to_openai(messages: list[Message]) -> list[dict[str, Any]]:
    """Flatten canonical messages into OpenAI chat format.

    The OpenAI schema is flat where ours is block-based, so tool calls and tool
    results become top-level fields rather than content blocks. All information
    survives the round trip because we store the originating call id.
    """
    out: list[dict[str, Any]] = []

    for msg in messages:
        if msg.role is Role.TOOL:
            # Each tool result is its own message in OpenAI semantics.
            for result in msg.tool_results:
                out.append(
                    {
                        "role": "tool",
                        "tool_call_id": result.tool_call_id,
                        "content": result.content,
                    }
                )
            continue

        text = msg.text
        entry: dict[str, Any] = {"role": msg.role.value}

        if msg.role is Role.ASSISTANT and msg.has_tool_calls():
            entry["content"] = text or None
            entry["tool_calls"] = [
                {
                    "id": call.id,
                    "type": "function",
                    "function": {
                        "name": call.name,
                        "arguments": json.dumps(call.arguments),
                    },
                }
                for call in msg.tool_calls
            ]
        else:
            entry["content"] = text

        out.append(entry)

    return out


class OpenAICompatProvider(Provider):
    """Chat-completions provider for any OpenAI-schema endpoint."""

    def __init__(
        self,
        *,
        base_url: str = "https://api.openai.com/v1",
        api_key: str | None = None,
        model: str = "gpt-4o-mini",
        timeout: float = 120.0,
        name: str | None = None,
        default_headers: dict[str, str] | None = None,
        extra_body: dict[str, Any] | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.default_model = model
        self.name = name or f"openai_compat:{model}"
        self.timeout = timeout
        self.default_headers = default_headers or {}
        self.extra_body = extra_body or {}
        self._client: httpx.AsyncClient | None = None

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        headers.update(self.default_headers)
        return headers

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                base_url=self.base_url, timeout=self.timeout
            )
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()

    def _payload(self, request: ChatRequest) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "model": request.model or self.default_model,
            "messages": messages_to_openai(request.messages),
            "temperature": request.temperature,
            "max_tokens": request.max_tokens,
            "stream": True,
        }
        if request.tools:
            payload["tools"] = tools_to_openai(request.tools)
        if request.stop:
            payload["stop"] = request.stop
        for key, value in self.extra_body.items():
            payload.setdefault(key, value)
        return payload

    async def stream(self, request: ChatRequest) -> AsyncIterator[ProviderEvent]:
        client = await self._get_client()
        payload = self._payload(request)

        # Tool calls arrive as fragments keyed by index; accumulate then emit.
        pending: dict[int, dict[str, Any]] = {}
        usage = None
        stop_reason = "stop"

        try:
            async with client.stream(
                "POST", "/chat/completions", json=payload, headers=self._headers()
            ) as response:
                if response.status_code == 401:
                    raise ProviderAuthError(
                        f"{self.name}: authentication failed (401)"
                    )
                if response.status_code == 429:
                    raise ProviderRateLimitError(f"{self.name}: rate limited (429)")
                if response.status_code >= 400:
                    body = (await response.aread()).decode("utf-8", "replace")
                    raise ProviderError(
                        f"{self.name}: HTTP {response.status_code}: {body[:500]}"
                    )

                async for line in response.aiter_lines():
                    if not line or not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if data == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data)
                    except json.JSONDecodeError:
                        continue

                    if "usage" in chunk and chunk["usage"]:
                        from ..kernel.types import Usage

                        usage = Usage(
                            chunk["usage"].get("prompt_tokens", 0),
                            chunk["usage"].get("completion_tokens", 0),
                        )

                    # A vendor, proxy or gateway can emit a syntactically valid
                    # chunk whose shape is wrong — `choices` holding a string, a
                    # delta that is not an object. Dereferencing those used to
                    # raise AttributeError out of the adapter and kill the run
                    # mid-stream, which is a denial of service dressed as a
                    # protocol error. Wrong shapes are skipped instead, exactly
                    # like unparseable JSON above.
                    choices = chunk.get("choices")
                    if not isinstance(choices, list):
                        continue

                    for choice in choices:
                        if not isinstance(choice, dict):
                            continue
                        delta = choice.get("delta")
                        if not isinstance(delta, dict):
                            delta = {}

                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            yield TextDelta(content)

                        reasoning = delta.get("reasoning_content") or delta.get(
                            "reasoning"
                        )
                        if isinstance(reasoning, str) and reasoning:
                            yield ReasoningDelta(reasoning)

                        pending_calls = delta.get("tool_calls")
                        if not isinstance(pending_calls, list):
                            pending_calls = []
                        for tc in pending_calls:
                            if not isinstance(tc, dict):
                                continue
                            idx = tc.get("index", 0)
                            slot = pending.setdefault(
                                idx, {"id": "", "name": "", "arguments": ""}
                            )
                            if tc.get("id"):
                                slot["id"] = str(tc["id"])
                            fn = tc.get("function")
                            if not isinstance(fn, dict):
                                continue
                            if fn.get("name"):
                                slot["name"] += str(fn["name"])
                            if fn.get("arguments"):
                                raw_args = fn["arguments"]
                                slot["arguments"] += (
                                    raw_args
                                    if isinstance(raw_args, str)
                                    else json.dumps(raw_args)
                                )

                        if choice.get("finish_reason"):
                            stop_reason = choice["finish_reason"]

        except httpx.RequestError as exc:
            raise ProviderError(f"{self.name}: network error: {exc}") from exc

        if pending:
            calls = []
            for idx in sorted(pending):
                slot = pending[idx]
                if not slot["name"]:
                    continue
                calls.append(
                    ToolCallBlock(
                        id=slot["id"] or new_call_id(),
                        name=slot["name"],
                        arguments=_parse_arguments(slot["arguments"], self.name),
                    )
                )
            if calls:
                yield ToolCallsEvent(calls)

        if usage is not None:
            yield UsageEvent(usage)
        yield Done(stop_reason)


def _parse_arguments(raw: str, provider_name: str) -> dict[str, Any]:
    """Parse streamed JSON arguments, tolerating provider quirks.

    Some vendors emit empty strings for zero-argument calls, and some emit
    trailing garbage. A model that cannot format arguments should not crash the
    run; it should receive a clear error and retry.
    """
    if not raw or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderProtocolError(
            f"{provider_name}: malformed tool arguments: {raw[:200]!r}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ProviderProtocolError(
            f"{provider_name}: tool arguments must be an object, got {type(parsed).__name__}"
        )
    return parsed


@register_provider("openai_compat")
def _factory(**kwargs: Any) -> OpenAICompatProvider:
    return OpenAICompatProvider(**kwargs)


# Convenience presets. Each is still just an OpenAICompatProvider with a
# different base_url, which is the point: vendor presets are config, not code.
PRESETS: dict[str, dict[str, Any]] = {
    "deepseek": {
        "base_url": "https://api.deepseek.com/v1",
        # Verified against api-docs.deepseek.com this release. Model ids are a
        # vendor decision and change without notice; a stale default fails with a
        # 404 the first time a user runs it, which is a poor first impression.
        "model": "deepseek-flash",
        "env": "DEEPSEEK_API_KEY",
    },
    "openai": {
        "base_url": "https://api.openai.com/v1",
        "model": "gpt-4o-mini",
        "env": "OPENAI_API_KEY",
    },
    "groq": {
        "base_url": "https://api.groq.com/openai/v1",
        "model": "llama-3.3-70b-versatile",
        "env": "GROQ_API_KEY",
    },
    "openrouter": {
        "base_url": "https://openrouter.ai/api/v1",
        "model": "anthropic/claude-3.5-sonnet",
        "env": "OPENROUTER_API_KEY",
    },
    "together": {
        "base_url": "https://api.together.xyz/v1",
        "model": "meta-llama/Llama-3.3-70B-Instruct-Turbo",
        "env": "TOGETHER_API_KEY",
    },
    "ollama": {
        "base_url": "http://localhost:11434/v1",
        "model": "qwen2.5:14b",
        "env": "OLLAMA_API_KEY",
    },
    "lmstudio": {
        "base_url": "http://localhost:1234/v1",
        "model": "local-model",
        "env": "LMSTUDIO_API_KEY",
    },
    "vllm": {
        "base_url": "http://localhost:8000/v1",
        "model": "local-model",
        "env": "VLLM_API_KEY",
    },
}
