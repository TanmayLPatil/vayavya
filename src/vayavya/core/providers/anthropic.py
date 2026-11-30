"""Anthropic Messages API provider.

Included specifically to prove the abstraction holds across genuinely different
wire formats. Anthropic differs from OpenAI in ways that matter:

- system prompt is a top-level parameter, not a message
- tool calls are `tool_use` content blocks, results are `tool_result` blocks
  inside a *user* message
- input is pre-parsed JSON, not a string that must be decoded
- streaming uses typed events (`content_block_delta`, etc.)

If the kernel survives this translation, it survives anything.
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
    tools_to_anthropic,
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
    Usage,
)


ANTHROPIC_VERSION = "2023-06-01"


def messages_to_anthropic(
    messages: list[Message],
) -> tuple[str, list[dict[str, Any]]]:
    """Split canonical messages into (system_prompt, anthropic_messages)."""
    system_parts: list[str] = []
    out: list[dict[str, Any]] = []

    for msg in messages:
        if msg.role is Role.SYSTEM:
            system_parts.append(msg.text)
            continue

        if msg.role is Role.TOOL:
            # Anthropic expects tool results as user-role content blocks.
            blocks = [
                {
                    "type": "tool_result",
                    "tool_use_id": r.tool_call_id,
                    "content": r.content,
                    **({"is_error": True} if r.is_error else {}),
                }
                for r in msg.tool_results
            ]
            if blocks:
                out.append({"role": "user", "content": blocks})
            continue

        if msg.role is Role.ASSISTANT:
            assistant_blocks: list[dict[str, Any]] = []
            text = msg.text
            if text:
                assistant_blocks.append({"type": "text", "text": text})
            for call in msg.tool_calls:
                assistant_blocks.append(
                    {
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": call.arguments,
                    }
                )
            if assistant_blocks:
                out.append({"role": "assistant", "content": assistant_blocks})
            continue

        out.append({"role": "user", "content": msg.text})

    return "\n\n".join(system_parts), out


class AnthropicProvider(Provider):
    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str = "claude-sonnet-4-20250514",
        base_url: str = "https://api.anthropic.com/v1",
        max_tokens: int = 8192,
        timeout: float = 120.0,
        name: str | None = None,
    ) -> None:
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.default_model = model
        self.base_url = base_url.rstrip("/")
        self.default_max_tokens = max_tokens
        self.name = name or f"anthropic:{model}"
        self.timeout = timeout
        self._client: httpx.AsyncClient | None = None

    def _headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "x-api-key": self.api_key,
            "anthropic-version": ANTHROPIC_VERSION,
        }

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
        system, msgs = messages_to_anthropic(request.messages)
        payload: dict[str, Any] = {
            "model": request.model or self.default_model,
            "max_tokens": request.max_tokens or self.default_max_tokens,
            "messages": msgs,
            "temperature": request.temperature,
            "stream": True,
        }
        if system:
            payload["system"] = system
        if request.tools:
            payload["tools"] = tools_to_anthropic(request.tools)
        if request.stop:
            payload["stop_sequences"] = request.stop
        return payload

    async def stream(self, request: ChatRequest) -> AsyncIterator[ProviderEvent]:
        client = await self._get_client()
        payload = self._payload(request)

        # Anthropic streams tool_use as JSON fragments per content block index.
        current_blocks: dict[int, dict[str, Any]] = {}
        stop_reason = "stop"
        usage = Usage()

        try:
            async with client.stream(
                "POST", "/messages", json=payload, headers=self._headers()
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
                    try:
                        evt = json.loads(data)
                    except json.JSONDecodeError:
                        continue

                    # Syntactically valid but wrongly shaped events must be
                    # skipped, not dereferenced. A gateway or a vendor bug that
                    # sends `content_block` as a string used to raise
                    # AttributeError straight out of the adapter and kill the run
                    # mid-stream — a denial of service dressed as a protocol error.
                    if not isinstance(evt, dict):
                        continue

                    etype = evt.get("type")

                    if etype == "content_block_start":
                        idx = evt.get("index", 0)
                        block = evt.get("content_block")
                        if not isinstance(block, dict):
                            continue
                        if block.get("type") == "tool_use":
                            current_blocks[idx] = {
                                "id": block.get("id", ""),
                                "name": block.get("name", ""),
                                "json": "",
                            }
                        elif block.get("type") == "text" and block.get("text"):
                            yield TextDelta(str(block["text"]))

                    elif etype == "content_block_delta":
                        idx = evt.get("index", 0)
                        delta = evt.get("delta")
                        if not isinstance(delta, dict):
                            continue
                        dtype = delta.get("type")

                        if dtype == "text_delta":
                            text = delta.get("text")
                            if isinstance(text, str) and text:
                                yield TextDelta(text)
                        elif dtype == "thinking_delta":
                            thinking = delta.get("thinking")
                            if isinstance(thinking, str) and thinking:
                                yield ReasoningDelta(thinking)
                        elif dtype == "input_json_delta":
                            if idx in current_blocks:
                                partial = delta.get("partial_json")
                                if isinstance(partial, str):
                                    current_blocks[idx]["json"] += partial

                    elif etype == "message_delta":
                        delta = evt.get("delta")
                        if isinstance(delta, dict) and delta.get("stop_reason"):
                            stop_reason = delta["stop_reason"]
                        u = evt.get("usage")
                        if isinstance(u, dict) and u:
                            usage.output_tokens = u.get("output_tokens", 0)

                    elif etype == "message_start":
                        message = evt.get("message")
                        u = message.get("usage") if isinstance(message, dict) else None
                        if isinstance(u, dict) and u:
                            usage.input_tokens = u.get("input_tokens", 0)

                    elif etype == "error":
                        err = evt.get("error")
                        if isinstance(err, dict):
                            raise ProviderError(
                                f"{self.name}: {err.get('type')}: {err.get('message')}"
                            )
                        # The vendor failed but did not say why in the documented
                        # shape. Report what arrived rather than "None: None",
                        # which tells an operator nothing about what to fix.
                        raise ProviderError(
                            f"{self.name}: error event with unexpected payload: "
                            f"{str(err)[:200]!r}"
                        )

        except httpx.RequestError as exc:
            raise ProviderError(f"{self.name}: network error: {exc}") from exc

        calls: list[ToolCallBlock] = []
        for idx in sorted(current_blocks):
            slot = current_blocks[idx]
            if not slot["name"]:
                continue
            args: dict[str, Any] = {}
            if slot["json"].strip():
                try:
                    parsed = json.loads(slot["json"])
                except json.JSONDecodeError as exc:
                    raise ProviderProtocolError(
                        f"{self.name}: malformed tool input: {slot['json'][:200]!r}"
                    ) from exc
                if isinstance(parsed, dict):
                    args = parsed
            calls.append(ToolCallBlock(slot["id"], slot["name"], args))

        if calls:
            yield ToolCallsEvent(calls)
        yield UsageEvent(usage)
        yield Done(stop_reason)


@register_provider("anthropic")
def _factory(**kwargs: Any) -> AnthropicProvider:
    return AnthropicProvider(**kwargs)
