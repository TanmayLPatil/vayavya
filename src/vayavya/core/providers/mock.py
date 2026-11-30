"""Mock provider.

Enables the entire test suite, CI, and demos to run with no network and no API
key. It is also the mechanism for reproducible incident replay: a recorded
session can be re-driven deterministically to validate a policy change.

A scripted provider is not a testing convenience — an agent framework you cannot
test offline is an agent framework you cannot trust.
"""

from __future__ import annotations

from typing import Any, AsyncIterator

from .base import (
    Done,
    Provider,
    ProviderEvent,
    ReasoningDelta,
    TextDelta,
    ToolCallsEvent,
    UsageEvent,
    register_provider,
)
from ..kernel.types import ChatRequest, ToolCallBlock, Usage, new_call_id


class MockProvider(Provider):
    """Replays a script of responses.

    Each script item is either:
      - a string  -> assistant text
      - a dict    -> {"text": ..., "tool_calls": [{"name":..., "arguments":{...}}],
                      "reasoning": ..., "usage": (in, out)}
      - a callable(ChatRequest) -> either of the above
    """

    name = "mock"

    def __init__(
        self,
        script: list[Any] | None = None,
        *,
        model: str = "mock-model",
        name: str | None = None,
        echo: bool = False,
        delay: float = 0.0,
    ) -> None:
        self.script = list(script or [])
        self.default_model = model
        if name:
            self.name = name
        self.echo = echo
        # Artificial latency, so tests can exercise cancellation and timeouts
        # against a provider that does not finish instantly.
        self.delay = delay
        self.calls: list[ChatRequest] = []
        self._index = 0

    def reset(self) -> None:
        self._index = 0
        self.calls.clear()

    def enqueue(self, item: Any) -> None:
        self.script.append(item)

    def _next(self, request: ChatRequest) -> Any:
        if self._index < len(self.script):
            item = self.script[self._index]
            self._index += 1
        elif self.echo:
            # Echo mode: reply with the last user text. Keeps simple smoke
            # tests working without pre-scripting every turn.
            item = f"echo: {request.messages[-1].text}"
        else:
            item = "I have finished."
        if callable(item):
            return item(request)
        return item

    async def stream(self, request: ChatRequest) -> AsyncIterator[ProviderEvent]:
        self.calls.append(request)
        if self.delay:
            import asyncio

            await asyncio.sleep(self.delay)
        item = self._next(request)

        if isinstance(item, str):
            yield TextDelta(item)
            yield UsageEvent(
                Usage(
                    sum(m.approx_tokens() for m in request.messages),
                    max(1, len(item) // 4),
                )
            )
            yield Done("stop")
            return

        if isinstance(item, Exception):
            raise item

        reasoning = item.get("reasoning")
        if reasoning:
            yield ReasoningDelta(reasoning)

        text = item.get("text", "")
        if text:
            yield TextDelta(text)

        raw_calls = item.get("tool_calls") or []
        if raw_calls:
            calls = []
            for spec in raw_calls:
                if isinstance(spec, ToolCallBlock):
                    calls.append(spec)
                else:
                    calls.append(
                        ToolCallBlock(
                            spec.get("id") or new_call_id(),
                            spec["name"],
                            spec.get("arguments", {}) or {},
                        )
                    )
            yield ToolCallsEvent(calls)

        usage = item.get("usage")
        if usage:
            yield UsageEvent(Usage(*usage))
        else:
            yield UsageEvent(
                Usage(sum(m.approx_tokens() for m in request.messages), len(text) // 4)
            )

        yield Done("tool_use" if raw_calls else "stop")


@register_provider("mock")
def _factory(**kwargs: Any) -> MockProvider:
    return MockProvider(**kwargs)


# --------------------------------------------------------------------------- #
# Scripted scenario helpers for tests
# --------------------------------------------------------------------------- #


def scripted(*items: Any) -> MockProvider:
    return MockProvider(list(items))


def tool_call(name: str, **arguments: Any) -> dict[str, Any]:
    """Shorthand for a script item that calls exactly one tool."""
    return {"tool_calls": [{"name": name, "arguments": arguments}]}


def text(value: str) -> dict[str, Any]:
    return {"text": value}
