"""Provider abstraction: the seam that makes the model a peripheral.

The kernel speaks `ChatRequest`/`Message`. A provider translates that into one
vendor's wire format and translates the response back. Nothing above this layer
knows which vendor answered.

Two calling conventions, both supported:

- `complete()` returns a fully assembled `AssistantTurn`. Simple, and what the
  kernel uses by default.
- `stream()` yields incremental events for live UI feedback.

Adapters implement `stream()` and get `complete()` from the base class, so a new
vendor only needs one method.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any, AsyncIterator

from ..kernel.types import (
    ChatRequest,
    Message,
    ReasoningBlock,
    Role,
    TextBlock,
    ToolCallBlock,
    ToolSpec,
    Usage,
)


# --------------------------------------------------------------------------- #
# Streaming events from a provider
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class TextDelta:
    text: str


@dataclass(slots=True)
class ReasoningDelta:
    text: str


@dataclass(slots=True)
class ToolCallsEvent:
    """A complete set of tool calls, emitted once the provider has finished
    assembling them (providers stream tool-call fragments, not whole calls)."""

    calls: list[ToolCallBlock]


@dataclass(slots=True)
class UsageEvent:
    usage: Usage


@dataclass(slots=True)
class Done:
    stop_reason: str = "stop"


ProviderEvent = TextDelta | ReasoningDelta | ToolCallsEvent | UsageEvent | Done


# --------------------------------------------------------------------------- #
# Assembled turn
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class AssistantTurn:
    """A complete assistant response, normalised across all providers."""

    message: Message
    usage: Usage = field(default_factory=Usage)
    stop_reason: str = "stop"

    @property
    def tool_calls(self):
        return self.message.tool_calls

    @property
    def text(self) -> str:
        return self.message.text


# --------------------------------------------------------------------------- #
# Base provider
# --------------------------------------------------------------------------- #


class Provider(abc.ABC):
    """Base class for all model providers.

    Subclasses implement `stream()`. `complete()` is provided and is the only
    method the kernel requires, because streaming support varies wildly across
    vendors and backends and must never be a correctness requirement.
    """

    #: Human-readable identifier, e.g. "deepseek-chat" or "anthropic".
    name: str = "provider"

    #: Default model id when a request does not specify one.
    default_model: str = ""

    @abc.abstractmethod
    def stream(self, request: ChatRequest) -> AsyncIterator[ProviderEvent]:
        """Stream a response. Must always terminate with a `Done` event."""
        raise NotImplementedError

    async def complete(self, request: ChatRequest) -> AssistantTurn:
        """Consume the stream and assemble a normalised turn."""
        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_calls: list[ToolCallBlock] = []
        usage = Usage()
        stop_reason = "stop"

        async for event in self.stream(request):
            if isinstance(event, TextDelta):
                text_parts.append(event.text)
            elif isinstance(event, ReasoningDelta):
                reasoning_parts.append(event.text)
            elif isinstance(event, ToolCallsEvent):
                tool_calls.extend(event.calls)
            elif isinstance(event, UsageEvent):
                usage = event.usage
            elif isinstance(event, Done):
                stop_reason = event.stop_reason

        blocks: list[Any] = []
        if reasoning_parts:
            blocks.append(ReasoningBlock("".join(reasoning_parts)))
        text = "".join(text_parts)
        if text:
            blocks.append(TextBlock(text))
        blocks.extend(tool_calls)

        return AssistantTurn(
            message=Message(Role.ASSISTANT, blocks),
            usage=usage,
            stop_reason=stop_reason,
        )

    def supports_tools(self) -> bool:
        """Whether this provider can accept native tool schemas."""
        return True

    def __repr__(self) -> str:
        return f"<{type(self).__name__} name={self.name!r}>"


# --------------------------------------------------------------------------- #
# Registry
# --------------------------------------------------------------------------- #


class ProviderRegistry:
    """Maps provider type names to factory callables.

    Enables declarative config ("type: openai_compat") and third-party
    registration without editing the kernel.
    """

    def __init__(self) -> None:
        self._factories: dict[str, Any] = {}

    def register(self, type_name: str, factory: Any) -> None:
        self._factories[type_name] = factory

    def create(self, type_name: str, **kwargs: Any) -> Provider:
        if type_name not in self._factories:
            available = ", ".join(sorted(self._factories)) or "<none>"
            raise KeyError(
                f"unknown provider type {type_name!r}; available: {available}"
            )
        return self._factories[type_name](**kwargs)

    def known(self) -> list[str]:
        return sorted(self._factories)


default_registry = ProviderRegistry()


def register_provider(type_name: str):
    """Decorator form of registry registration."""

    def decorator(factory: Any) -> Any:
        default_registry.register(type_name, factory)
        return factory

    return decorator


# --------------------------------------------------------------------------- #
# Tool-schema transpilation helpers
# --------------------------------------------------------------------------- #


def tools_to_openai(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description,
                "parameters": t.input_schema,
            },
        }
        for t in tools
    ]


def tools_to_anthropic(tools: list[ToolSpec]) -> list[dict[str, Any]]:
    return [
        {
            "name": t.name,
            "description": t.description,
            "input_schema": t.input_schema,
        }
        for t in tools
    ]
