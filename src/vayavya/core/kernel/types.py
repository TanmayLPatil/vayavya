"""Canonical message and tool model for the Vayavya kernel.

This module is the single vocabulary the kernel speaks. Vendor payloads never
cross this boundary: provider adapters translate *into* these types on the way
out and back into them on the way in. Adding a model vendor is therefore an
adapter concern, never a kernel change.

The design uses tagged content blocks rather than flat strings because tool
calls, tool results, reasoning traces, and future modalities (images, documents,
audio) compose without a schema migration.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal

# --------------------------------------------------------------------------- #
# Risk classification
# --------------------------------------------------------------------------- #


class Risk(str, Enum):
    """How much damage a tool invocation can do.

    Ordering is meaningful and used by the policy engine for thresholds.
    """

    PASSIVE = "passive"        # reads local data, no network egress
    ACTIVE_SAFE = "active-safe"  # network reads against authorised targets
    INTRUSIVE = "intrusive"    # may alter remote state; needs approval by default
    DESTRUCTIVE = "destructive"  # may destroy data or systems; approval mandatory

    @property
    def rank(self) -> int:
        return _RISK_ORDER.index(self)

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Risk):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Risk):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Risk):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Risk):
            return self.rank < other.rank
        return NotImplemented


_RISK_ORDER: list[Risk] = [Risk.PASSIVE, Risk.ACTIVE_SAFE, Risk.INTRUSIVE, Risk.DESTRUCTIVE]


def risk_from_str(value: str) -> Risk:
    normalised = value.strip().lower().replace("_", "-")
    for risk in Risk:
        if risk.value == normalised:
            return risk
    raise ValueError(f"unknown risk level: {value!r}")


# --------------------------------------------------------------------------- #
# Content blocks
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class TextBlock:
    text: str

    kind: Literal["text"] = field(default="text", init=False, repr=False)


@dataclass(slots=True)
class ReasoningBlock:
    """A model's reasoning trace.

    Adapters may drop these when a provider cannot replay them; the kernel
    never depends on them being present.
    """

    text: str

    kind: Literal["reasoning"] = field(default="reasoning", init=False, repr=False)


@dataclass(slots=True)
class ImageBlock:
    media_type: str
    data: str  # base64

    kind: Literal["image"] = field(default="image", init=False, repr=False)


@dataclass(slots=True)
class ToolCallBlock:
    """A model's request to run a tool. `arguments` is always a parsed dict."""

    id: str
    name: str
    arguments: dict[str, Any]

    kind: Literal["tool_call"] = field(default="tool_call", init=False, repr=False)


@dataclass(slots=True)
class ToolResultBlock:
    """The outcome of a tool call, rendered for the model.

    `tool_call_id` links back to the originating ToolCallBlock. `is_error`
    signals failure to the model so it can self-correct rather than assuming
    success.
    """

    tool_call_id: str
    content: str
    is_error: bool = False
    # Structured payload for the System tier (findings, evidence). Never sent
    # to the model; it exists so downstream consumers do not parse prose.
    data: Any = None

    kind: Literal["tool_result"] = field(default="tool_result", init=False, repr=False)


Block = TextBlock | ReasoningBlock | ImageBlock | ToolCallBlock | ToolResultBlock


# --------------------------------------------------------------------------- #
# Messages
# --------------------------------------------------------------------------- #


class Role(str, Enum):
    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


@dataclass(slots=True)
class Message:
    role: Role
    blocks: list[Block] = field(default_factory=list)

    # -- constructors ------------------------------------------------------ #

    @classmethod
    def system(cls, text: str) -> Message:
        return cls(Role.SYSTEM, [TextBlock(text)])

    @classmethod
    def user(cls, text: str) -> Message:
        return cls(Role.USER, [TextBlock(text)])

    @classmethod
    def assistant(cls, *blocks: Block) -> Message:
        return cls(Role.ASSISTANT, list(blocks))

    @classmethod
    def tool_result(cls, *results: ToolResultBlock) -> Message:
        return cls(Role.TOOL, list(results))

    # -- accessors --------------------------------------------------------- #

    @property
    def text(self) -> str:
        """Concatenated text of all text and tool-result blocks.

        Tool results are included so that `message.text` answers the obvious
        question ("what does this message say?") for tool messages too. Wire
        adapters still read `tool_results` directly where the protocol needs
        the structured form.
        """
        parts = []
        for block in self.blocks:
            if isinstance(block, TextBlock):
                parts.append(block.text)
            elif isinstance(block, ToolResultBlock):
                parts.append(block.content)
        return "\n".join(parts)

    @property
    def tool_calls(self) -> list[ToolCallBlock]:
        return [b for b in self.blocks if isinstance(b, ToolCallBlock)]

    @property
    def tool_results(self) -> list[ToolResultBlock]:
        return [b for b in self.blocks if isinstance(b, ToolResultBlock)]

    def has_tool_calls(self) -> bool:
        return any(isinstance(b, ToolCallBlock) for b in self.blocks)

    # -- serialisation ----------------------------------------------------- #

    def to_dict(self) -> dict[str, Any]:
        return {
            "role": self.role.value,
            "blocks": [_block_to_dict(b) for b in self.blocks],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Message:
        return cls(
            role=Role(raw["role"]),
            blocks=[_block_from_dict(b) for b in raw.get("blocks", [])],
        )

    def approx_tokens(self) -> int:
        """Cheap token estimate: ~4 chars/token, block-structure aware.

        Deliberately approximate. A real tokeniser would tie the kernel to one
        vendor's vocabulary, which defeats the point of the abstraction.
        """
        total = 0
        for block in self.blocks:
            if isinstance(block, (TextBlock, ReasoningBlock)):
                total += len(block.text) // 4 + 1
            elif isinstance(block, ToolCallBlock):
                total += len(block.name) // 4 + len(json.dumps(block.arguments)) // 4 + 8
            elif isinstance(block, ToolResultBlock):
                total += len(block.content) // 4 + 8
            elif isinstance(block, ImageBlock):
                total += 850  # rough fixed cost for an image
        return total


def _block_to_dict(block: Block) -> dict[str, Any]:
    if isinstance(block, TextBlock):
        return {"kind": "text", "text": block.text}
    if isinstance(block, ReasoningBlock):
        return {"kind": "reasoning", "text": block.text}
    if isinstance(block, ImageBlock):
        return {"kind": "image", "media_type": block.media_type, "data": block.data}
    if isinstance(block, ToolCallBlock):
        return {
            "kind": "tool_call",
            "id": block.id,
            "name": block.name,
            "arguments": block.arguments,
        }
    if isinstance(block, ToolResultBlock):
        return {
            "kind": "tool_result",
            "tool_call_id": block.tool_call_id,
            "content": block.content,
            "is_error": block.is_error,
        }
    raise TypeError(f"unserialisable block: {type(block)!r}")


def _block_from_dict(raw: dict[str, Any]) -> Block:
    kind = raw["kind"]
    if kind == "text":
        return TextBlock(raw["text"])
    if kind == "reasoning":
        return ReasoningBlock(raw["text"])
    if kind == "image":
        return ImageBlock(raw["media_type"], raw["data"])
    if kind == "tool_call":
        return ToolCallBlock(raw["id"], raw["name"], raw["arguments"])
    if kind == "tool_result":
        return ToolResultBlock(
            raw["tool_call_id"], raw["content"], raw.get("is_error", False)
        )
    raise ValueError(f"unknown block kind: {kind!r}")


# --------------------------------------------------------------------------- #
# Tool specification and results
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class ToolSpec:
    """The provider-facing description of a tool.

    Kept separate from the Tool implementation so adapters receive a pure data
    structure and tools stay free of wire-format concerns.
    """

    name: str
    description: str
    input_schema: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": self.input_schema,
        }


@dataclass(slots=True)
class ToolResult:
    content: str
    is_error: bool = False
    data: Any = None

    @classmethod
    def ok(cls, content: str, data: Any = None) -> ToolResult:
        return cls(content, False, data)

    @classmethod
    def error(cls, content: str, data: Any = None) -> ToolResult:
        return cls(content, True, data)


# --------------------------------------------------------------------------- #
# Chat request / usage
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class ChatRequest:
    messages: list[Message]
    tools: list[ToolSpec] = field(default_factory=list)
    model: str = ""
    temperature: float = 0.0
    max_tokens: int = 4096
    stop: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0

    def __add__(self, other: Usage) -> Usage:
        return Usage(
            self.input_tokens + other.input_tokens,
            self.output_tokens + other.output_tokens,
        )

    @property
    def total(self) -> int:
        return self.input_tokens + self.output_tokens


# --------------------------------------------------------------------------- #
# Targets (what a tool call touches)
# --------------------------------------------------------------------------- #


@dataclass(slots=True, frozen=True)
class Target:
    """A resource a tool call intends to touch.

    The scope engine matches these against the rules of engagement. Because
    `Tool.targets()` declares them *before* execution, scope enforcement works
    for arbitrary and later-loaded tools, not just built-in ones.
    """

    kind: Literal["network", "file", "process", "unknown"] = "unknown"
    value: str = ""          # hostname, ip, path, or command
    port: int | None = None
    protocol: str | None = None

    def describe(self) -> str:
        if self.kind == "network":
            base = self.value if not self.port else f"{self.value}:{self.port}"
            return f"network:{base}"
        return f"{self.kind}:{self.value}"


def new_call_id() -> str:
    return f"call_{uuid.uuid4().hex[:16]}"


def now_ms() -> int:
    return int(time.time() * 1000)
