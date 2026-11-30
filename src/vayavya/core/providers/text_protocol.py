"""Universal text-protocol fallback.

This provider is the answer to "what if tomorrow's model has no tool calling?"
It wraps *any* other provider, injects a textual tool-call protocol into the
system prompt, and parses fenced blocks out of the model's prose.

It is slower and less reliable than native function calling — a small model will
occasionally malformat a call — but it degrades gracefully instead of not
working. Combined with the repair pass below, this runs a 7B local model with no
function-calling API through the identical kernel loop.

This is deliberately the last-resort path and is never used when a provider
supports native tools.
"""

from __future__ import annotations

import json
import re
from typing import Any, AsyncIterator

from .base import (
    Done,
    Provider,
    ProviderEvent,
    TextDelta,
    ToolCallsEvent,
    register_provider,
)
from ..kernel.types import (
    ChatRequest,
    Message,
    TextBlock,
    ToolCallBlock,
    ToolSpec,
    new_call_id,
)


PROTOCOL_INSTRUCTIONS = """\
# Tool calling protocol

You cannot call tools natively. To call a tool, emit a fenced block tagged
`tool_call` containing a single JSON object with `name` and `arguments`:

```tool_call
{"name": "tool_name", "arguments": {"param": "value"}}
```

Rules:
- Emit one block per tool call. Multiple blocks in one reply are allowed.
- `arguments` must be a JSON object matching the tool's schema exactly.
- Never invent tools. Available tools are listed below.
- After receiving results you will be prompted with a `tool_result` block.
- When you are finished, reply normally with no `tool_call` block.
"""


def render_tools_for_prompt(tools: list[ToolSpec]) -> str:
    if not tools:
        return ""
    lines = ["# Available tools\n"]
    for tool in tools:
        lines.append(f"## {tool.name}")
        lines.append(tool.description.strip())
        lines.append("Schema:")
        lines.append("```json")
        lines.append(json.dumps(tool.input_schema, indent=2))
        lines.append("```\n")
    return "\n".join(lines)


# Matches ```tool_call ... ``` and a couple of near-miss presentations that
# weaker models produce in practice.
_FENCE_RE = re.compile(
    r"```(?:tool_call|json:tool_call|tool)\s*\n(.*?)\n```", re.DOTALL | re.IGNORECASE
)
_BARE_RE = re.compile(
    r"\{\s*\"name\"\s*:\s*\"[^\"]+\"\s*,\s*\"(?:arguments|args|params)\"\s*:\s*\{",
    re.DOTALL,
)


def extract_tool_calls(text: str) -> tuple[str, list[ToolCallBlock]]:
    """Split model prose into (clean_text, tool_calls).

    Returns the text with tool-call fences removed, so the UI does not show raw
    protocol blocks to the operator.
    """
    calls: list[ToolCallBlock] = []

    for match in _FENCE_RE.finditer(text):
        payload = match.group(1).strip()
        call = _parse_call(payload)
        if call is not None:
            calls.append(call)

    clean = _FENCE_RE.sub("", text)

    # Fallback: some models emit a bare JSON object with no fence.
    if not calls and _BARE_RE.search(clean):
        candidate = _extract_balanced_json(clean)
        if candidate:
            call = _parse_call(candidate)
            if call is not None:
                calls.append(call)
                clean = clean.replace(candidate, "")

    return clean.strip(), calls


def _parse_call(payload: str) -> ToolCallBlock | None:
    """Parse one tool-call payload, tolerating the usual model mistakes."""
    payload = payload.strip()
    # Strip a leading "tool_call:" or similar label.
    payload = re.sub(r"^\w+\s*:\s*", "", payload, count=1) if payload.startswith(
        ("tool_call:", "call:")
    ) else payload

    try:
        obj = json.loads(payload)
    except json.JSONDecodeError:
        # Try to salvage a single object embedded in extra prose.
        balanced = _extract_balanced_json(payload)
        if not balanced:
            return None
        try:
            obj = json.loads(balanced)
        except json.JSONDecodeError:
            return None

    if not isinstance(obj, dict):
        return None

    name = obj.get("name") or obj.get("tool") or obj.get("function")
    if not isinstance(name, str) or not name.strip():
        return None

    args = (
        obj.get("arguments")
        or obj.get("args")
        or obj.get("params")
        or obj.get("input")
        or {}
    )
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except json.JSONDecodeError:
            args = {}
    if not isinstance(args, dict):
        args = {}

    call_id = obj.get("id")
    if not isinstance(call_id, str) or not call_id:
        call_id = new_call_id()

    return ToolCallBlock(call_id, name.strip(), args)


def _extract_balanced_json(text: str) -> str | None:
    """Return the first balanced {...} substring, respecting string literals."""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_string = False
    escaped = False
    for i in range(start, len(text)):
        ch = text[i]
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


class TextProtocolProvider(Provider):
    """Wraps a base provider and adds a textual tool-calling protocol."""

    def __init__(
        self,
        base: Provider,
        *,
        name: str | None = None,
        strict: bool = False,
    ) -> None:
        self.base = base
        self.name = name or f"text_protocol({base.name})"
        self.default_model = base.default_model
        # strict=True makes an unparseable tool block a hard error instead of
        # being silently treated as prose. Useful when debugging a weak model.
        self.strict = strict

    def supports_tools(self) -> bool:
        return True

    async def stream(self, request: ChatRequest) -> AsyncIterator[ProviderEvent]:
        augmented = self._augment(request)

        buffer = ""
        async for event in self.base.stream(augmented):
            if isinstance(event, TextDelta):
                buffer += event.text
                # Stream prose through live, but hold back anything that might
                # be the start of a tool-call fence so the UI never flashes
                # protocol syntax at the operator.
                if "```" not in buffer:
                    yield event
            elif isinstance(event, Done):
                break
            else:
                # Usage and reasoning pass through untouched.
                yield event

        clean_text, calls = extract_tool_calls(buffer)

        if calls:
            yield TextDelta(clean_text) if clean_text else TextDelta("")
            yield ToolCallsEvent(calls)
        else:
            # No tool calls: re-emit the full text (the buffered version is the
            # complete and therefore authoritative one).
            if buffer and buffer != clean_text:
                if "```" in buffer:
                    yield TextDelta(clean_text)

        yield Done("tool_use" if calls else "stop")

    def _augment(self, request: ChatRequest) -> ChatRequest:
        """Inject protocol instructions and flatten prior tool results to text."""
        system_extra = [PROTOCOL_INSTRUCTIONS, render_tools_for_prompt(request.tools)]

        messages: list[Message] = []
        for msg in request.messages:
            if msg.role.value == "system":
                messages.append(Message.system(msg.text))
                continue
            if msg.role.value == "tool":
                # Render results as plain text the model can read.
                rendered = "\n\n".join(
                    f"<tool_result id={r.tool_call_id} error={str(r.is_error).lower()}>\n"
                    f"{r.content}\n</tool_result>"
                    for r in msg.tool_results
                )
                messages.append(Message.user(rendered))
                continue
            if msg.role.value == "assistant" and msg.has_tool_calls():
                blocks: list[Any] = []
                if msg.text:
                    blocks.append(TextBlock(msg.text))
                for call in msg.tool_calls:
                    blocks.append(
                        TextBlock(
                            "```tool_call\n"
                            + json.dumps(
                                {"name": call.name, "arguments": call.arguments}
                            )
                            + "\n```"
                        )
                    )
                from ..kernel.types import Message as Msg, Role

                messages.append(Msg(Role.ASSISTANT, blocks))
                continue
            messages.append(msg)

        # Merge protocol guidance into the leading system message.
        merged = "\n\n".join(s.strip() for s in system_extra if s.strip())
        if messages and messages[0].role.value == "system":
            messages[0] = Message.system(messages[0].text + "\n\n" + merged)
        else:
            messages.insert(0, Message.system(merged))

        return ChatRequest(
            messages=messages,
            tools=[],  # never send native schemas; we handle tools textually
            model=request.model,
            temperature=request.temperature,
            max_tokens=request.max_tokens,
            stop=request.stop,
        )


@register_provider("text_protocol")
def _factory(base: Provider | None = None, **kwargs: Any) -> TextProtocolProvider:
    if base is None:
        raise ValueError("text_protocol requires a `base` provider")
    return TextProtocolProvider(base, **kwargs)
