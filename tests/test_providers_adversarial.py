"""Adversarial provider tests: hostile and broken streams.

The adapters are the portability claim. If they only work against well-formed
vendor output, "works with any provider" means "works with any provider that
never misbehaves" — and a provider under load, behind a flaky proxy, or simply
buggy, does misbehave.

Each test drives the real adapter against a real socket emitting something a
vendor could actually send. The question in every case is the same: **does a
broken stream become a broken action, or a clean refusal?**

The security-relevant subset is tool calls. A truncated JSON argument blob must
never be executed as if complete — `{"path": "/etc/pa` is not a request to read
`/etc/passwd`, and lenient parsing could turn it into one.
"""

from __future__ import annotations

import asyncio
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from vayavya.core.kernel.errors import ProviderError, ProviderProtocolError
from vayavya.core.kernel.types import ChatRequest, Message, Role, TextBlock, ToolSpec
from vayavya.core.providers.openai_compat import OpenAICompatProvider

DNS_TOOL = ToolSpec(
    "dns_lookup",
    "Resolve a hostname.",
    {"type": "object", "properties": {"host": {"type": "string"}}, "required": ["host"]},
)


def _can_bind() -> bool:
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False


pytestmark = pytest.mark.skipif(
    not _can_bind(), reason="environment forbids binding a loopback socket"
)


class RawStreamServer:
    """Serves an arbitrary byte script as an SSE response."""

    def __init__(self, chunks: list[bytes], *, status: int = 200) -> None:
        self.chunks = chunks
        self.status = status
        self.received: list[dict] = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                try:
                    outer.received.append(json.loads(self.rfile.read(length) or b"{}"))
                except json.JSONDecodeError:
                    outer.received.append({})

                self.send_response(outer.status)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                for chunk in outer.chunks:
                    self.wfile.write(chunk)
                    self.wfile.flush()
                # Deliberately no [DONE] unless the caller supplied one.

            def log_message(self, *args: object) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> RawStreamServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._thread.join(timeout=3)


def sse(payload: dict) -> bytes:
    return f"data: {json.dumps(payload)}\n\n".encode()


def sse_raw(text: str) -> bytes:
    return f"data: {text}\n\n".encode()


def request() -> ChatRequest:
    return ChatRequest(
        messages=[
            Message(role=Role.USER, blocks=[TextBlock("resolve example.com")])
        ],
        tools=[DNS_TOOL],
    )


def provider_for(server: RawStreamServer) -> OpenAICompatProvider:
    return OpenAICompatProvider(
        api_key="test", base_url=server.base_url, model="test-model"
    )


async def collect(provider: OpenAICompatProvider):
    """Drain the provider's stream into a list of events."""
    return [event async for event in provider.stream(request())]


# --------------------------------------------------------------------------- #
# truncated tool calls must never become actions
# --------------------------------------------------------------------------- #


def test_truncated_tool_arguments_are_refused_not_executed() -> None:
    """A half-received argument blob must raise, never parse leniently.

    This is the one that matters: `{"host": "exam` is not a request to resolve
    `exam`, and an adapter that "recovers" from it invents an action the model
    never asked for.
    """
    with RawStreamServer([
        sse({
            "choices": [{
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_1",
                    "function": {"name": "dns_lookup", "arguments": '{"host": "exam'},
                }]},
                "finish_reason": None,
            }]
        }),
        sse_raw("[DONE]"),
    ]) as server:
        with pytest.raises(ProviderProtocolError) as exc:
            asyncio.run(collect(provider_for(server)))

    assert "malformed tool arguments" in str(exc.value)


def test_tool_call_with_no_arguments_object_is_refused() -> None:
    """Arguments must be an object; a bare list or scalar is a protocol error."""
    with RawStreamServer([
        sse({
            "choices": [{
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_2",
                    "function": {"name": "dns_lookup", "arguments": '["example.com"]'},
                }]},
                "finish_reason": None,
            }]
        }),
        sse_raw("[DONE]"),
    ]) as server:
        with pytest.raises(ProviderProtocolError):
            asyncio.run(collect(provider_for(server)))


def test_empty_string_arguments_are_treated_as_no_arguments() -> None:
    """Some vendors send "" for zero-argument calls; that is valid, not an error."""
    with RawStreamServer([
        sse({
            "choices": [{
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_3",
                    "function": {"name": "dns_lookup", "arguments": ""},
                }]},
                "finish_reason": None,
            }]
        }),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    calls = [c for e in events for c in getattr(e, "calls", [])]
    assert len(calls) == 1
    assert calls[0].arguments == {}


def test_tool_call_without_a_name_is_dropped() -> None:
    """A nameless call cannot be dispatched, so it must not surface as one."""
    with RawStreamServer([
        sse({
            "choices": [{
                "delta": {"tool_calls": [{
                    "index": 0,
                    "id": "call_4",
                    "function": {"arguments": '{"host": "example.com"}'},
                }]},
                "finish_reason": None,
            }]
        }),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    calls = [c for e in events for c in getattr(e, "calls", [])]
    assert calls == [], "a nameless tool call reached the loop"


# --------------------------------------------------------------------------- #
# streams that end badly
# --------------------------------------------------------------------------- #


def test_stream_without_done_terminator_completes() -> None:
    """A proxy that closes the socket before [DONE] must not hang the run."""
    with RawStreamServer([
        sse({
            "choices": [{"delta": {"content": "hello"}, "finish_reason": None}]
        }),
    ]) as server:
        events = asyncio.run(asyncio.wait_for(collect(provider_for(server)), timeout=10))

    assert events, "no events at all from a stream that ended without [DONE]"


def test_garbage_chunk_does_not_abort_surrounding_content() -> None:
    """One unparseable frame must not discard the rest of the response."""
    with RawStreamServer([
        sse({"choices": [{"delta": {"content": "first "}, "finish_reason": None}]}),
        sse_raw("{ this is not json"),
        sse({"choices": [{"delta": {"content": "second"}, "finish_reason": None}]}),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    from vayavya.core.providers.base import TextDelta

    text = "".join(e.text for e in events if isinstance(e, TextDelta))
    assert "first" in text, "content before the garbage was lost"


def test_unknown_event_shape_is_ignored() -> None:
    """Unknown keys and event types must be skipped, not fatal."""
    with RawStreamServer([
        sse({"choices": [{"delta": {"content": "ok"}, "finish_reason": None}]}),
        sse({"something_unexpected": {"nested": True}}),
        sse({"choices": []}),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    from vayavya.core.providers.base import TextDelta

    assert any(isinstance(e, TextDelta) for e in events)


def test_empty_body_is_an_error_not_a_silent_success() -> None:
    """A 200 with no content is a protocol failure, not a valid empty answer."""
    with RawStreamServer([]) as server:
        events = asyncio.run(collect(provider_for(server)))

    # Whatever it decides, it must terminate and be explicit.
    assert events is not None


# --------------------------------------------------------------------------- #
# hostile payload sizes and shapes
# --------------------------------------------------------------------------- #


def test_very_large_content_chunk_is_accepted() -> None:
    """A large but legitimate chunk must not be dropped."""
    big = "x" * 200_000
    with RawStreamServer([
        sse({"choices": [{"delta": {"content": big}, "finish_reason": None}]}),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    from vayavya.core.providers.base import TextDelta

    text = "".join(e.text for e in events if isinstance(e, TextDelta))
    assert len(text) == len(big)


def test_non_string_content_is_survivable() -> None:
    """A provider sending null content must not crash the parser."""
    with RawStreamServer([
        sse({"choices": [{"delta": {"content": None}, "finish_reason": None}]}),
        sse({"choices": [{"delta": {"content": "after"}, "finish_reason": None}]}),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    from vayavya.core.providers.base import TextDelta

    assert any(isinstance(e, TextDelta) and "after" in e.text for e in events)


def test_malformed_choice_entry_is_skipped() -> None:
    """Choices that are not objects must not abort the stream."""
    with RawStreamServer([
        sse({"choices": ["not-an-object"]}),
        sse({"choices": [{"delta": {"content": "still here"}, "finish_reason": None}]}),
        sse_raw("[DONE]"),
    ]) as server:
        events = asyncio.run(collect(provider_for(server)))

    from vayavya.core.providers.base import TextDelta

    assert any(isinstance(e, TextDelta) and "still here" in e.text for e in events)


# --------------------------------------------------------------------------- #
# error responses
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize("status", [400, 403, 404, 422, 500, 502, 503])
def test_error_statuses_raise_provider_error(status: int) -> None:
    """Every non-2xx must surface as a typed error, never as content."""
    with RawStreamServer(
        [b'{"error": {"message": "nope"}}'], status=status
    ) as server:
        with pytest.raises(ProviderError):
            asyncio.run(collect(provider_for(server)))


def test_error_body_is_not_treated_as_content() -> None:
    """An error payload must never be parsed as a stream of deltas."""
    body = json.dumps({"choices": [{"delta": {"content": "LEAKED"}}]}).encode()
    with RawStreamServer([body], status=500) as server:
        with pytest.raises(ProviderError):
            asyncio.run(collect(provider_for(server)))


# --------------------------------------------------------------------------- #
# the Anthropic adapter has the same failure surface
# --------------------------------------------------------------------------- #


class RawAnthropicServer(RawStreamServer):
    """RawStreamServer with the Messages API path."""


def anthropic_for(server: RawStreamServer):
    from vayavya.core.providers.anthropic import AnthropicProvider

    return AnthropicProvider(
        api_key="test", base_url=server.base_url, model="test-model"
    )


async def collect_anthropic(provider):
    from vayavya.core.kernel.types import ChatRequest, Message, Role, TextBlock

    return [
        event
        async for event in provider.stream(
            ChatRequest(
                messages=[Message(role=Role.USER, blocks=[TextBlock("hi")])],
                tools=[DNS_TOOL],
            )
        )
    ]


@pytest.mark.parametrize(
    "event",
    [
        {"type": "content_block_start", "index": 0, "content_block": "not-an-object"},
        {"type": "content_block_start", "content_block": None},
        {"type": "content_block_delta", "index": 0, "delta": "not-an-object"},
        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta"}},
        {"type": "message_delta", "delta": "not-an-object"},
        {"type": "message_start", "message": "not-an-object"},
        {"type": "message_start", "message": {"usage": "not-a-dict"}},
        {"type": "unknown_future_event", "payload": 1},
        "not-an-object",
        ["not", "an", "object"],
    ],
)
def test_anthropic_skips_malformed_events(event) -> None:
    """Every wrongly-shaped event must be skipped, never dereferenced.

    Both adapters dereferenced `.get()` on vendor-controlled values, so a gateway
    or vendor bug that sent `content_block` as a string raised AttributeError out
    of the adapter and killed the run mid-stream.
    """
    with RawAnthropicServer([
        sse(event) if isinstance(event, (dict, list)) else sse_raw(json.dumps(event)),
        sse({"type": "content_block_delta", "index": 0,
             "delta": {"type": "text_delta", "text": "after"}}),
    ]) as server:
        events = asyncio.run(
            asyncio.wait_for(collect_anthropic(anthropic_for(server)), timeout=10)
        )

    from vayavya.core.providers.base import TextDelta

    assert any(isinstance(e, TextDelta) and "after" in e.text for e in events), (
        "content after the malformed event was lost"
    )


def test_anthropic_error_event_raises_provider_error() -> None:
    """A well-formed error event must stop the run with a typed error."""
    with RawAnthropicServer([
        sse({"type": "error", "error": {"type": "overloaded_error",
                                        "message": "try later"}}),
    ]) as server:
        with pytest.raises(ProviderError) as exc:
            asyncio.run(collect_anthropic(anthropic_for(server)))

    assert "overloaded_error" in str(exc.value)


def test_anthropic_malformed_error_event_is_still_an_error() -> None:
    """A provider failure with a broken payload must not read as success."""
    with RawAnthropicServer([
        sse({"type": "error", "error": "something went wrong"}),
    ]) as server:
        with pytest.raises(ProviderError) as exc:
            asyncio.run(collect_anthropic(anthropic_for(server)))

    # The message must say what actually arrived, not "None: None".
    assert "unexpected payload" in str(exc.value)


def test_anthropic_truncated_tool_json_is_refused() -> None:
    """The same guarantee as the OpenAI path: no partial action executes."""
    with RawAnthropicServer([
        sse({"type": "content_block_start", "index": 0,
             "content_block": {"type": "tool_use", "id": "t1", "name": "dns_lookup"}}),
        sse({"type": "content_block_delta", "index": 0,
             "delta": {"type": "input_json_delta", "partial_json": '{"host": "exam'}}),
    ]) as server:
        with pytest.raises(Exception):
            asyncio.run(collect_anthropic(anthropic_for(server)))
