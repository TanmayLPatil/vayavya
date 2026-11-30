"""Fake provider servers that emit real SSE.

These exist to verify the adapter layer against actual wire formats rather than
against our own mock. That distinction matters more than it looks: the mock
provider and the adapters share our canonical types, so a bug in how we translate
to a vendor's format is invisible to a mock-based test. The only way to catch it
is to speak the vendor's protocol over a socket and parse it back.

Each server implements just enough of one vendor's streaming contract:

- ``/v1/chat/completions`` — OpenAI chat-completions SSE, including tool-call
  fragments split across deltas (which is how real providers send them).
- ``/v1/messages`` — Anthropic Messages SSE with typed events
  (``content_block_start`` / ``content_block_delta`` / ``message_delta``).

Neither is a simulator of the vendor's behaviour; both are a faithful *wire*
implementation. That is the layer our adapters must get right.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


class FakeServer:
    """A threaded HTTP server with a pluggable request handler."""

    def __init__(self, handler_factory) -> None:
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), handler_factory(self))
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self.requests: list[dict[str, Any]] = []

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> FakeServer:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._server.shutdown()
        self._thread.join(timeout=3)


def _sse(payload: dict[str, Any]) -> bytes:
    return f"data: {json.dumps(payload)}\n\n".encode()


def _sse_raw(data: str) -> bytes:
    return f"data: {data}\n\n".encode()


# --------------------------------------------------------------------------- #
# OpenAI chat-completions SSE
# --------------------------------------------------------------------------- #


def openai_handler(server: FakeServer):
    """Chunked OpenAI stream, sent a fragment at a time like the real API."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            server.requests.append(body)

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()

            # The response is driven by what the caller asked for, so the same
            # handler can serve a text turn and a tool-call turn.
            script = body.get("__script") or _default_openai_script(body)

            for chunk in script:
                self.wfile.write(_sse(chunk))
                self.wfile.flush()

            self.wfile.write(_sse_raw("[DONE]"))
            self.wfile.flush()

        def log_message(self, *args: object) -> None:
            pass

    return Handler


def _default_openai_script(request: dict[str, Any]) -> list[dict[str, Any]]:
    """Emit a tool call when tools are offered, otherwise plain text.

    Tool calls are split across multiple deltas exactly as the real API does:
    the id and name arrive first, then the arguments accumulate one fragment at
    a time. An adapter that assumes whole arguments per delta fails here and
    only here.
    """
    if request.get("tools"):
        return [
            {
                "id": "chatcmpl-1",
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "role": "assistant",
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "id": "call_abc123",
                                    "type": "function",
                                    "function": {"name": "dns_lookup", "arguments": ""},
                                }
                            ],
                        },
                        "finish_reason": None,
                    }
                ],
            },
            {
                "id": "chatcmpl-1",
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "function": {"arguments": '{"host":'},
                                }
                            ]
                        },
                        "finish_reason": None,
                    }
                ],
            },
            {
                "id": "chatcmpl-1",
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {"index": 0, "function": {"arguments": ' "lab.test"}'}}
                            ]
                        },
                        "finish_reason": None,
                    }
                ],
            },
            {
                "id": "chatcmpl-1",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 18},
            },
        ]

    return [
        {
            "id": "chatcmpl-2",
            "choices": [
                {
                    "index": 0,
                    "delta": {"role": "assistant", "content": "Scanning "},
                    "finish_reason": None,
                }
            ],
        },
        {
            "id": "chatcmpl-2",
            "choices": [
                {
                    "index": 0,
                    "delta": {"content": "the target."},
                    "finish_reason": None,
                }
            ],
        },
        {
            "id": "chatcmpl-2",
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 42, "completion_tokens": 7},
        },
    ]


# --------------------------------------------------------------------------- #
# Anthropic Messages SSE
# --------------------------------------------------------------------------- #


def anthropic_handler(server: FakeServer):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length) or b"{}")
            server.requests.append(body)

            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()

            script = _default_anthropic_script(body)
            for event in script:
                # Anthropic uses named events as well as data payloads.
                self.wfile.write(
                    f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode()
                )
                self.wfile.flush()

        def log_message(self, *args: object) -> None:
            pass

    return Handler


def _default_anthropic_script(request: dict[str, Any]) -> list[dict[str, Any]]:
    if request.get("tools"):
        return [
            {
                "type": "message_start",
                "message": {
                    "id": "msg_1",
                    "role": "assistant",
                    "usage": {"input_tokens": 210, "output_tokens": 1},
                },
            },
            {"type": "content_block_start", "index": 0,
             "content_block": {"type": "text", "text": ""}},
            {
                "type": "content_block_delta",
                "index": 0,
                "delta": {"type": "text_delta", "text": "Let me resolve that."},
            },
            {"type": "content_block_stop", "index": 0},
            {
                "type": "content_block_start",
                "index": 1,
                "content_block": {
                    "type": "tool_use",
                    "id": "toolu_xyz",
                    "name": "dns_lookup",
                    "input": {},
                },
            },
            # Tool input arrives as JSON fragments, same hazard as OpenAI.
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": '{"host"'},
            },
            {
                "type": "content_block_delta",
                "index": 1,
                "delta": {"type": "input_json_delta", "partial_json": ': "lab.test"}'},
            },
            {"type": "content_block_stop", "index": 1},
            {
                "type": "message_delta",
                "delta": {"stop_reason": "tool_use"},
                "usage": {"output_tokens": 34},
            },
            {"type": "message_stop"},
        ]

    return [
        {
            "type": "message_start",
            "message": {
                "id": "msg_2",
                "role": "assistant",
                "usage": {"input_tokens": 55, "output_tokens": 1},
            },
        },
        {"type": "content_block_start", "index": 0,
         "content_block": {"type": "text", "text": ""}},
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "No issues "},
        },
        {
            "type": "content_block_delta",
            "index": 0,
            "delta": {"type": "text_delta", "text": "found."},
        },
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
         "usage": {"output_tokens": 9}},
        {"type": "message_stop"},
    ]


# --------------------------------------------------------------------------- #
# Error helpers
# --------------------------------------------------------------------------- #


def error_handler(server: FakeServer, status: int, body: dict[str, Any] | None = None):
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            payload = json.dumps(
                body or {"error": {"type": "test_error", "message": "boom"}}
            ).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: object) -> None:
            pass

    return Handler
