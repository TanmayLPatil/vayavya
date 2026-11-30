"""MCP server: Vayavya's governed tools for any harness that speaks MCP.

Why this exists: the plan's promise is that Vayavya is harness-agnostic. A plain
subprocess harness (Tier B) acts with its own shell and its own permissions, and
Vayavya can only audit what it leaves behind. MCP closes that gap. A harness that
connects to this server can still plan however it likes, but every tool call it
makes goes through Vayavya: scope-checked, rate-limited, audited, and recorded as
evidence. The harness becomes a planner; Vayavya stays the authority.

Implemented directly over JSON-RPC 2.0 on stdio (newline-delimited) rather than
through an SDK. MCP's transport is deliberately simple, and a dependency here would
be a version-conflict surface for no benefit. The methods implemented are the ones
that matter for tool use: `initialize`, `tools/list`, `tools/call`, plus resources
and prompts so a harness can read the campaign's artifacts and phase prompts.
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from ..campaign.workspace import Workspace, WorkspaceError
from ..core.kernel.types import ToolResult
from ..settings import Settings
from .governance import GovernedRuntime

PROTOCOL_VERSION = "2025-06-18"
SERVER_NAME = "vayavya"

#: JSON-RPC error codes used here.
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32000


@dataclass(slots=True)
class McpServer:
    """A JSON-RPC endpoint over Vayavya's governed tool set."""

    runtime: GovernedRuntime
    settings: Settings
    workspace: Workspace
    version: str = "0.1.0"
    #: Phase prompts offered as MCP prompts (id -> text).
    prompts: dict[str, str] = field(default_factory=dict)
    _methods: dict[str, Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]] = field(
        default_factory=dict, init=False, repr=False
    )

    def __post_init__(self) -> None:
        self._methods = {
            "initialize": self._initialize,
            "ping": self._ping,
            "tools/list": self._tools_list,
            "tools/call": self._tools_call,
            "resources/list": self._resources_list,
            "resources/read": self._resources_read,
            "prompts/list": self._prompts_list,
            "prompts/get": self._prompts_get,
        }

    # -- dispatch ---------------------------------------------------------- #

    async def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC message. Returns None for notifications."""
        method = message.get("method")
        request_id = message.get("id")
        is_notification = "id" not in message

        if method == "notifications/initialized" or (
            isinstance(method, str) and method.startswith("notifications/")
        ):
            return None

        handler = self._methods.get(str(method))
        if handler is None:
            if is_notification:
                return None
            return _error(request_id, METHOD_NOT_FOUND, f"unknown method: {method}")

        try:
            result = await handler(message.get("params") or {})
        except Exception as exc:  # noqa: BLE001 - a bad call must not kill the server
            if is_notification:
                return None
            return _error(request_id, INTERNAL_ERROR, f"{type(exc).__name__}: {exc}")

        if is_notification:
            return None
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    # -- methods ----------------------------------------------------------- #

    async def _initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {"listChanged": False},
                "prompts": {"listChanged": False},
            },
            "serverInfo": {"name": SERVER_NAME, "version": self.version},
            "instructions": (
                "Vayavya governs every tool call you make: scope, rate limits, "
                "policy and audit apply. Call scope_check before proposing targets. "
                "An out-of-scope target will be refused and the refusal is recorded."
            ),
        }

    async def _ping(self, params: dict[str, Any]) -> dict[str, Any]:
        return {}

    async def _tools_list(self, params: dict[str, Any]) -> dict[str, Any]:
        tools = []
        for tool in self.runtime.tools:
            tools.append(
                {
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": tool.input_schema or {"type": "object"},
                    "annotations": {"risk": tool.risk.value},
                }
            )
        return {"tools": tools}

    async def _tools_call(self, params: dict[str, Any]) -> dict[str, Any]:
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(name, str) or not name:
            return {"content": [{"type": "text", "text": "missing tool name"}], "isError": True}
        if not isinstance(arguments, dict):
            # `[]` and `{}` are both falsy; defaulting the first to `{}` would let a
            # malformed request look well-formed, so presence and type are checked.
            return {
                "content": [{"type": "text", "text": "arguments must be an object"}],
                "isError": True,
            }

        result: ToolResult = await self.runtime.call(name, arguments)
        return {
            "content": [{"type": "text", "text": result.content}],
            "isError": bool(result.is_error),
            "structuredContent": _structured(result),
        }

    async def _resources_list(self, params: dict[str, Any]) -> dict[str, Any]:
        resources = []
        for artifact in self.workspace.list_artifacts():
            resources.append(
                {
                    "uri": f"vayavya://workspace/{artifact.path}",
                    "name": artifact.path,
                    "mimeType": _mime_for(artifact.path),
                    "description": f"{artifact.bytes} bytes in the campaign workspace",
                }
            )
        return {"resources": resources}

    async def _resources_read(self, params: dict[str, Any]) -> dict[str, Any]:
        uri = str(params.get("uri") or "")
        prefix = "vayavya://workspace/"
        if not uri.startswith(prefix):
            raise ValueError(f"unsupported uri: {uri}")
        relative = uri[len(prefix) :]
        try:
            text = self.workspace.read_text(relative)
        except WorkspaceError as exc:
            raise ValueError(str(exc)) from exc
        return {
            "contents": [
                {"uri": uri, "mimeType": _mime_for(relative), "text": text}
            ]
        }

    async def _prompts_list(self, params: dict[str, Any]) -> dict[str, Any]:
        return {
            "prompts": [
                {"name": name, "description": _first_line(text)}
                for name, text in self.prompts.items()
            ]
        }

    async def _prompts_get(self, params: dict[str, Any]) -> dict[str, Any]:
        name = str(params.get("name") or "")
        text = self.prompts.get(name)
        if text is None:
            raise ValueError(f"unknown prompt: {name}")
        return {
            "description": _first_line(text),
            "messages": [
                {"role": "user", "content": {"type": "text", "text": text}}
            ],
        }

    # -- stdio loop -------------------------------------------------------- #

    async def serve(self, reader=None, writer=None) -> None:
        """Serve until stdin closes. Newline-delimited JSON-RPC, one message per line."""
        reader = reader or sys.stdin
        writer = writer or sys.stdout
        loop = asyncio.get_running_loop()

        def readline() -> str:
            return reader.readline()

        while True:
            line = await loop.run_in_executor(None, readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            response: dict[str, Any] | None
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                response = _error(None, -32700, "parse error")
            else:
                if not isinstance(message, dict):
                    response = _error(None, -32600, "invalid request")
                else:
                    response = await self.handle(message)

            if response is not None:
                writer.write(json.dumps(response) + "\n")
                writer.flush()


def build_runtime(
    settings: Settings,
    workspace: Workspace,
    *,
    scope: Any = None,
    store: Any = None,
    campaign_id: str = "",
) -> GovernedRuntime:
    """Wire the governed runtime the MCP server exposes."""
    from ..capabilities.registry import build_registry
    from ..core.security.audit import AuditLog
    from ..core.security.policy import PolicyEngine
    from ..core.security.scope import local_only_scope

    effective_scope = scope if scope is not None else local_only_scope()
    paths = getattr(effective_scope, "paths", None)
    if paths is not None and str(workspace.root) not in paths:
        paths.append(str(workspace.root))

    return GovernedRuntime(
        tools=build_registry(workspace, store=store, campaign_id=campaign_id),
        policy=PolicyEngine.default(scope=effective_scope),
        audit=AuditLog(workspace.path("logs", "mcp-audit.jsonl")),
        workspace=workspace,
        scope=effective_scope,
    )


def _error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _structured(result: ToolResult) -> dict[str, Any]:
    if isinstance(result.data, dict):
        return result.data
    return {}


def _mime_for(path: str) -> str:
    if path.endswith(".json"):
        return "application/json"
    if path.endswith(".jsonl"):
        return "application/jsonl"
    if path.endswith(".md"):
        return "text/markdown"
    return "text/plain"


def _first_line(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip().lstrip("#").strip()
        if stripped:
            return stripped[:160]
    return ""
