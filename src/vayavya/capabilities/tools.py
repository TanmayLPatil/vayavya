"""Vayavya's own tools.

These are the tools that exist before any scanner does: reading and writing the
campaign workspace, and asking the scope engine a direct question. They are
deliberately small, and they all obey the same contract as every later tool —
declare risk and targets up front, return an error result instead of raising, and
never touch anything the caller did not name.

`scope_check` deserves a note. Scope is normally enforced *for* the agent: the
policy engine refuses an unauthorised call. But an agent that cannot see the
boundary keeps planning against it — proposing targets, guessing which subdomain
is in scope, then getting denied. `scope_check` turns the boundary into observable
data, which removes the incentive to guess. It is a read-only query: no network,
no target, nothing to authorise.
"""

from __future__ import annotations

from typing import Any

from ..campaign.workspace import Workspace, WorkspaceError
from ..core.kernel.errors import ScopeViolation
from ..core.kernel.types import Risk, Target, ToolResult
from ..core.tools.base import Tool, ToolContext

MAX_READ_BYTES = 512 * 1024


class WorkspaceListTool(Tool):
    name = "workspace_list"
    description = (
        "List the artifact files in the campaign workspace (path, size, and row "
        "count for JSONL). Use this first in any phase: the workspace is the "
        "campaign's memory and it is the only source of truth about what previous "
        "phases actually produced."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "subdir": {
                "type": "string",
                "description": "Limit to a subdirectory, e.g. 'raw' or 'reports'",
                "default": "",
            }
        },
    }
    risk = Risk.PASSIVE

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return []

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        try:
            artifacts = self.workspace.list_artifacts(str(args.get("subdir") or ""))
        except WorkspaceError as exc:
            return ToolResult.error(str(exc))

        if not artifacts:
            return ToolResult.ok("(no artifacts)", data={"count": 0})

        lines = [f"[{len(artifacts)} artifact(s)]"]
        for artifact in artifacts:
            lines.append(f"  {artifact.path}  {artifact.bytes} B")
        return ToolResult.ok(
            "\n".join(lines),
            data={"count": len(artifacts), "paths": [a.path for a in artifacts]},
        )


class WorkspaceReadTool(Tool):
    name = "workspace_read"
    description = (
        "Read one artifact from the campaign workspace. Returns text; use it to "
        "read the output of a previous phase rather than asking the user to paste "
        "it again."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Workspace-relative path"},
            "limit": {
                "type": "integer",
                "description": "Maximum bytes to return (max 524288)",
                "default": 131072,
            },
        },
        "required": ["path"],
    }
    risk = Risk.PASSIVE

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return []

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        limit = min(int(args.get("limit", 131072) or 131072), MAX_READ_BYTES)
        try:
            text = self.workspace.read_text(str(args["path"]), limit=limit)
        except WorkspaceError as exc:
            return ToolResult.error(str(exc))

        truncated = len(text.encode("utf-8")) >= limit
        note = "\n[truncated at the size limit]" if truncated else ""
        return ToolResult.ok(
            text + note,
            data={"path": args["path"], "bytes": len(text), "truncated": truncated},
        )


class ArtifactWriteTool(Tool):
    """Writing into the workspace is how a phase hands work to the next one."""

    name = "artifact_write"
    description = (
        "Write an artifact into the campaign workspace. format='json' requires "
        "the content to be a JSON value and stores it pretty-printed; "
        "format='jsonl' appends one JSON object per call; format='text' stores raw "
        "text. Writes are atomic. Use this for everything a later phase must read — "
        "a fact that exists only in your reply is a fact the campaign loses."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "path": {
                "type": "string",
                "description": "Workspace-relative path, e.g. raw/assets.jsonl",
            },
            "content": {
                "type": "string",
                "description": "The content; for json/jsonl this must be a JSON document or object",
            },
            "format": {
                "type": "string",
                "description": "How to store the content",
                "enum": ["text", "json", "jsonl"],
                "default": "text",
            },
        },
        "required": ["path", "content"],
    }
    risk = Risk.PASSIVE

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def targets(self, args: dict[str, Any]) -> list[Target]:
        # Declared even though it is local: the scope engine authorises
        # filesystem paths, so an authorised engagement that has not granted the
        # workspace path cannot be talked into writing outside it.
        try:
            path = self.workspace.resolve(str(args.get("path", "")))
        except WorkspaceError:
            return [Target("file", str(args.get("path", "")))]
        return [Target("file", str(path))]

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        import json

        path = str(args["path"])
        content = str(args["content"])
        fmt = str(args.get("format") or "text")

        try:
            if fmt == "json":
                value = json.loads(content)
                written = self.workspace.write_json(path, value)
            elif fmt == "jsonl":
                row = json.loads(content)
                if not isinstance(row, dict):
                    return ToolResult.error("jsonl content must be a JSON object")
                written = self.workspace.append_jsonl(path, row)
            else:
                written = self.workspace.write_text(path, content)
        except json.JSONDecodeError as exc:
            return ToolResult.error(f"content is not valid JSON: {exc}")
        except WorkspaceError as exc:
            return ToolResult.error(str(exc))

        relative = self.workspace.relative(written)
        return ToolResult.ok(
            f"wrote {relative} ({written.stat().st_size} B)",
            data={"path": relative, "bytes": written.stat().st_size},
        )


class ScopeCheckTool(Tool):
    name = "scope_check"
    description = (
        "Ask the scope engine whether a host, IP, or URL is authorised for this "
        "engagement, and why. Returns in_scope plus the rule that decided it. Use "
        "this instead of guessing: an out-of-scope target must never be contacted, "
        "and a discovery is not authorisation."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "target": {
                "type": "string",
                "description": "Hostname, IP, or full URL to check",
            }
        },
        "required": ["target"],
    }
    risk = Risk.PASSIVE

    def targets(self, args: dict[str, Any]) -> list[Target]:
        # A query about the boundary touches nothing.
        return []

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        scope = getattr(ctx, "scope", None)
        raw = str(args["target"]).strip()
        if not raw:
            return ToolResult.error("empty target")
        if scope is None:
            return ToolResult.ok(
                "no scope is loaded; nothing is authorised",
                data={"target": raw, "in_scope": False, "rule": "no_scope"},
            )

        host, port, protocol = _split_target(raw)
        try:
            scope.check_time()
            scope.check_target(Target("network", host, port, protocol))
        except ScopeViolation as exc:
            return ToolResult.ok(
                f"OUT OF SCOPE: {raw} — {exc}",
                data={
                    "target": raw,
                    "in_scope": False,
                    "rule": getattr(exc, "rule", "scope"),
                    "reason": str(exc),
                },
            )
        except Exception as exc:  # noqa: BLE001 - a check must never crash a phase
            return ToolResult.error(f"scope check failed: {exc}")

        return ToolResult.ok(
            f"IN SCOPE: {raw}",
            data={"target": raw, "in_scope": True, "rule": "matched"},
        )


def _split_target(raw: str) -> tuple[str, int | None, str]:
    from urllib.parse import urlparse

    if "://" in raw:
        parsed = urlparse(raw)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return (parsed.hostname or "", port, parsed.scheme)
    if ":" in raw and raw.rsplit(":", 1)[1].isdigit():
        host, port_text = raw.rsplit(":", 1)
        return (host, int(port_text), "tcp")
    return (raw, None, "tcp")
