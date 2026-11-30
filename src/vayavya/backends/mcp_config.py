"""MCP configuration for external harnesses: how a harness becomes Tier A.

A harness that runs with its own tools is Tier B — Vayavya authorises the phase and
audits the argv, but the harness's shell commands are invisible to us. A harness
that connects to `vayavya mcp serve` is Tier A: its tool calls arrive at the same
governed runtime the native loop uses.

This module generates the small configuration each harness needs to do that. Two
decisions worth stating:

* **The command is the running interpreter, not `vayavya`.** Harnesses inherit a
  different environment; depending on PATH is how the `httpx`-vs-`httpx` collision
  happened. `sys.executable -m vayavya.cli mcp serve` is unambiguous.
* **Generated, not documented.** A copy-paste snippet in a README drifts from the
  code that needs it; a function that emits the file cannot.

The configuration is written to the workspace so it is part of the campaign record:
whoever reviews the run can see exactly which server the harness was told to use.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from ..campaign.workspace import Workspace

#: Harnesses whose MCP configuration is a JSON file with this shape.
JSON_MCP_HARNESSES = ("claude-code", "gemini-cli", "codex")

SERVER_NAME = "vayavya"


class UnsupportedHarness(RuntimeError):
    """No MCP configuration generator for this harness."""


def server_entry(workspace_root: str, *, python: str = "") -> dict[str, Any]:
    """The stdio server entry any MCP-capable harness understands."""
    interpreter = python or sys.executable
    return {
        "command": interpreter,
        "args": ["-m", "vayavya.cli", "mcp", "serve", "--workspace", str(workspace_root)],
        "env": {},
    }


def render(harness: str, workspace_root: str, *, python: str = "") -> dict[str, Any]:
    """Build the configuration document for one harness."""
    name = harness.strip().lower()
    if name not in JSON_MCP_HARNESSES:
        raise UnsupportedHarness(
            f"no MCP configuration generator for {harness!r}; supported: "
            f"{', '.join(JSON_MCP_HARNESSES)}"
        )
    return {"mcpServers": {SERVER_NAME: server_entry(workspace_root, python=python)}}


def write(
    harness: str,
    workspace: Workspace,
    *,
    python: str = "",
    filename: str = "",
) -> Path:
    """Write the configuration into the campaign workspace and return its path."""
    document = render(harness, str(workspace.root), python=python)
    target = workspace.path(
        "state", filename or f"mcp-{harness.strip().lower()}.json"
    )
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2), encoding="utf-8")
    return target


def launch_args(harness: str, config_path: str | Path) -> list[str]:
    """Arguments a harness needs to load this configuration, where known.

    Only the flags verified from each tool's own documentation are emitted; an
    unknown harness returns an empty list rather than a guess that would fail
    silently inside the harness.
    """
    name = harness.strip().lower()
    path = str(config_path)
    if name == "claude-code":
        return ["--mcp-config", path]
    if name == "gemini-cli":
        # Gemini CLI reads MCP servers from settings.json; the config must be merged,
        # so there is no single flag to pass. The file is generated for the operator.
        return []
    if name == "codex":
        return ["--mcp-config", path]
    return []


def tier_for(harness: str, *, mcp_configured: bool) -> str:
    """A harness is Tier A only when it is actually pointed at our server."""
    if not mcp_configured:
        return "B"
    return "A" if harness.strip().lower() in JSON_MCP_HARNESSES else "B"
