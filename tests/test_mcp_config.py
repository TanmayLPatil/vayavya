"""Harness MCP configuration: generated, not documented.

The assertions are about the two things that would break a real integration: the
command must not depend on PATH, and an unsupported harness must fail loudly rather
than produce a configuration that silently does nothing.
"""

from __future__ import annotations

import json
import sys

import pytest

from vayavya.backends.mcp_config import (
    JSON_MCP_HARNESSES,
    UnsupportedHarness,
    launch_args,
    render,
    server_entry,
    tier_for,
    write,
)
from vayavya.campaign.workspace import Workspace


def test_server_entry_uses_the_interpreter_not_a_path_lookup():
    entry = server_entry("/tmp/ws")
    assert entry["command"] == sys.executable
    assert entry["args"][:4] == ["-m", "vayavya.cli", "mcp", "serve"]
    assert entry["args"][-2:] == ["--workspace", "/tmp/ws"]


def test_render_produces_the_standard_shape():
    document = render("claude-code", "/tmp/ws")
    assert set(document) == {"mcpServers"}
    assert "vayavya" in document["mcpServers"]


def test_unsupported_harness_fails_loudly():
    with pytest.raises(UnsupportedHarness) as captured:
        render("some-new-harness", "/tmp/ws")
    assert "supported" in str(captured.value)


def test_configuration_is_written_into_the_campaign(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    path = write("claude-code", workspace)
    assert path.exists()
    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["mcpServers"]["vayavya"]["args"][-1] == str(workspace.root)
    assert workspace.relative(path) == "state/mcp-claude-code.json"


def test_launch_args_are_only_emitted_where_verified():
    assert launch_args("claude-code", "cfg.json") == ["--mcp-config", "cfg.json"]
    # Gemini CLI merges settings; guessing a flag would fail inside the harness.
    assert launch_args("gemini-cli", "cfg.json") == []
    assert launch_args("unknown", "cfg.json") == []


def test_tier_reflects_whether_mcp_is_actually_configured():
    assert tier_for("claude-code", mcp_configured=False) == "B"
    assert tier_for("claude-code", mcp_configured=True) == "A"
    # An unsupported harness stays Tier B even if someone claims it is configured.
    assert tier_for("mystery", mcp_configured=True) == "B"


def test_every_advertised_harness_renders():
    for harness in JSON_MCP_HARNESSES:
        document = render(harness, "/tmp/ws")
        assert document["mcpServers"]["vayavya"]["command"]
