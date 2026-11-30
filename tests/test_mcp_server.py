"""MCP server: the seam that lets any harness use governed tools.

MCP is the difference between "the harness did whatever it wanted and we read its
output" and "the harness planned, and Vayavya executed". So the tests focus on one
property: a tool call arriving over MCP is subject to exactly the same scope,
policy and audit checks as one arriving from the native loop.
"""

from __future__ import annotations

import io
import json

import pytest

from vayavya.backends.governance import GovernedRuntime
from vayavya.backends.mcp_server import McpServer, build_runtime
from vayavya.campaign.workspace import Workspace
from vayavya.core.security.audit import AuditLog
from vayavya.core.security.policy import PolicyEngine
from vayavya.core.security.scope import Scope
from vayavya.core.tools.base import ToolRegistry

from helpers import mock_settings
from test_governance import ProberTool


def _server(tmp_path, *, with_prober: bool = False):
    settings = mock_settings(tmp_path)
    workspace = Workspace(tmp_path / "ws")
    if with_prober:
        scope = Scope(engagement="t", domains=["*.example.com"], max_risk="active-safe")
        runtime = GovernedRuntime(
            tools=ToolRegistry([ProberTool()]),
            policy=PolicyEngine.default(scope=scope),
            audit=AuditLog(workspace.path("logs", "mcp-audit.jsonl")),
            workspace=workspace,
            scope=scope,
        )
    else:
        runtime = build_runtime(settings, workspace)
    server = McpServer(
        runtime=runtime,
        settings=settings,
        workspace=workspace,
        prompts={"recon": "# Recon\n\nMap the surface.\n"},
    )
    return server, workspace


async def test_initialize_advertises_capabilities(tmp_path):
    server, _ = _server(tmp_path)
    response = await server.handle(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    )
    assert response["id"] == 1
    result = response["result"]
    assert result["serverInfo"]["name"] == "vayavya"
    assert "tools" in result["capabilities"]
    assert result["protocolVersion"]


async def test_notifications_get_no_response(tmp_path):
    server, _ = _server(tmp_path)
    assert await server.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


async def test_tools_are_listed_with_schemas(tmp_path):
    server, _ = _server(tmp_path)
    response = await server.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {tool["name"] for tool in response["result"]["tools"]}
    assert {"workspace_list", "workspace_read", "artifact_write", "scope_check"} <= names
    for tool in response["result"]["tools"]:
        assert tool["inputSchema"]["type"] == "object"


async def test_tool_call_returns_content_and_runs(tmp_path):
    server, workspace = _server(tmp_path)
    workspace.write_json("raw/a.json", {"x": 1})
    response = await server.handle(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "workspace_list", "arguments": {}},
        }
    )
    result = response["result"]
    assert result["isError"] is False
    assert "raw/a.json" in result["content"][0]["text"]


async def test_out_of_scope_call_over_mcp_is_denied(tmp_path):
    server, workspace = _server(tmp_path, with_prober=True)
    response = await server.handle(
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "prober", "arguments": {"host": "evil.test"}},
        }
    )
    result = response["result"]
    assert result["isError"] is True
    assert "DENIED" in result["content"][0]["text"]

    records = [
        json.loads(line)
        for line in workspace.read_text("logs/mcp-audit.jsonl").splitlines()
        if line
    ]
    assert any(
        record["kind"] == "policy_decision" and record["data"]["decision"] == "deny"
        for record in records
    )


async def test_unknown_method_is_a_jsonrpc_error(tmp_path):
    server, _ = _server(tmp_path)
    response = await server.handle({"jsonrpc": "2.0", "id": 5, "method": "nope/nope"})
    assert response["error"]["code"] == -32601


async def test_resources_expose_workspace_artifacts(tmp_path):
    server, workspace = _server(tmp_path)
    workspace.write_text("raw/notes.md", "# notes\n")
    listing = await server.handle(
        {"jsonrpc": "2.0", "id": 6, "method": "resources/list"}
    )
    uris = [resource["uri"] for resource in listing["result"]["resources"]]
    assert "vayavya://workspace/raw/notes.md" in uris

    read = await server.handle(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "resources/read",
            "params": {"uri": "vayavya://workspace/raw/notes.md"},
        }
    )
    assert "notes" in read["result"]["contents"][0]["text"]


async def test_resource_read_cannot_escape_the_workspace(tmp_path):
    server, _ = _server(tmp_path)
    response = await server.handle(
        {
            "jsonrpc": "2.0",
            "id": 8,
            "method": "resources/read",
            "params": {"uri": "vayavya://workspace/../../etc/passwd"},
        }
    )
    assert "error" in response


async def test_prompts_are_listed_and_served(tmp_path):
    server, _ = _server(tmp_path)
    listing = await server.handle({"jsonrpc": "2.0", "id": 9, "method": "prompts/list"})
    assert listing["result"]["prompts"][0]["name"] == "recon"
    fetched = await server.handle(
        {"jsonrpc": "2.0", "id": 10, "method": "prompts/get", "params": {"name": "recon"}}
    )
    assert "Map the surface" in fetched["result"]["messages"][0]["content"]["text"]


async def test_stdio_loop_handles_two_messages_in_order(tmp_path):
    server, _ = _server(tmp_path)
    reader = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        + "\n"
    )
    writer = io.StringIO()
    await server.serve(reader=reader, writer=writer)

    lines = [line for line in writer.getvalue().splitlines() if line]
    assert len(lines) == 2
    assert json.loads(lines[0])["id"] == 1
    assert json.loads(lines[1])["id"] == 2


async def test_malformed_json_gets_a_parse_error(tmp_path):
    server, _ = _server(tmp_path)
    writer = io.StringIO()
    await server.serve(reader=io.StringIO("{not json\n"), writer=writer)
    payload = json.loads(writer.getvalue().strip())
    assert payload["error"]["code"] == -32700


@pytest.mark.parametrize("arguments", [[], "string", 5])
async def test_non_object_arguments_are_rejected(tmp_path, arguments):
    server, _ = _server(tmp_path)
    response = await server.handle(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "workspace_list", "arguments": arguments},
        }
    )
    assert response["result"]["isError"] is True
