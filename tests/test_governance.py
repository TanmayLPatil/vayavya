"""Governed execution: the path every non-loop caller goes through.

The point of these tests is that the MCP server (and any future direct caller)
cannot be weaker than the agent loop. If a tool call made over MCP skipped the
scope check, the harness-agnostic claim would be false in the one place that
matters.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


from vayavya.backends.governance import GovernedRuntime
from vayavya.campaign.workspace import Workspace
from vayavya.core.kernel.types import Risk, Target, ToolResult
from vayavya.core.security.audit import AuditLog
from vayavya.core.security.policy import PolicyEngine
from vayavya.core.security.scope import Scope
from vayavya.core.tools.base import Tool, ToolRegistry


class ProberTool(Tool):
    name = "prober"
    description = "A stand-in for a network tool."
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"host": {"type": "string"}},
        "required": ["host"],
    }
    risk = Risk.ACTIVE_SAFE

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return [Target("network", str(args["host"]), 443, "https")]

    async def run(self, args: dict[str, Any], ctx) -> ToolResult:
        return ToolResult.ok(f"contacted {args['host']}")


class IntrusiveTool(ProberTool):
    name = "intruder"
    risk = Risk.INTRUSIVE


@dataclass
class Fixture:
    runtime: GovernedRuntime
    workspace: Workspace
    audit_path: Any
    scope: Scope


def build(tmp_path, *, include_intrusive: bool = False) -> Fixture:
    workspace = Workspace(tmp_path / "ws")
    scope = Scope(
        engagement="test",
        domains=["*.example.com", "example.com"],
        max_risk=Risk.INTRUSIVE,
    )
    tools = [ProberTool()]
    if include_intrusive:
        tools.append(IntrusiveTool())
    audit_path = workspace.path("logs", "audit.jsonl")
    runtime = GovernedRuntime(
        tools=ToolRegistry(tools),
        policy=PolicyEngine.default(scope=scope),
        audit=AuditLog(audit_path),
        workspace=workspace,
        scope=scope,
    )
    return Fixture(runtime=runtime, workspace=workspace, audit_path=audit_path, scope=scope)


async def test_in_scope_active_safe_call_runs_and_is_audited(tmp_path):
    fixture = build(tmp_path)
    result = await fixture.runtime.call("prober", {"host": "api.example.com"})
    assert not result.is_error
    assert "contacted" in result.content

    kinds = [line["kind"] for line in _records(fixture.audit_path)]
    assert kinds == ["tool_call", "policy_decision", "tool_result"]


async def test_out_of_scope_target_is_denied_and_audited(tmp_path):
    fixture = build(tmp_path)
    result = await fixture.runtime.call("prober", {"host": "evil.test"})
    assert result.is_error
    assert "DENIED" in result.content
    assert "scope" in result.content.lower()

    decisions = [
        line["data"]
        for line in _records(fixture.audit_path)
        if line["kind"] == "policy_decision"
    ]
    assert decisions and decisions[0]["decision"] == "deny"


async def test_intrusive_tool_without_a_human_is_refused_not_run(tmp_path):
    fixture = build(tmp_path, include_intrusive=True)
    result = await fixture.runtime.call("intruder", {"host": "api.example.com"})
    assert result.is_error
    assert "REQUIRES APPROVAL" in result.content
    # And it must not claim to have run.
    assert "contacted" not in result.content


async def test_invalid_arguments_are_rejected_before_any_decision(tmp_path):
    fixture = build(tmp_path)
    result = await fixture.runtime.call("prober", {"nope": 1})
    assert result.is_error
    kinds = [line["kind"] for line in _records(fixture.audit_path)]
    assert kinds == ["tool_call"]
    assert _records(fixture.audit_path)[0]["data"]["result"] == "invalid_arguments"


async def test_unknown_tool_does_not_crash(tmp_path):
    fixture = build(tmp_path)
    result = await fixture.runtime.call("does_not_exist", {})
    assert result.is_error
    assert "unknown tool" in result.content


def _records(path) -> list[dict]:
    import json

    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
