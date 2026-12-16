"""End-to-end tests for the agent loop.

These exercise the whole machine with the mock provider: policy gating,
scope refusal, approval flows, budgets, cancellation, audit completeness.

Every test runs offline and deterministically, which is the point — an agent
framework you cannot test offline is an agent framework you cannot trust.
"""

from __future__ import annotations

import asyncio


from vayavya.core.kernel.events import EventBus, EventKind, CollectingHandler
from vayavya.core.kernel.loop import AgentLoop, LoopConfig, StopReason
from vayavya.core.kernel.types import Risk, Target, ToolResult
from vayavya.core.providers.mock import MockProvider, scripted, text, tool_call
from vayavya.core.security.approvals import (
    AllowAllApprover,
    ApprovalBroker,
    DenyAllApprover,
)
from vayavya.core.security.audit import AuditLog, verify_chain
from vayavya.core.security.policy import PolicyEngine
from vayavya.core.security.scope import Scope
from vayavya.core.tools.base import Tool, ToolRegistry


# --------------------------------------------------------------------------- #
# fixtures
# --------------------------------------------------------------------------- #


class EchoTool(Tool):
    """Safe tool that declares its targets: the baseline for loop tests."""

    name = "echo"
    description = "Echo back the provided text."
    input_schema = {
        "type": "object",
        "properties": {"value": {"type": "string"}},
        "required": ["value"],
    }
    risk = Risk.PASSIVE

    async def run(self, args, ctx):
        if ctx.dry_run:
            return ToolResult.ok(f"[dry-run] echo {args['value']}")
        return ToolResult.ok(f"echo: {args['value']}")


class NetTool(Tool):
    """Tool that declares a network target, so scope applies."""

    name = "net_probe"
    description = "Probe an authorised network target."
    input_schema = {
        "type": "object",
        "properties": {"host": {"type": "string"}},
        "required": ["host"],
    }
    risk = Risk.ACTIVE_SAFE

    def targets(self, args):
        return [Target("network", args.get("host", ""), 80)]

    async def run(self, args, ctx):
        return ToolResult.ok(f"probed {args['host']}")


class RiskyTool(Tool):
    name = "risky"
    description = "An intrusive action."
    input_schema = {"type": "object", "properties": {}}
    risk = Risk.INTRUSIVE

    def targets(self, args):
        return [Target("process", "risky")]

    async def run(self, args, ctx):
        return ToolResult.ok("did the risky thing")


class FailingTool(Tool):
    name = "failing"
    description = "Always fails."
    input_schema = {"type": "object", "properties": {}}
    risk = Risk.PASSIVE

    async def run(self, args, ctx):
        return ToolResult.error("this tool always fails")


def make_loop(
    provider,
    *,
    tools=None,
    scope=None,
    approver=None,
    config=None,
    dry_run=False,
    tmp_path=None,
):
    registry = ToolRegistry(tools or [EchoTool()])
    scope = scope if scope is not None else Scope(allow_shell=True)
    policy = PolicyEngine.default(scope=scope)
    audit = AuditLog(tmp_path / "audit.jsonl") if tmp_path else AuditLog(
        __import__("tempfile").mkstemp(suffix=".jsonl")[1]
    )
    return AgentLoop(
        provider=provider,
        tools=registry,
        policy=policy,
        audit=audit,
        events=EventBus(),
        approver=ApprovalBroker(approver or AllowAllApprover()),
        scope=scope,
        config=config or LoopConfig(),
        dry_run=dry_run,
    )


def run(coro):
    return asyncio.run(coro)


# --------------------------------------------------------------------------- #
# basic execution
# --------------------------------------------------------------------------- #


def test_simple_completion() -> None:
    loop = make_loop(MockProvider(["all done"]))
    result = run(loop.run("say something"))
    assert result.stop_reason is StopReason.COMPLETE
    assert result.final_text == "all done"
    assert result.turns == 1


def test_single_tool_then_complete() -> None:
    provider = scripted(
        tool_call("echo", value="hello"),
        text("the tool said hello"),
    )
    loop = make_loop(provider)
    result = run(loop.run("echo hello"))

    assert result.stop_reason is StopReason.COMPLETE
    assert result.tool_calls == 1
    assert result.turns == 2
    assert result.final_text == "the tool said hello"


def test_tool_result_reaches_the_model() -> None:
    provider = scripted(tool_call("echo", value="abc"), text("ok"))
    loop = make_loop(provider)
    run(loop.run("go"))

    # Second request must contain the tool result.
    second_request = provider.calls[1]
    tool_messages = [m for m in second_request.messages if m.role.value == "tool"]
    assert tool_messages
    assert "echo: abc" in tool_messages[0].text


def test_tool_error_is_visible_to_model() -> None:
    provider = scripted(tool_call("failing"), text("the tool failed, adapting"))
    loop = make_loop(provider, tools=[FailingTool()])
    result = run(loop.run("try it"))

    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "always fails" in tool_messages[0].text
    assert result.stop_reason is StopReason.COMPLETE


def test_unknown_tool_reported_not_crashed() -> None:
    provider = scripted(tool_call("does_not_exist"), text("that tool does not exist"))
    loop = make_loop(provider)
    result = run(loop.run("call a fake tool"))

    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "unknown tool" in tool_messages[0].text
    assert result.stop_reason is StopReason.COMPLETE


def test_invalid_arguments_reported() -> None:
    # Missing the required `value` argument.
    provider = scripted(tool_call("echo"), text("retry differently"))
    loop = make_loop(provider)
    result = run(loop.run("call echo badly"))

    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "missing required" in tool_messages[0].text
    assert result.stop_reason is StopReason.COMPLETE


# --------------------------------------------------------------------------- #
# the policy gate
# --------------------------------------------------------------------------- #


def test_scope_violation_blocks_execution() -> None:
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    provider = scripted(
        tool_call("net_probe", host="evil.example.org"),
        text("blocked, will not retry"),
    )
    loop = make_loop(provider, tools=[NetTool()], scope=scope)
    result = run(loop.run("probe something out of scope"))

    assert result.denied_calls == 1
    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "DENIED" in tool_messages[0].text
    assert "scope" in tool_messages[0].text.lower()


def test_in_scope_target_runs() -> None:
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    provider = scripted(tool_call("net_probe", host="10.10.10.5"), text("done"))
    loop = make_loop(provider, tools=[NetTool()], scope=scope)
    result = run(loop.run("probe in scope"))

    assert result.denied_calls == 0
    assert result.tool_calls == 1


def test_approval_required_and_granted() -> None:
    """An intrusive tool runs once approved, when scope permits the risk level.

    The scope ceiling is raised deliberately: approval authorises *this action*,
    but raising the engagement's risk ceiling is a scope decision. Both gates
    must pass, which is the intended layering.
    """
    scope = Scope(max_risk=Risk.INTRUSIVE, allow_shell=True)
    provider = scripted(tool_call("risky"), text("done"))
    loop = make_loop(
        provider, tools=[RiskyTool()], approver=AllowAllApprover(), scope=scope
    )
    result = run(loop.run("do the risky thing"))
    assert result.tool_calls == 1
    assert result.denied_calls == 0


def test_intrusive_denied_when_scope_ceiling_is_lower() -> None:
    """Approval cannot override the engagement's risk ceiling."""
    scope = Scope(max_risk=Risk.ACTIVE_SAFE, allow_shell=True)
    provider = scripted(tool_call("risky"), text("understood"))
    loop = make_loop(
        provider, tools=[RiskyTool()], approver=AllowAllApprover(), scope=scope
    )
    result = run(loop.run("do the risky thing"))

    assert result.denied_calls == 1
    assert result.tool_calls == 0


def test_approval_denied_blocks_execution() -> None:
    scope = Scope(max_risk=Risk.INTRUSIVE, allow_shell=True)
    provider = scripted(tool_call("risky"), text("understood"))
    loop = make_loop(
        provider, tools=[RiskyTool()], approver=DenyAllApprover(), scope=scope
    )
    result = run(loop.run("do the risky thing"))

    assert result.denied_calls == 1
    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "did not authorise" in tool_messages[0].text


def test_consecutive_denials_stop_the_run() -> None:
    """A model stuck on a forbidden action must not burn the whole budget."""
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    provider = scripted(*[tool_call("net_probe", host="evil.org") for _ in range(10)])
    loop = make_loop(
        provider,
        tools=[NetTool()],
        scope=scope,
        config=LoopConfig(max_consecutive_denials=3, max_turns=20),
    )
    result = run(loop.run("keep trying"))

    assert result.stop_reason is StopReason.POLICY_BLOCKED
    assert result.denied_calls >= 3


# --------------------------------------------------------------------------- #
# budgets and cancellation
# --------------------------------------------------------------------------- #


def test_max_turns_enforced() -> None:
    provider = scripted(*[tool_call("echo", value="x") for _ in range(20)])
    loop = make_loop(provider, config=LoopConfig(max_turns=3))
    result = run(loop.run("loop forever"))
    assert result.stop_reason is StopReason.MAX_TURNS
    assert result.turns == 3


def test_token_budget_enforced() -> None:
    """The budget is checked before each request, so it must be pre-exhausted
    to trigger deterministically."""
    loop = make_loop(
        MockProvider(echo=True), config=LoopConfig(max_total_tokens=-1)
    )
    result = run(loop.run("anything"))
    assert result.stop_reason is StopReason.TOKEN_BUDGET


def test_cancellation_stops_run() -> None:
    """Cancellation must take effect mid-run, not after the turn budget.

    The provider is given artificial latency so the cancel genuinely races an
    in-flight request rather than the whole run completing first.
    """
    provider = MockProvider(
        [tool_call("echo", value="x") for _ in range(20)], delay=0.01
    )
    loop = make_loop(provider, config=LoopConfig(max_turns=20))

    async def scenario():
        task = asyncio.create_task(loop.run("loop"))
        await asyncio.sleep(0.03)
        loop.cancel()
        return await task

    result = asyncio.run(scenario())
    assert result.stop_reason is StopReason.CANCELLED


# --------------------------------------------------------------------------- #
# dry run
# --------------------------------------------------------------------------- #


def test_dry_run_does_not_execute() -> None:
    provider = scripted(tool_call("echo", value="hello"), text("planned"))
    loop = make_loop(provider, dry_run=True)
    run(loop.run("echo hello"))

    tool_messages = [m for m in provider.calls[1].messages if m.role.value == "tool"]
    assert "[dry-run]" in tool_messages[0].text


# --------------------------------------------------------------------------- #
# events
# --------------------------------------------------------------------------- #


def test_event_stream_is_complete() -> None:
    provider = scripted(tool_call("echo", value="hi"), text("done"))
    loop = make_loop(provider)
    collector = CollectingHandler()
    loop.events.subscribe(collector)

    run(loop.run("go"))

    kinds = collector.kinds()
    for expected in (
        EventKind.RUN_START,
        EventKind.TURN_START,
        EventKind.TOOL_CALL,
        EventKind.TOOL_RESULT,
        EventKind.MESSAGE_COMPLETE,
        EventKind.RUN_END,
    ):
        assert expected in kinds, f"missing event: {expected}"


def test_denial_emits_event() -> None:
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    provider = scripted(tool_call("net_probe", host="evil.org"), text("ok"))
    loop = make_loop(provider, tools=[NetTool()], scope=scope)
    collector = CollectingHandler()
    loop.events.subscribe(collector)

    run(loop.run("probe"))

    assert EventKind.TOOL_DENIED in collector.kinds()


# --------------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------------- #


def test_audit_records_full_run(tmp_path) -> None:
    provider = scripted(tool_call("echo", value="hi"), text("done"))
    loop = make_loop(provider, tmp_path=tmp_path)
    run(loop.run("go"))

    result = verify_chain(loop.audit.path)
    assert result.ok, result.describe()

    kinds = [r["kind"] for r in loop.audit.records()]
    assert "run_start" in kinds
    assert "tool_call" in kinds or "policy_decision" in kinds
    assert "tool_result" in kinds
    assert "run_end" in kinds


def test_audit_records_denial_with_reason(tmp_path) -> None:
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    provider = scripted(tool_call("net_probe", host="evil.org"), text("ok"))
    loop = make_loop(provider, tools=[NetTool()], scope=scope, tmp_path=tmp_path)
    run(loop.run("probe"))

    decisions = [
        r for r in loop.audit.records() if r["kind"] == "policy_decision"
    ]
    assert decisions
    assert decisions[0]["data"]["decision"] == "deny"
    assert decisions[0]["data"]["rule"]
