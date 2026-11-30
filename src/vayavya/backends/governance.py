"""Governed tool execution for callers outside the agent loop.

The kernel's loop already gates every tool call, but two other callers exist: the
MCP server (an external harness calls tools directly) and, later, `vayavya tool
call` for scripted use. Neither may take a shortcut around scope, policy or audit.

This module is that single path. It performs the same sequence the loop does —
schema validation, target declaration, policy decision, execution, audit — so a
tool invoked over MCP is exactly as constrained as one invoked by the native
agent. If the two paths could diverge, the governance claim would be true only
for whichever path happened to be tested.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from typing import Any

from ..campaign.workspace import Workspace
from ..core.kernel.errors import ScopeViolation, ToolNotFound, ToolValidationError
from ..core.kernel.types import Risk, Target, ToolCallBlock, ToolResult, new_call_id
from ..core.security.audit import AuditLog
from ..core.security.policy import Decision, PolicyEngine
from ..core.tools.base import SimpleContext, ToolRegistry


@dataclass(slots=True)
class GovernedRuntime:
    """Scope + policy + audit + tools, wired for direct invocation."""

    tools: ToolRegistry
    policy: PolicyEngine
    audit: AuditLog
    workspace: Workspace
    scope: Any = None
    dry_run: bool = False
    timeout: float = 120.0

    async def call(self, name: str, arguments: dict[str, Any]) -> ToolResult:
        """Validate, authorise, execute, audit. Returns a ToolResult always."""
        try:
            tool = self.tools.get(name)
        except ToolNotFound:
            return ToolResult.error(f"unknown tool: {name}")

        try:
            args = tool.validate(arguments or {})
        except ToolValidationError as exc:
            self.audit.append(
                "tool_call",
                {"tool": name, "arguments": arguments, "result": "invalid_arguments"},
            )
            return ToolResult.error(str(exc))

        call = ToolCallBlock(new_call_id(), name, args)
        targets: list[Target] = tool.targets(args)
        self.audit.append(
            "tool_call",
            {"call_id": call.id, "tool": name, "risk": tool.risk.value, "arguments": args},
        )

        decision = self.policy.evaluate(call, risk=tool.risk, targets=targets)
        self.audit.append(
            "policy_decision",
            {
                "call_id": call.id,
                "tool": name,
                "risk": tool.risk.value,
                "arguments": args,
                "targets": [target.describe() for target in targets],
                "decision": decision.action.value,
                "rule": decision.rule,
                "reason": decision.reason,
            },
        )
        refusal = self._refusal(decision)
        if refusal is not None:
            return refusal

        context = SimpleContext(
            workdir=self.workspace.root,
            dry_run=self.dry_run,
            timeout=self.timeout,
            scope=self.scope,
        )
        try:
            result = await asyncio.wait_for(tool.run(args, context), timeout=self.timeout)
        except ScopeViolation as exc:
            self.audit.append(
                "scope_decision",
                {
                    "call_id": call.id,
                    "tool": name,
                    "decision": "deny",
                    "rule": getattr(exc, "rule", "scope"),
                    "reason": str(exc),
                },
            )
            return ToolResult.error(f"DENIED by scope ({getattr(exc, 'rule', 'scope')}): {exc}")
        except asyncio.TimeoutError:
            return ToolResult.error(f"{name} timed out after {self.timeout}s")
        except Exception as exc:  # noqa: BLE001 - a tool crash is an observation
            return ToolResult.error(f"{name} failed: {exc}")

        self.audit.append(
            "tool_result",
            {
                "call_id": call.id,
                "tool": name,
                "is_error": result.is_error,
                "content_sha256": hashlib.sha256(result.content.encode("utf-8", "replace")).hexdigest(),
                "content_preview": result.content[:500],
            },
        )
        return result

    def _refusal(self, decision: Decision) -> ToolResult | None:
        if decision.denied:
            return ToolResult.error(
                f"DENIED by policy ({decision.rule}): {decision.reason}. "
                "This action is not permitted and must not be retried."
            )
        if decision.needs_approval:
            # No interactive approval channel exists for a direct caller (an MCP
            # client, a script). Refusing is the only honest answer: silently
            # running something the policy says needs a human would defeat the
            # control, and pretending to ask would be worse.
            return ToolResult.error(
                f"REQUIRES APPROVAL ({decision.rule}): {decision.reason}. "
                "No interactive approval channel is available to this caller, so "
                "the action was refused. Declare the technique in the programme's "
                "allowlist to run it unattended."
            )
        return None


def risk_rank(risk: Risk) -> int:
    return risk.rank
