"""Backend contract: one narrow seam between the campaign engine and any agent.

The engine must not care whether a phase was driven by an HTTP model call, an
external CLI harness, an MCP client, or a human pasting a prompt. It cares about
exactly four things: did the phase finish, what did it leave in the workspace,
what did it cost, and is its trail auditable.

Everything a backend may do is therefore expressed here. A backend that wants to
do more has to say so in `PhaseOutcome`, which is what the auditor reads — not in
a log line the engine never parses.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any

from ..campaign.workspace import Workspace


class BackendError(Exception):
    """A backend could not run at all (missing binary, no credentials)."""


class ProviderBlocked(BackendError):
    """The provider refused to serve: quota exhausted, key invalid, plan limit.

    This exists as its own type because it is the failure mode that must *pause*
    a campaign loudly instead of looking like a phase that simply produced
    nothing. Silent quota exhaustion is one of the ways agent harnesses appear to
    "stop working" for no reason.
    """

    def __init__(self, message: str, *, provider: str = "", status: int = 0) -> None:
        super().__init__(message)
        self.provider = provider
        self.status = status


@dataclass(slots=True)
class Budget:
    """What a phase is allowed to spend.

    `wall_clock` matters as much as tokens: a CTF instance expires, and a phase
    that burns the whole window on recon has failed regardless of how cheap it was.
    """

    max_turns: int = 40
    max_tokens: int = 400_000
    wall_clock_s: float = 900.0
    max_requests: int = 0          # 0 = unlimited (network budget, later phases)

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_turns": self.max_turns,
            "max_tokens": self.max_tokens,
            "wall_clock_s": self.wall_clock_s,
            "max_requests": self.max_requests,
        }


@dataclass(slots=True)
class PhaseRequest:
    """Everything a backend needs, and nothing it should infer."""

    phase_id: str
    title: str
    system_prompt: str
    task: str
    workspace: Workspace
    budget: Budget = field(default_factory=Budget)
    #: Tool names this phase may use. `None` means "the backend's default set".
    tools: list[str] | None = None
    #: Free-form context for the backend (model override, extra args, …).
    options: dict[str, Any] = field(default_factory=dict)

    def prompt_text(self) -> str:
        """The single document an external harness receives."""
        sections = [
            f"# Phase: {self.title} ({self.phase_id})",
            self.system_prompt.strip(),
            "## Task",
            self.task.strip(),
            "## Workspace",
            self.workspace.index(),
            f"Workspace root: {self.workspace.root}",
        ]
        return "\n\n".join(section for section in sections if section)


@dataclass(slots=True)
class PhaseOutcome:
    """What happened, in terms the engine and the auditor can both use."""

    backend: str
    ok: bool
    status: str = "complete"     # complete | paused | blocked | error
    summary: str = ""
    final_text: str = ""
    artifacts: list[str] = field(default_factory=list)
    tokens_in: int | None = None
    tokens_out: int | None = None
    turns: int = 0
    tool_calls: int = 0
    denied_calls: int = 0
    audit_log: str = ""
    error: str = ""
    #: Governance tier: "A" = every tool call passed through Vayavya's scope,
    #: policy and audit; "B" = the backend acted on its own and only its artifacts
    #: are auditable. Stated rather than implied, because a report that claims
    #: more assurance than it has is worse than one that admits the gap.
    tier: str = "A"
    detail: str = ""

    @classmethod
    def failure(cls, backend: str, error: str, *, status: str = "error") -> PhaseOutcome:
        return cls(backend=backend, ok=False, status=status, error=error, summary=error)

    def to_dict(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "ok": self.ok,
            "status": self.status,
            "summary": self.summary,
            "final_text": self.final_text,
            "artifacts": self.artifacts,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "turns": self.turns,
            "tool_calls": self.tool_calls,
            "denied_calls": self.denied_calls,
            "audit_log": self.audit_log,
            "error": self.error,
            "tier": self.tier,
            "detail": self.detail,
        }


class Backend(abc.ABC):
    """A way of running one phase."""

    name: str = "backend"
    tier: str = "A"

    @abc.abstractmethod
    def available(self) -> tuple[bool, str]:
        """(usable now, reason). The reason is shown by `vayavya backends`."""
        raise NotImplementedError

    @abc.abstractmethod
    async def run(self, request: PhaseRequest) -> PhaseOutcome:
        """Run one phase to completion (or to a declared stop). Never raise for
        an expected failure: return a `PhaseOutcome` with `ok=False` so the engine
        can record why the phase did not advance."""
        raise NotImplementedError

    def describe(self) -> dict[str, Any]:
        usable, reason = self.available()
        return {
            "name": self.name,
            "tier": self.tier,
            "available": usable,
            "reason": reason,
        }
