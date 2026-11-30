"""Native backend: Vayavya's own loop, any model vendor, full governance.

This is the only backend where *every* tool call is executed by Vayavya, so it is
the only one that can honestly be called Tier A end to end. It reuses the
vendored kernel rather than reimplementing a loop, because the loop's behaviour
under hostile input (denial storms, malformed tool arguments, scope violations
mid-execution) is already tested.

Two additions over the vendored default matter for campaigns:

* **Wall-clock budget.** A phase gets a deadline, not just a turn count. An
  instance that expires in 90 minutes makes "40 turns" a meaningless unit.
* **Provider-blocked detection.** A 401/402/429 does not become a vague phase
  failure; it becomes a `paused` outcome carrying the provider's message, so the
  campaign stops and says why instead of appearing to work.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

from ..campaign.workspace import Workspace
from ..core.kernel.errors import ProviderAuthError, ProviderError, ProviderRateLimitError
from ..core.kernel.loop import AgentLoop, LoopConfig, StopReason
from ..core.security.audit import AuditLog
from ..core.security.ingress import sanitize
from ..core.security.policy import PolicyEngine
from ..core.security.scope import local_only_scope
from ..settings import Settings
from .base import Backend, PhaseOutcome, PhaseRequest, ProviderBlocked
from .providers import build_provider


class NativeBackend(Backend):
    name = "api"
    tier = "A"

    def __init__(
        self,
        settings: Settings,
        workspace: Workspace,
        *,
        tools: Any = None,
        scope: Any = None,
        store: Any = None,
        campaign_id: str = "",
        profile: str = "",
    ) -> None:
        self.settings = settings
        self.workspace = workspace
        self._tools = tools
        self.scope = scope
        self.store = store
        self.campaign_id = campaign_id
        self.profile = profile

    # -- availability ------------------------------------------------------ #

    def available(self) -> tuple[bool, str]:
        try:
            provider = self.settings.profile(self.profile or None)
        except Exception as exc:  # noqa: BLE001
            return False, f"no usable provider profile: {exc}"

        if provider.type == "mock":
            return True, f"profile={provider.name} (mock provider, offline)"

        try:
            configured = build_provider(provider, model=self.settings.model or "")
        except Exception as exc:  # noqa: BLE001
            return False, str(exc)
        key = getattr(configured, "api_key", "")
        if not key:
            return False, f"profile={provider.name}: no API key present"
        return True, f"profile={provider.name} model={configured.default_model or 'default'}"

    # -- execution --------------------------------------------------------- #

    async def run(self, request: PhaseRequest) -> PhaseOutcome:
        from ..capabilities.registry import build_registry

        try:
            profile = self.settings.profile(self.profile or None)
            provider = build_provider(
                profile,
                model=str(request.options.get("model") or self.settings.model or ""),
            )
        except Exception as exc:  # noqa: BLE001
            return PhaseOutcome.failure(self.name, str(exc))

        scope = self.scope if self.scope is not None else local_only_scope()
        _authorise_workspace(scope, self.workspace)
        policy = PolicyEngine.default(scope=scope)

        registry = self._tools or build_registry(
            self.workspace, store=self.store, campaign_id=self.campaign_id
        )
        if request.tools:
            registry = registry.subset(request.tools)
        if not len(registry):
            return PhaseOutcome.failure(
                self.name, "no tools available to this phase", status="blocked"
            )

        audit_path = self.workspace.path(
            "logs", f"run-{request.phase_id}-{time.strftime('%Y%m%d-%H%M%S')}.jsonl"
        )
        audit = AuditLog(audit_path)

        loop = AgentLoop(
            provider=provider,
            tools=registry,
            policy=policy,
            audit=audit,
            scope=scope,
            config=LoopConfig(
                max_turns=max(1, request.budget.max_turns),
                max_total_tokens=max(1000, request.budget.max_tokens),
                tool_timeout=min(120.0, max(10.0, request.budget.wall_clock_s / 10)),
            ),
            system_prompt=request.system_prompt,
            workdir=self.workspace.root,
            ingress_filter=_ingress_filter(self.settings),
        )

        task = request.task.strip()
        index = self.workspace.index()
        if index:
            task = f"{task}\n\n# Workspace state\n{index}"

        started = time.monotonic()
        try:
            result = await asyncio.wait_for(
                loop.run(task), timeout=max(5.0, request.budget.wall_clock_s)
            )
        except asyncio.TimeoutError:
            return PhaseOutcome(
                backend=self.name,
                ok=False,
                status="paused",
                summary="wall-clock budget exhausted",
                error=f"phase exceeded {request.budget.wall_clock_s:.0f}s",
                audit_log=str(audit_path),
                artifacts=_artifact_paths(self.workspace),
                tier=self.tier,
                detail=f"stopped after {time.monotonic() - started:.0f}s",
            )
        except (ProviderAuthError, ProviderRateLimitError) as exc:
            raise ProviderBlocked(
                f"provider refused the request: {exc}", provider=provider.name
            ) from exc
        except ProviderError as exc:
            return PhaseOutcome(
                backend=self.name,
                ok=False,
                status="error",
                summary="provider error",
                error=str(exc),
                audit_log=str(audit_path),
                artifacts=_artifact_paths(self.workspace),
                tier=self.tier,
            )

        status = {
            StopReason.COMPLETE: "complete",
            StopReason.MAX_TURNS: "complete",
            StopReason.TOKEN_BUDGET: "paused",
            StopReason.CANCELLED: "paused",
            StopReason.POLICY_BLOCKED: "blocked",
            StopReason.ERROR: "error",
        }.get(result.stop_reason, "error")

        return PhaseOutcome(
            backend=self.name,
            ok=result.ok,
            status=status,
            summary=result.final_text.strip()[:2000],
            final_text=result.final_text,
            artifacts=_artifact_paths(self.workspace),
            tokens_in=result.usage.input_tokens,
            tokens_out=result.usage.output_tokens,
            turns=result.turns,
            tool_calls=result.tool_calls,
            denied_calls=result.denied_calls,
            audit_log=str(audit_path),
            error="" if result.ok else result.detail,
            tier=self.tier,
            detail=f"stop={result.stop_reason.value} elapsed={time.monotonic() - started:.0f}s",
        )


def _artifact_paths(workspace: Workspace) -> list[str]:
    return [artifact.path for artifact in workspace.list_artifacts()]


def _authorise_workspace(scope: Any, workspace: Workspace) -> None:
    """Let the campaign write its own artifacts.

    The workspace is inside the engagement root by construction, but a scope that
    lists only `paths: ["."]` still needs the concrete directory authorised before
    `artifact_write` can declare it. Adding it here — once, from the resolved
    workspace, never from model input — keeps the boundary honest: the only path
    granted is the campaign's own.
    """
    paths = getattr(scope, "paths", None)
    if paths is None:
        return
    root = str(workspace.root)
    if root not in paths:
        paths.append(root)


def _ingress_filter(settings: Settings):
    config = settings.core

    def apply(content: str, tool: str = "") -> Any:
        return sanitize(
            content,
            tool=tool or "tool",
            strip_invisible=config.ingress_strip_invisible,
            detect=config.ingress_detect,
        )

    return apply
