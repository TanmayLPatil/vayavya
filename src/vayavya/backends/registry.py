"""Backend selection.

`auto` is the default because the right backend depends on what the machine
actually has, not on what a config file wishes it had:

1. an explicitly configured harness, if it is installed;
2. otherwise any harness found on PATH (in a fixed priority order, so selection is
   deterministic rather than PATH-order dependent);
3. otherwise the native API backend, if a provider key exists;
4. otherwise manual — which always works, and says so.

Selection returns a reason alongside the backend. A campaign that silently fell
back to a weaker backend is a campaign whose results are not comparable to the
last one, so the reason is recorded with the phase.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from ..campaign.workspace import Workspace
from ..settings import Settings
from .base import Backend, BackendError
from .harness import HarnessBackend
from .manual import ManualBackend
from .native import NativeBackend

#: Deterministic harness preference. Ordered by how well Vayavya can govern them,
#: then by ubiquity.
HARNESS_PRIORITY = (
    "claude-code",
    "codex",
    "dsh",
    "gemini-cli",
    "goose",
    "crush",
    "aider",
    "hermes",
    "ohmypi",
)


@dataclass(slots=True)
class Selection:
    backend: Backend
    reason: str


def build_all(
    settings: Settings,
    workspace: Workspace,
    *,
    scope: Any = None,
    store: Any = None,
    campaign_id: str = "",
    tools: Any = None,
) -> dict[str, Backend]:
    """Every backend this machine could use, keyed by name."""
    backends: dict[str, Backend] = {
        "api": NativeBackend(
            settings,
            workspace,
            tools=tools,
            scope=scope,
            store=store,
            campaign_id=campaign_id,
        ),
        "manual": ManualBackend(workspace),
    }
    for name, spec in settings.harnesses.items():
        backends[f"harness:{name}"] = HarnessBackend(settings, spec)
    return backends


def select(
    settings: Settings,
    backends: dict[str, Backend],
    *,
    requested: str = "",
) -> Selection:
    """Pick a backend, or explain why none is usable."""
    choice = (requested or settings.backend or "auto").strip().lower()

    if choice in ("api", "manual"):
        backend = backends[choice]
        usable, reason = backend.available()
        if not usable and choice != "manual":
            raise BackendError(f"backend {choice!r} is not usable: {reason}")
        return Selection(backend, reason)

    if choice.startswith("harness:"):
        name = choice.split(":", 1)[1]
        named = backends.get(choice)
        if named is None:
            known = ", ".join(sorted(k for k in backends if k.startswith("harness:")))
            raise BackendError(f"unknown harness {name!r}; configured: {known or 'none'}")
        usable, reason = named.available()
        if not usable:
            raise BackendError(f"harness {name!r} is not usable: {reason}")
        return Selection(named, reason)

    if choice == "harness":
        name = settings.harness_name
        if name:
            key = f"harness:{name}"
            if key in backends:
                usable, reason = backends[key].available()
                if usable:
                    return Selection(backends[key], reason)
                raise BackendError(f"configured harness {name!r} is not usable: {reason}")
        for candidate in HARNESS_PRIORITY:
            found = backends.get(f"harness:{candidate}")
            if found is None:
                continue
            usable, reason = found.available()
            if usable:
                return Selection(found, reason)
        raise BackendError("no harness found; set `harness:` in vayavya.yaml")

    if choice != "auto":
        raise BackendError(
            f"unknown backend {choice!r}; use auto, api, harness:<name>, or manual"
        )

    # auto: configured harness -> any harness -> api -> manual
    if settings.harness_name:
        key = f"harness:{settings.harness_name}"
        configured = backends.get(key)
        if configured is not None:
            usable, reason = configured.available()
            if usable:
                return Selection(configured, f"configured harness: {reason}")

    for candidate in HARNESS_PRIORITY:
        found = backends.get(f"harness:{candidate}")
        if found is None:
            continue
        usable, reason = found.available()
        if usable:
            return Selection(found, f"auto picked harness: {reason}")

    api = backends["api"]
    usable, reason = api.available()
    if usable:
        return Selection(api, f"auto picked api: {reason}")

    return Selection(backends["manual"], "auto fell back to manual: no harness and no funded provider")
