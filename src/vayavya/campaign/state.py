"""Campaign state: what a campaign is, and where it got to.

A campaign is deliberately a *directory* plus a small JSON document, not a row in a
running process. That is what makes it survivable: a killed process, a crashed
harness, or a machine reboot loses nothing but the current in-flight tool call. The
next `campaign run` reads `state.json`, sees which phase completed and which did
not, and continues from there.

The state document is also the audit-readable answer to "why did this stop?" —
every phase records a status, a reason, and the backend that ran it.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..core.kernel.errors import ConfigError
from .workspace import Workspace

CAMPAIGN_STATUSES = ("created", "running", "paused", "blocked", "complete")
PHASE_STATUSES = ("pending", "running", "complete", "paused", "blocked", "skipped")


@dataclass(slots=True)
class PhaseRecord:
    """One phase's outcome, as stored in the campaign state."""

    id: str
    status: str = "pending"
    backend: str = ""
    tier: str = ""
    summary: str = ""
    reason: str = ""
    started_at: str = ""
    ended_at: str = ""
    gates: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "status": self.status,
            "backend": self.backend,
            "tier": self.tier,
            "summary": self.summary,
            "reason": self.reason,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "gates": self.gates,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> PhaseRecord:
        return cls(
            id=str(raw.get("id", "")),
            status=str(raw.get("status", "pending")),
            backend=str(raw.get("backend", "")),
            tier=str(raw.get("tier", "")),
            summary=str(raw.get("summary", "")),
            reason=str(raw.get("reason", "")),
            started_at=str(raw.get("started_at", "")),
            ended_at=str(raw.get("ended_at", "")),
            gates=list(raw.get("gates") or []),
        )


@dataclass(slots=True)
class CampaignState:
    id: str
    name: str
    program_file: str = ""
    program_handle: str = ""
    brief_sha256: str = ""
    status: str = "created"
    current_phase: str = ""
    created_at: str = ""
    updated_at: str = ""
    notes: str = ""
    phases: list[PhaseRecord] = field(default_factory=list)

    # -- queries ----------------------------------------------------------- #

    def phase(self, phase_id: str) -> PhaseRecord | None:
        return next((record for record in self.phases if record.id == phase_id), None)

    def completed(self) -> list[str]:
        return [record.id for record in self.phases if record.status == "complete"]

    def next_pending(self, order: list[str]) -> str:
        done = set(self.completed())
        for phase_id in order:
            if phase_id not in done:
                return phase_id
        return ""

    def summary(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "status": self.status,
            "current_phase": self.current_phase,
            "phases": [
                {"id": record.id, "status": record.status, "backend": record.backend}
                for record in self.phases
            ],
            "completed": self.completed(),
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    # -- serialisation ----------------------------------------------------- #

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "program_file": self.program_file,
            "program_handle": self.program_handle,
            "brief_sha256": self.brief_sha256,
            "status": self.status,
            "current_phase": self.current_phase,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "notes": self.notes,
            "phases": [record.to_dict() for record in self.phases],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> CampaignState:
        state = cls(
            id=str(raw.get("id", "")),
            name=str(raw.get("name", "")),
            program_file=str(raw.get("program_file", "")),
            program_handle=str(raw.get("program_handle", "")),
            brief_sha256=str(raw.get("brief_sha256", "")),
            status=str(raw.get("status", "created")),
            current_phase=str(raw.get("current_phase", "")),
            created_at=str(raw.get("created_at", "")),
            updated_at=str(raw.get("updated_at", "")),
            notes=str(raw.get("notes", "")),
            phases=[PhaseRecord.from_dict(item) for item in raw.get("phases") or []],
        )
        return state


class CampaignStore:
    """Campaigns on disk, under a root directory."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve()

    # -- creation ---------------------------------------------------------- #

    def create(
        self,
        *,
        name: str,
        program_file: str = "",
        program_handle: str = "",
        brief_sha256: str = "",
        slug: str = "",
        phases: list[str] | None = None,
    ) -> tuple[CampaignState, Workspace]:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        slug_text = _slug(slug or program_handle or name or "campaign")
        identifier = f"cmp-{slug_text}-{stamp}"
        workspace = Workspace(self.root / identifier)
        now = _now()
        state = CampaignState(
            id=identifier,
            name=name or identifier,
            program_file=program_file,
            program_handle=program_handle,
            brief_sha256=brief_sha256,
            status="created",
            created_at=now,
            updated_at=now,
            phases=[PhaseRecord(id=phase_id) for phase_id in (phases or [])],
        )
        self.save(state, workspace)
        return state, workspace

    # -- persistence ------------------------------------------------------- #

    def save(self, state: CampaignState, workspace: Workspace | None = None) -> None:
        state.updated_at = _now()
        target = workspace or self.workspace(state.id)
        target.write_json("state.json", state.to_dict())

    def load(self, campaign_id: str) -> CampaignState:
        workspace = self.workspace(campaign_id)
        if not workspace.exists("state.json"):
            raise ConfigError(f"campaign not found or has no state: {campaign_id}")
        return CampaignState.from_dict(workspace.read_json("state.json"))

    def workspace(self, campaign_id: str) -> Workspace:
        path = (self.root / campaign_id).resolve()
        if self.root not in path.parents and path != self.root:
            raise ConfigError(f"campaign id escapes the campaign root: {campaign_id}")
        return Workspace(path)

    def list(self) -> list[CampaignState]:
        if not self.root.exists():
            return []
        states: list[CampaignState] = []
        for entry in sorted(self.root.iterdir(), reverse=True):
            if not entry.is_dir():
                continue
            state_file = entry / "state.json"
            if not state_file.exists():
                continue
            try:
                import json

                states.append(CampaignState.from_dict(json.loads(state_file.read_text(encoding="utf-8"))))
            except (OSError, ValueError):
                continue
        return states

    def latest(self) -> CampaignState | None:
        states = self.list()
        return states[0] if states else None


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _slug(value: str) -> str:
    cleaned = "".join(
        char if char.isalnum() or char in "-_" else "-" for char in value.lower()
    ).strip("-")
    return cleaned or "campaign"
