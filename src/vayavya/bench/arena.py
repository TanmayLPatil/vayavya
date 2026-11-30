"""Bench harness: measure a campaign against a time-boxed ladder.

The BB Arena CTF format is the only place in this project with objective ground
truth: flags, earned in order, inside a fixed window. That makes it the right
measurement for "is this effective?", and the wrong thing to improvise on the day.

`BenchRun` is the bookkeeping:

* **the window is real.** A run has a deadline; `remaining()` and `expired()` are
  what the scheduler consults so work is prioritised by what still fits.
* **flags are captured from responses, not typed in.** A flag that appears in a
  response body is evidence; a flag an operator pastes in is an assertion. Both are
  recorded, and the source is kept.
* **the ladder is ordered.** Rungs are recorded with the offset at which they were
  earned, so "time to rung" and "tokens per flag" are measured rather than guessed.

Nothing here talks to the platform. Starting an instance and pasting its address is
the operator's job, deliberately: the harness must never be able to provision or
enumerate someone else's lab.
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from ..campaign.workspace import Workspace

#: Flags have a fixed shape; matching anything looser would capture example text.
FLAG_PATTERN = re.compile(r"BBCTF\{[A-Za-z0-9_\-]{4,}\}")
TOTAL_RUNGS = 4
DEFAULT_WINDOW_S = 90 * 60


@dataclass(slots=True)
class BenchRun:
    campaign_id: str
    lab: str = ""
    instance: str = ""
    started_at: float = field(default_factory=time.time)
    window_s: float = DEFAULT_WINDOW_S
    extended_s: float = 0.0
    flags: list[str] = field(default_factory=list)
    rung_offsets: list[float] = field(default_factory=list)
    flag_sources: list[str] = field(default_factory=list)
    requests: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    status: str = "running"

    # -- window ------------------------------------------------------------ #

    @property
    def deadline(self) -> float:
        return self.started_at + self.window_s + self.extended_s

    def remaining(self, now: float | None = None) -> float:
        return max(0.0, self.deadline - (now if now is not None else time.time()))

    def expired(self, now: float | None = None) -> bool:
        return self.remaining(now) <= 0.0

    def extend(self, seconds: float) -> None:
        """Instance extensions are real and bounded by the platform; record them."""
        self.extended_s += max(0.0, seconds)

    # -- flags ------------------------------------------------------------- #

    def record_text(self, text: str, *, now: float | None = None, source: str = "response") -> list[str]:
        """Capture any new flags in a response body. Returns the ones that were new."""
        captured: list[str] = []
        for flag in extract_flags(text):
            if self.add_flag(flag, now=now, source=source):
                captured.append(flag)
        return captured

    def add_flag(
        self, flag: str, *, now: float | None = None, source: str = "operator"
    ) -> bool:
        flag = flag.strip()
        if not FLAG_PATTERN.fullmatch(flag):
            return False
        if flag in self.flags:
            return False
        moment = now if now is not None else time.time()
        self.flags.append(flag)
        self.rung_offsets.append(max(0.0, moment - self.started_at))
        self.flag_sources.append(source)
        return True

    @property
    def rungs(self) -> int:
        return min(len(self.flags), TOTAL_RUNGS)

    # -- metrics ----------------------------------------------------------- #

    def score(self) -> dict[str, Any]:
        tokens = self.tokens_in + self.tokens_out
        return {
            "lab": self.lab,
            "campaign_id": self.campaign_id,
            "status": self.status,
            "flags": len(self.flags),
            "rungs": self.rungs,
            "of_rungs": TOTAL_RUNGS,
            "rung_offsets_s": [round(offset, 1) for offset in self.rung_offsets],
            "time_to_first_s": round(self.rung_offsets[0], 1) if self.rung_offsets else None,
            "requests": self.requests,
            "tokens": tokens,
            "tokens_per_flag": round(tokens / len(self.flags), 1) if self.flags else None,
            "requests_per_flag": round(self.requests / len(self.flags), 1) if self.flags else None,
            "flags_per_hour": (
                round(len(self.flags) / (self.window_s / 3600), 2) if self.window_s else None
            ),
        }

    def absorb(self, *, requests: int = 0, tokens_in: int = 0, tokens_out: int = 0) -> None:
        """Fold a runner or sweep report's numbers into the run.

        Kept as explicit keyword arguments rather than a duck-typed dict: the bench
        is a measurement, and a silent key mismatch would corrupt the score without
        raising anything.
        """
        self.requests += max(0, int(requests or 0))
        self.tokens_in += max(0, int(tokens_in or 0))
        self.tokens_out += max(0, int(tokens_out or 0))

    def pressure(self, now: float | None = None) -> str:
        """How much window is left, as a scheduling hint.

        The runner uses this to stop starting long work it cannot finish: starting a
        scan with four minutes left wastes the window and produces nothing to score.
        """
        if self.window_s + self.extended_s <= 0:
            return "unknown"
        share = self.remaining(now) / (self.window_s + self.extended_s)
        if share <= 0:
            return "expired"
        if share < 0.15:
            return "critical"
        if share < 0.4:
            return "tight"
        return "comfortable"

    def finish(self, status: str = "complete") -> None:
        self.status = status

    # -- persistence ------------------------------------------------------- #

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "lab": self.lab,
            "instance": self.instance,
            "started_at": self.started_at,
            "window_s": self.window_s,
            "extended_s": self.extended_s,
            "flags": self.flags,
            "rung_offsets": self.rung_offsets,
            "flag_sources": self.flag_sources,
            "requests": self.requests,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "status": self.status,
            "score": self.score(),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BenchRun:
        return cls(
            campaign_id=str(raw.get("campaign_id", "")),
            lab=str(raw.get("lab", "")),
            instance=str(raw.get("instance", "")),
            started_at=float(raw.get("started_at", time.time())),
            window_s=float(raw.get("window_s", DEFAULT_WINDOW_S)),
            extended_s=float(raw.get("extended_s", 0.0)),
            flags=[str(item) for item in raw.get("flags") or []],
            rung_offsets=[float(item) for item in raw.get("rung_offsets") or []],
            flag_sources=[str(item) for item in raw.get("flag_sources") or []],
            requests=int(raw.get("requests", 0)),
            tokens_in=int(raw.get("tokens_in", 0)),
            tokens_out=int(raw.get("tokens_out", 0)),
            status=str(raw.get("status", "running")),
        )

    def save(self, workspace: Workspace) -> str:
        path = workspace.path("state/bench.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2), encoding="utf-8")
        self._append_history(workspace)
        return workspace.relative(path)

    def _append_history(self, workspace: Workspace) -> None:
        try:
            workspace.append_jsonl("raw/bench-history.jsonl", self.score())
        except Exception:  # noqa: BLE001 - metrics must not break a run
            pass

    @classmethod
    def load(cls, workspace: Workspace) -> BenchRun | None:
        if not workspace.exists("state/bench.json"):
            return None
        return cls.from_dict(workspace.read_json("state/bench.json"))


def extract_flags(text: str) -> list[str]:
    """Every well-formed flag in a body, in order, without duplicates."""
    seen: list[str] = []
    for match in FLAG_PATTERN.finditer(text or ""):
        flag = match.group(0)
        if flag not in seen:
            seen.append(flag)
    return seen


def compare_runs(runs: list[dict[str, Any]]) -> str:
    """A one-line-per-run comparison, which is what a bench is for."""
    lines = ["| lab | status | rungs | first flag | tokens/flag | requests |"]
    lines.append("|---|---|---:|---:|---:|---:|")
    for run in runs:
        lines.append(
            f"| {run.get('lab', '-')} | {run.get('status', '-')} | "
            f"{run.get('rungs', 0)}/{run.get('of_rungs', TOTAL_RUNGS)} | "
            f"{run.get('time_to_first_s') if run.get('time_to_first_s') is not None else '-'} | "
            f"{run.get('tokens_per_flag') if run.get('tokens_per_flag') is not None else '-'} | "
            f"{run.get('requests', 0)} |"
        )
    return "\n".join(lines)
