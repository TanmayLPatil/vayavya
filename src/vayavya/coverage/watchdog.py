"""Progress watchdog: a model that stops producing evidence gets escalated.

The observed failure was agents "stopping again and again instead of figuring it
out". Most of those stops look like work — more tool calls, more prose — while the
ledger stops growing. The watchdog measures the only thing that cannot be faked:
did any coverage cell change state.
"""

from __future__ import annotations

from dataclasses import dataclass, field

ESCALATIONS = (
    "change transport: re-run this check through the browser instead of raw HTTP",
    "change source: consult passive sources (archives, JS bundles) instead of probing",
    "re-authenticate: the session may be stale, refresh it and retry once",
    "narrow the claim: record the cell as partial with the reason you are blocked",
)


@dataclass(slots=True)
class ProgressWatch:
    """Tracks consecutive observations that added no ledger rows."""

    window: int = 5
    zero_streak: int = 0
    observations: int = 0
    escalations: int = 0
    notes: list[str] = field(default_factory=list)

    def observe(
        self, *, ledger_rows_added: int, tool_calls: int = 0, detail: str = ""
    ) -> dict[str, object]:
        """Record one worker turn. Returns the current state and a suggestion."""
        self.observations += 1
        if ledger_rows_added > 0:
            self.zero_streak = 0
            return {"stuck": False, "streak": 0, "suggestion": ""}

        self.zero_streak += 1
        if self.zero_streak < self.window:
            return {
                "stuck": False,
                "streak": self.zero_streak,
                "suggestion": "",
            }

        suggestion = ESCALATIONS[self.escalations % len(ESCALATIONS)]
        self.escalations += 1
        self.zero_streak = 0
        note = f"escalation {self.escalations}: {suggestion}"
        if detail:
            note += f" ({detail})"
        self.notes.append(note)
        return {
            "stuck": True,
            "streak": self.window,
            "suggestion": suggestion,
            "tool_calls_without_progress": tool_calls,
        }

    def report(self) -> dict[str, object]:
        return {
            "observations": self.observations,
            "escalations": self.escalations,
            "notes": list(self.notes),
        }
