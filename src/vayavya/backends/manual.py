"""Manual backend: the escape hatch that always works.

Occasionally the right runtime is a human with a browser, or a harness Vayavya
does not know. Instead of pretending that case does not exist, the manual backend
writes the exact phase prompt to the workspace and returns `paused`. The operator
runs it wherever they like and imports the result; the engine then treats the
imported artifacts exactly like any other phase output — validated, audited, and
gated.

This is also what makes Vayavya usable when every provider is exhausted: the
campaign does not die, it changes hands.
"""

from __future__ import annotations

import time

from ..campaign.workspace import Workspace
from .base import Backend, PhaseOutcome, PhaseRequest


class ManualBackend(Backend):
    name = "manual"
    tier = "B"

    def __init__(self, workspace: Workspace) -> None:
        self.workspace = workspace

    def available(self) -> tuple[bool, str]:
        return True, "always available; writes the phase prompt for a human to run"

    async def run(self, request: PhaseRequest) -> PhaseOutcome:
        relative = f"prompts/{request.phase_id}.md"
        body = (
            request.prompt_text()
            + "\n\n## When you are done\n\n"
            + "Save everything the next phase needs inside the workspace shown above, "
            + "then run `vayavya phase import --workspace <dir>`.\n"
        )
        try:
            path = self.workspace.write_text(relative, body)
        except Exception as exc:  # noqa: BLE001
            return PhaseOutcome.failure(self.name, f"cannot write prompt: {exc}")

        return PhaseOutcome(
            backend=self.name,
            ok=False,
            status="paused",
            summary=f"prompt written to {relative}; awaiting operator",
            final_text="",
            artifacts=[self.workspace.relative(path)],
            tier=self.tier,
            detail=f"wrote {path} at {time.strftime('%H:%M:%S')}",
        )
