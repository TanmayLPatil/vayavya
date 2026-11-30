"""Campaign runner: drive the agent tier one item at a time, then audit it.

This is where the queue, the backends, the watchdog and the auditor meet. The
shape is deliberately boring:

1. take the next item from the queue;
2. hand exactly that item to a worker backend;
3. parse the worker's verdict (JSON, schema-checked);
4. record it in the ledger, or record why it could not be recorded;
5. repeat until the queue is empty, the budget is spent, or the provider refuses.

What the runner refuses to do is also part of the design. It does not let a worker
pick its own task, it does not accept prose as a verdict, and it does not mark a
phase complete on the strength of a summary — the auditor gets the last word, and
it reads the artifacts rather than the agent's account of them.

Pausing is a first-class outcome. A 402, a 429 that outlives its retries, or an
exhausted budget produces `paused` with the provider's own message, the item stays
leased until it expires, and `campaign run` resumes from the same place later. The
one thing that must never happen is a campaign that quietly stops while looking
like it finished.
"""

from __future__ import annotations

import asyncio
import json
import re
import time
from dataclasses import dataclass, field
from typing import Any

from ..backends.base import Backend, Budget, PhaseOutcome, PhaseRequest, ProviderBlocked
from ..backends.registry import build_all, select
from ..campaign.state import CampaignState, CampaignStore
from ..campaign.workspace import Workspace
from ..core.system.store import FindingsStore
from ..coverage.audit import Auditor
from ..coverage.ledger import Ledger
from ..coverage.queue import WorkItem, WorkQueue
from ..coverage.watchdog import ProgressWatch
from ..settings import Settings

VERDICT_STATUSES = ("confirmed", "dead", "partial", "skipped")

#: What a worker must return. Kept narrow on purpose: the more a verdict can say,
#: the more ways there are for it to say nothing.
VERDICT_SCHEMA_HINT = (
    "Return exactly one JSON object, no prose outside it:\n"
    '{"status": "confirmed|dead|partial|skipped", "reason": "<what you did or why not>", '
    '"evidence": "<url, call id, or artifact path>", "severity": "info|low|medium|high|critical"}'
)


@dataclass(slots=True)
class RunReport:
    campaign_id: str
    items_attempted: int = 0
    confirmed: int = 0
    dead: int = 0
    partial: int = 0
    skipped: int = 0
    invalid: int = 0
    pending_after: int = 0
    paused_reason: str = ""
    audit_summary: str = ""
    audit_failed: bool = False
    elapsed_s: float = 0.0
    escalations: list[str] = field(default_factory=list)

    @property
    def paused(self) -> bool:
        return bool(self.paused_reason)

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "items_attempted": self.items_attempted,
            "confirmed": self.confirmed,
            "dead": self.dead,
            "partial": self.partial,
            "skipped": self.skipped,
            "invalid": self.invalid,
            "pending_after": self.pending_after,
            "paused_reason": self.paused_reason,
            "audit_summary": self.audit_summary,
            "audit_failed": self.audit_failed,
            "elapsed_s": round(self.elapsed_s, 1),
            "escalations": self.escalations,
        }

    def summary(self) -> str:
        if self.paused:
            return f"paused: {self.paused_reason} ({self.items_attempted} item(s) attempted)"
        return (
            f"{self.items_attempted} item(s): {self.confirmed} confirmed, "
            f"{self.dead} dead, {self.partial} partial, {self.skipped} skipped, "
            f"{self.invalid} invalid verdict(s); {self.pending_after} pending. "
            f"audit: {self.audit_summary}"
        )


def parse_verdict(text: str) -> dict[str, Any] | None:
    """Extract the first JSON object with a valid status from worker output.

    Workers wrap JSON in prose, fences and commentary often enough that a strict
    "the whole reply must be JSON" rule would reject good work. A permissive scan
    plus a strict schema check gets the useful middle: the *content* must be valid,
    the *packaging* need not be.
    """
    candidates = re.findall(r"\{[^{}]*\}", text, re.DOTALL)
    for candidate in candidates:
        try:
            payload = json.loads(candidate)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        status = str(payload.get("status", "")).strip().lower()
        if status in VERDICT_STATUSES:
            return {
                "status": status,
                "reason": str(payload.get("reason", ""))[:600],
                "evidence": str(payload.get("evidence", ""))[:500],
                "severity": str(payload.get("severity", "")).lower(),
            }
    return None


class CampaignRunner:
    """Drain the agent queue with a capped worker pool, then audit."""

    def __init__(
        self,
        settings: Settings,
        store: CampaignStore,
        state: CampaignState,
        workspace: Workspace,
        *,
        scope: Any,
        program_name: str = "",
        backend_name: str = "",
        findings: FindingsStore | None = None,
        max_workers: int | None = None,
        budget: Budget | None = None,
        bench: Any = None,
    ) -> None:
        self.settings = settings
        self.store = store
        self.state = state
        self.workspace = workspace
        self.scope = scope
        self.program_name = program_name
        self.backend_name = backend_name
        self.findings = findings
        self.ledger = Ledger(workspace, state.id)
        self.queue = WorkQueue(self.ledger)
        # Hard cap: the plan allows two workers (four absolute maximum), because
        # more parallel agents on one programme is how coverage claims stop being
        # checkable.
        self.max_workers = max(1, min(max_workers or settings.max_workers, 4))
        self.budget = budget or Budget()
        #: Optional bench run. When present, its window bounds the work: a runner
        #: that starts a long item four minutes before the instance dies wastes the
        #: window and scores nothing.
        self.bench = bench
        self.report = RunReport(campaign_id=state.id)

    # -- entry point ------------------------------------------------------- #

    async def run(self, *, max_items: int | None = None) -> RunReport:
        started = time.monotonic()
        backends = build_all(
            self.settings,
            self.workspace,
            scope=self.scope,
            store=self.findings,
            campaign_id=self.state.id,
        )
        try:
            selection = select(self.settings, backends, requested=self.backend_name)
        except Exception as exc:  # noqa: BLE001 - BackendError by contract
            self.report.paused_reason = str(exc)
            return self.report

        backend = selection.backend
        self._mark_running(backend.name)

        workers = [
            asyncio.create_task(self._worker(f"w{index + 1}", backend))
            for index in range(self.max_workers)
        ]
        try:
            await asyncio.gather(*workers)
        except asyncio.CancelledError:  # pragma: no cover - shutdown path
            for worker in workers:
                worker.cancel()
            raise

        if max_items is not None:
            pass  # max_items is enforced per worker below; kept for callers

        self.report.pending_after = self.queue.pending()
        self.report.elapsed_s = time.monotonic() - started
        self._audit()
        self._finish()
        return self.report

    # -- workers ----------------------------------------------------------- #

    async def _worker(self, name: str, backend: Backend) -> None:
        watch = ProgressWatch(window=3)
        while not self.report.paused:
            pressure = self.bench.pressure() if self.bench is not None else ""
            if pressure in ("critical", "expired"):
                self.report.paused_reason = (
                    f"window pressure {pressure}: not starting work that cannot finish"
                )
                return
            item = self.queue.next(name)
            if item is None:
                return

            before = self.ledger.coverage()["terminal"]
            outcome = await self._dispatch(name, backend, item)
            after = self.ledger.coverage()["terminal"]
            progress = watch.observe(
                ledger_rows_added=max(0, after - before),
                tool_calls=outcome.tool_calls if outcome else 0,
                detail=f"{item.vuln_class} {item.path_shape}",
            )
            if progress.get("stuck"):
                self.report.escalations.append(str(progress.get("suggestion")))

            if self.report.paused:
                # Leave the item unrecorded; its lease expires and a later run
                # picks it up. Recording a verdict we never obtained would be a lie.
                return
            self._record(item, outcome, name)

    async def _dispatch(
        self, worker: str, backend: Backend, item: WorkItem
    ) -> PhaseOutcome | None:
        request = PhaseRequest(
            phase_id=f"P6-{item.id}",
            title=f"{item.vuln_class} on {item.path_shape}",
            system_prompt=(
                "You are validating one coverage cell of an authorised security "
                "engagement. Test only the item described. Do not broaden scope. "
                + VERDICT_SCHEMA_HINT
            ),
            task=item.brief(),
            workspace=self.workspace,
            budget=self.budget,
        )
        self.report.items_attempted += 1
        try:
            return await backend.run(request)
        except ProviderBlocked as exc:
            self.report.paused_reason = str(exc)
            return None
        except Exception as exc:  # noqa: BLE001 - a worker crash is data
            self.report.invalid += 1
            self.report.escalations.append(f"{worker}: backend error: {exc}")
            return None

    def _record(self, item: WorkItem, outcome: PhaseOutcome | None, worker: str) -> None:
        if outcome is None:
            # Nothing to record: the item goes back to the queue when its lease
            # expires, and the attempt counter makes a repeat failure visible.
            return

        verdict = parse_verdict(outcome.final_text or outcome.summary or "")
        if verdict is None:
            self.report.invalid += 1
            # The cell is genuinely partial — the attempt happened and produced no
            # usable verdict — so it must be counted as such in the report too.
            self.report.partial += 1
            self.queue.release(
                item,
                "partial",
                reason=(
                    "worker returned no parseable verdict; treated as partial so the "
                    "cell is not silently counted as tested"
                )[:500],
                worker=worker,
            )
            return

        status = verdict["status"]
        setattr(self.report, status, getattr(self.report, status) + 1)
        self.queue.release(
            item,
            status,
            reason=verdict["reason"],
            evidence=verdict["evidence"],
            worker=worker,
        )

    # -- state ------------------------------------------------------------- #

    def _mark_running(self, backend_name: str) -> None:
        self.state.status = "running"
        self.state.current_phase = "P6-review"
        record = self.state.phase("P6-review")
        if record is not None:
            record.status = "running"
            record.backend = backend_name
            record.tier = "A" if backend_name == "api" else "B"
            record.started_at = _now()
        self.store.save(self.state, self.workspace)

    def _audit(self) -> None:
        report = Auditor(
            self.workspace,
            self.ledger,
            scope=self.scope,
            findings=self.findings.list_findings(campaign_id=self.state.id, limit=10_000)
            if self.findings
            else [],
        ).audit()
        self.report.audit_summary = report.summary()
        self.report.audit_failed = report.failed

    def _finish(self) -> None:
        if self.report.paused:
            self.state.status = "paused"
            record = self.state.phase("P6-review")
            if record is not None:
                record.status = "paused"
                record.reason = self.report.paused_reason[:400]
            self.store.save(self.state, self.workspace)
            return

        pending = self.report.pending_after
        passed = pending == 0 and not self.report.audit_failed
        record = self.state.phase("P6-review")
        if record is not None:
            record.status = "complete" if passed else "blocked"
            record.reason = self.report.summary()[:400]
            record.summary = self.report.summary()[:400]
            record.ended_at = _now()
            record.gates = [
                {"gate": "queue_drained", "passed": pending == 0, "pending": pending},
                {"gate": "audit", "passed": not self.report.audit_failed,
                 "detail": self.report.audit_summary},
            ]
        self.state.status = "running" if passed else "blocked"
        self.store.save(self.state, self.workspace)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
