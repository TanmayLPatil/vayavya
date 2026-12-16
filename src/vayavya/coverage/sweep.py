"""The deterministic sweep: fill the matrix from real responses.

This is the engine behind the "no model needed for breadth" claim. It walks every
pending cell whose class has a checker, sends the requests the checkers need
through the rate-limited, scope-checked probe, and writes a terminal status for
each one.

What it deliberately does *not* do:

* run checks whose class needs judgement (IDOR, business logic) — those stay
  pending for the agent layer, and the phase gate knows the difference;
* mark a cell dead because a request failed — failures are `blocked`, with the
  reason;
* create a finding without a URL a reader can open.

The report it returns is what the campaign state records, so "phase complete"
can be argued from numbers rather than asserted.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from ..campaign.workspace import Workspace
from ..capabilities.http import Probe, summarise
from ..capabilities.ratelimit import RateLimiter, limiter_for
from ..core.system.models import Campaign, Confidence, Evidence, Finding
from ..core.system.store import FindingsStore
from .checks import CHECKS, CheckOutcome, sample_url
from .classes import get as get_class
from .ledger import Ledger


@dataclass(slots=True)
class SweepReport:
    endpoints: int = 0
    cells: int = 0
    confirmed: int = 0
    dead: int = 0
    partial: int = 0
    skipped: int = 0
    blocked: int = 0
    findings: int = 0
    requests: int = 0
    waited_seconds: float = 0.0
    deterministic_pending: int = 0

    @property
    def terminal(self) -> int:
        return self.confirmed + self.dead + self.partial + self.skipped + self.blocked

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoints": self.endpoints,
            "cells": self.cells,
            "confirmed": self.confirmed,
            "dead": self.dead,
            "partial": self.partial,
            "skipped": self.skipped,
            "blocked": self.blocked,
            "findings": self.findings,
            "requests": self.requests,
            "waited_seconds": round(self.waited_seconds, 1),
            "deterministic_pending": self.deterministic_pending,
        }

    def summary(self) -> str:
        return (
            f"{self.terminal}/{self.cells} deterministic cell(s) closed "
            f"({self.confirmed} confirmed, {self.dead} dead, {self.partial} partial, "
            f"{self.skipped} skipped, {self.blocked} blocked); "
            f"{self.deterministic_pending} deterministic cell(s) still pending"
        )


class Sweep:
    """Run deterministic checks over a campaign's pending matrix cells."""

    def __init__(
        self,
        workspace: Workspace,
        ledger: Ledger,
        scope: Any,
        *,
        store: FindingsStore | None = None,
        campaign_id: str = "",
        campaign_name: str = "",
        limiter: RateLimiter | None = None,
        path_samples: dict[str, str] | None = None,
    ) -> None:
        self.workspace = workspace
        self.ledger = ledger
        self.scope = scope
        self.store = store
        self.campaign_id = campaign_id
        self.campaign_name = campaign_name or campaign_id
        self.limiter = limiter or limiter_for(scope)
        self.path_samples = path_samples or {}
        #: One finding per (class, method, path shape). The same weakness reached
        #: through a second HTTP method is a separate finding, not a duplicate.
        self._seen_findings: set[tuple[str, str, str]] = set()

    # -- campaign binding -------------------------------------------------- #

    def _ensure_campaign(self) -> None:
        """Make sure the findings store knows this campaign.

        The findings table has a foreign key to campaigns, so recording a finding
        for a campaign that only exists in the file-based campaign state fails with
        an IntegrityError. Silently swallowing that made a sweep with six
        confirmed cells report zero findings — the worst possible failure mode,
        because it looks like a clean result.
        """
        if self.store is None or not self.campaign_id:
            return
        try:
            if self.store.get_campaign(self.campaign_id) is not None:
                return
            # Constructed with the campaign's real id. `Campaign.create()` mints a
            # fresh random id, which silently produced a campaign row that no
            # finding pointed at — and the insert then failed its foreign key.
            self.store.create_campaign(
                Campaign(
                    id=self.campaign_id,
                    name=self.campaign_name,
                    engagement=self.campaign_id,
                    objective="deterministic sweep",
                    persona="deterministic-sweep",
                )
            )
        except Exception as exc:  # noqa: BLE001
            self.workspace.append_jsonl(
                "logs/sweep-errors.jsonl",
                {"stage": "bind_campaign", "error": f"{type(exc).__name__}: {exc}"},
            )

    async def run(
        self,
        *,
        classes: list[str] | None = None,
        limit: int | None = None,
    ) -> SweepReport:
        report = SweepReport()
        wanted = {name for name in (classes or CHECKS) if name in CHECKS}
        self._ensure_campaign()

        pending = [
            cell
            for cell in self.ledger.pending_cells(limit=100_000)
            if cell.vuln_class in wanted
        ]
        if limit is not None:
            pending = pending[:limit]

        by_endpoint: dict[int, list[Any]] = {}
        for cell in pending:
            by_endpoint.setdefault(cell.endpoint_id, []).append(cell)

        endpoints = {endpoint["id"]: endpoint for endpoint in self.ledger.endpoints()}
        report.cells = len(pending)
        report.endpoints = len(by_endpoint)

        async with Probe(self.workspace, scope=self.scope, limiter=self.limiter) as probe:
            for endpoint_id, cells in by_endpoint.items():
                endpoint = endpoints.get(endpoint_id)
                if endpoint is None:
                    continue
                endpoint = {**endpoint, "path_samples": self.path_samples}
                baseline = await probe.request(
                    sample_url(endpoint["url"], self.path_samples), note="baseline"
                )
                if not baseline.ok:
                    reason = baseline.error or "baseline request failed"
                    for cell in cells:
                        self.ledger.record_test(
                            endpoint_id, cell.vuln_class, "blocked", reason=reason
                        )
                        report.blocked += 1
                    continue

                for cell in cells:
                    checker = CHECKS.get(cell.vuln_class)
                    if checker is None:
                        continue
                    try:
                        outcome = await checker(probe, endpoint, baseline)
                    except Exception as exc:  # noqa: BLE001 - a checker bug is not a finding
                        outcome = CheckOutcome.blocked(f"checker error: {exc}")

                    self.ledger.record_test(
                        endpoint_id,
                        cell.vuln_class,
                        outcome.status,
                        reason=outcome.reason,
                        evidence=outcome.evidence,
                    )
                    setattr(report, outcome.status, getattr(report, outcome.status) + 1)

                    if outcome.finding is not None and self.store is not None:
                        if self._record_finding(endpoint, cell.vuln_class, outcome, baseline):
                            report.findings += 1

        report.requests = self.limiter.requests
        report.waited_seconds = self.limiter.waited_seconds
        report.deterministic_pending = self.ledger.coverage(deterministic_only=True)["pending"]
        self.ledger.write_matrix()
        return report

    # -- findings ---------------------------------------------------------- #

    def _record_finding(
        self,
        endpoint: dict[str, Any],
        vuln_class: str,
        outcome: CheckOutcome,
        baseline: Any,
    ) -> bool:
        payload = outcome.finding or {}
        # Method is part of the finding's identity: a GET and a DELETE on the same
        # path can enforce different access control (BAC), so collapsing them would
        # hide a real bug. Dedupe only the same class on the same method and shape.
        dedupe_key = (vuln_class, str(endpoint["method"]).upper(), str(endpoint["path_shape"]))
        if dedupe_key in self._seen_findings:
            return False
        try:
            finding = Finding.create(
                campaign_id=self.campaign_id,
                title=str(payload.get("title") or f"{vuln_class} on {endpoint['path_shape']}"),
                severity=str(payload.get("severity", "info")),
                confidence=str(payload.get("confidence", "confirmed")),
                target=endpoint["url"],
                description=str(payload.get("description", "")),
                impact=str(payload.get("impact", "")),
                remediation=str(payload.get("remediation", "")),
                references=[],
                tags=list(payload.get("tags") or [vuln_class]),
                created_by="deterministic-sweep",
            )
        except (ValueError, KeyError) as exc:
            self.workspace.append_jsonl(
                "logs/sweep-errors.jsonl",
                {
                    "stage": "build_finding",
                    "class": vuln_class,
                    "error": f"{type(exc).__name__}: {exc}",
                    "payload": {k: str(v)[:120] for k, v in payload.items()},
                },
            )
            return False

        evidence_content = summarise(baseline)
        finding.evidence.append(
            Evidence.create(
                kind="http",
                ref=outcome.evidence or endpoint["url"],
                summary=outcome.reason[:200],
                content=evidence_content,
                metadata={"class": vuln_class, "status_checked": baseline.status},
            )
        )
        finding.confidence = Confidence.CONFIRMED if outcome.status == "confirmed" else Confidence.MEDIUM
        createdAt_by = "deterministic-sweep"
        finding.created_by = createdAt_by
        try:
            self.store.add_finding(finding)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001
            # A storage failure must not abort the sweep, but it must not vanish
            # either: a confirmed test whose finding never got stored is invisible
            # in the report and looks like a clean result.
            self.workspace.append_jsonl(
                "logs/sweep-errors.jsonl",
                {
                    "stage": "store_finding",
                    "class": vuln_class,
                    "title": finding.title,
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
            return False
        self._seen_findings.add(dedupe_key)
        return True


def supported_classes() -> list[str]:
    """Classes the deterministic sweep can close."""
    return sorted(CHECKS)


def is_deterministic(vuln_class: str) -> bool:
    klass = get_class(vuln_class)
    return bool(klass and klass.deterministic and vuln_class in CHECKS)


def describe_coverage(ledger: Ledger) -> str:
    coverage = ledger.coverage(deterministic_only=True)
    return json.dumps(coverage, sort_keys=True)
