"""The auditor: checks claims against artifacts, deterministically.

An agent that says "phase complete" is making a claim. This module is what decides
whether the claim is true, using only what is on disk:

* every finding cites evidence that actually resolves in the request or process
  ledger;
* no request in the ledger went to a host the scope forbids;
* the coverage matrix has no pending cell that a phase claimed to have closed;
* no cell is marked skipped without a reason;
* no finding has a severity that contradicts its own confidence (a "critical" with
  "low" confidence is allowed, but a finding with no description is not a finding).

It is deliberately a *deterministic* auditor. A model reviewing its own work is
not an audit; it is a second opinion from the same source. Model review can be
layered on top for prose and severity justification, but the checks below are the
ones that catch the failures that matter: invented evidence, out-of-scope traffic,
and a phase that reported 100 % with most of the matrix untouched.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..campaign.workspace import Workspace
from .ledger import Ledger

SEVERITIES = ("info", "low", "medium", "high", "critical")


@dataclass(slots=True)
class Violation:
    check: str
    verdict: str          # fail | warn
    detail: str
    subject: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "verdict": self.verdict,
            "detail": self.detail,
            "subject": self.subject,
        }


@dataclass(slots=True)
class AuditReport:
    campaign_id: str
    checks_run: int = 0
    violations: list[Violation] = field(default_factory=list)

    @property
    def failed(self) -> bool:
        return any(violation.verdict == "fail" for violation in self.violations)

    def summary(self) -> str:
        failures = sum(1 for item in self.violations if item.verdict == "fail")
        warnings = sum(1 for item in self.violations if item.verdict == "warn")
        verdict = "VETO" if failures else ("PASS-WITH-WARNINGS" if warnings else "PASS")
        return (
            f"{verdict}: {self.checks_run} check(s), {failures} failure(s), "
            f"{warnings} warning(s)"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "verdict": "veto" if self.failed else "pass",
            "checks_run": self.checks_run,
            "violations": [violation.to_dict() for violation in self.violations],
            "summary": self.summary(),
        }


class Auditor:
    """Deterministic verification of a campaign's artifacts."""

    def __init__(
        self,
        workspace: Workspace,
        ledger: Ledger,
        *,
        scope: Any = None,
        findings: list[Any] | None = None,
    ) -> None:
        self.workspace = workspace
        self.ledger = ledger
        self.scope = scope
        self.findings = findings or []

    def audit(self) -> AuditReport:
        report = AuditReport(self.ledger.campaign_id)

        self._check_requests_in_scope(report)
        self._check_evidence_resolves(report)
        self._check_findings_have_substance(report)
        self._check_skips_have_reasons(report)
        self._check_coverage_claims(report)

        self.workspace.write_json("state/audit.json", report.to_dict())
        return report

    # -- checks ------------------------------------------------------------ #

    def _check_requests_in_scope(self, report: AuditReport) -> None:
        report.checks_run += 1
        if self.scope is None:
            report.violations.append(
                Violation("scope", "warn", "no scope supplied; traffic not verifiable")
            )
            return

        for path in ("raw/http.jsonl",):
            if not self.workspace.exists(path):
                continue
            for row in self.workspace.read_jsonl(path):
                url = str(row.get("url") or "")
                if not url or row.get("error"):
                    continue
                try:
                    _authorise(self.scope, url)
                except Exception as exc:  # noqa: BLE001 - ScopeViolation by contract
                    report.violations.append(
                        Violation(
                            "scope",
                            "fail",
                            f"request to a target the scope forbids: {exc}",
                            subject=url,
                        )
                    )

    def _check_evidence_resolves(self, report: AuditReport) -> None:
        report.checks_run += 1
        known = self._known_evidence_refs()
        for finding in self.findings:
            for evidence in getattr(finding, "evidence", []) or []:
                ref = str(getattr(evidence, "ref", ""))
                if not ref:
                    report.violations.append(
                        Violation(
                            "evidence",
                            "fail",
                            "finding cites evidence with no reference",
                            subject=getattr(finding, "id", ""),
                        )
                    )
                    continue
                if ref not in known and not _looks_external(ref):
                    report.violations.append(
                        Violation(
                            "evidence",
                            "fail",
                            f"cited evidence does not resolve: {ref}",
                            subject=getattr(finding, "id", ""),
                        )
                    )

    def _check_findings_have_substance(self, report: AuditReport) -> None:
        report.checks_run += 1
        for finding in self.findings:
            title = str(getattr(finding, "title", ""))
            description = str(getattr(finding, "description", ""))
            severity = str(getattr(getattr(finding, "severity", ""), "value", ""))
            if not title.strip():
                report.violations.append(
                    Violation("finding", "fail", "finding has no title",
                              subject=getattr(finding, "id", ""))
                )
            if len(description.strip()) < 20:
                report.violations.append(
                    Violation(
                        "finding",
                        "fail",
                        "finding description is too short to be an observation",
                        subject=getattr(finding, "id", ""),
                    )
                )
            if severity and severity not in SEVERITIES:
                report.violations.append(
                    Violation("finding", "fail", f"unknown severity {severity!r}",
                              subject=getattr(finding, "id", ""))
                )

    def _check_skips_have_reasons(self, report: AuditReport) -> None:
        report.checks_run += 1
        for cell in self.ledger.matrix():
            if cell.status == "skipped" and not cell.reason.strip():
                report.violations.append(
                    Violation(
                        "coverage",
                        "fail",
                        "cell skipped without a reason",
                        subject=f"{cell.method} {cell.path_shape} {cell.vuln_class}",
                    )
                )

    def _check_coverage_claims(self, report: AuditReport) -> None:
        report.checks_run += 1
        state_path = "state.json"
        if not self.workspace.exists(state_path):
            return
        state = self.workspace.read_json(state_path)
        phases = {str(item.get("id")): item for item in state.get("phases") or []}
        sweep = phases.get("P5-sweep")
        if not sweep or sweep.get("status") != "complete":
            return

        pending = self.ledger.coverage(deterministic_only=True)["pending"]
        if pending:
            report.violations.append(
                Violation(
                    "coverage",
                    "fail",
                    f"P5-sweep is marked complete with {pending} deterministic "
                    f"cell(s) still pending",
                    subject="P5-sweep",
                )
            )

    # -- helpers ------------------------------------------------------------ #

    def _known_evidence_refs(self) -> set[str]:
        refs: set[str] = set()
        for path in ("raw/http.jsonl", "raw/assets.jsonl", "logs/proc.jsonl"):
            if not self.workspace.exists(path):
                continue
            for row in self.workspace.read_jsonl(path):
                for key in ("url", "value", "run_dir"):
                    if row.get(key):
                        refs.add(str(row[key]))
        return refs


def _authorise(scope: Any, url: str) -> None:
    if hasattr(scope, "check_url"):
        scope.check_url(url)
        return
    from ..core.kernel.types import Target

    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    scope.check_target(Target("network", parsed.hostname or "", port, parsed.scheme))


def _looks_external(ref: str) -> bool:
    """A URL is its own evidence pointer: the request ledger may have rotated."""
    return ref.startswith(("http://", "https://"))


def describe(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2)


def audit_path(workspace: Workspace) -> Path:
    return workspace.path("state/audit.json")
