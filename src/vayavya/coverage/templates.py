"""Template-driven scanning (nuclei), under a denylist that approval cannot lift.

Nuclei is the single highest-yield deterministic tool in a bug-bounty pipeline and
the single easiest way to get banned. Three rules make it usable:

* **Destructive template families are excluded unconditionally.** `dos`, `fuzz`,
  `bruteforce` and `intrusive` are appended to the argv of every run, before any
  operator setting, because "the programme allows scanning" never means "you may
  fuzz for SQL injection at 50 requests per second".
* **Rate and concurrency come from the brief**, not from nuclei's defaults.
* **A template that fires is evidence, not a report.** Its output becomes a matrix
  cell and a finding whose description quotes the matcher, so triage can decide
  whether it is a real issue or a false positive.

A missing or broken nuclei is recorded as `blocked` on the affected cells, never as
`dead`: "the scanner did not run" and "the scanner ran and found nothing" are
different facts, and only one of them is honest.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from ..campaign.workspace import Workspace
from ..capabilities.proc import ProcRunner
from ..core.system.models import Evidence, Finding
from ..core.system.store import FindingsStore
from ..settings import Settings
from .ledger import Ledger

#: Template families that must never run. `intrusive` is nuclei's own tag for
#: templates with side effects; `dos`, `fuzz` and `bruteforce` are self-evident.
FORBIDDEN_TAGS = ("dos", "fuzz", "fuzzing", "bruteforce", "intrusive")

#: Nuclei tag/template-name fragments mapped onto the coverage catalogue. A hit
#: whose class cannot be mapped still becomes a finding; it just cannot close a
#: matrix cell, and the report says so.
TAG_TO_CLASS = {
    "xss": "xss",
    "cross-site-scripting": "xss",
    "sqli": "sqli",
    "sql-injection": "sqli",
    "ssrf": "ssrf",
    "lfi": "lfi",
    "path-traversal": "lfi",
    "redirect": "redirect",
    "open-redirect": "redirect",
    "cors": "cors",
    "takeover": "takeover",
    "exposure": "debugpage",
    "exposed-panels": "debugpage",
    "graphql": "graphql",
    "crlf": "crlf",
    "ssti": "ssti",
    "default-login": "authz",
}

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass(slots=True)
class TemplateHit:
    template_id: str
    name: str
    severity: str
    matched_at: str
    host: str = ""
    matcher: str = ""
    tags: list[str] = field(default_factory=list)
    extracted: list[str] = field(default_factory=list)

    @property
    def vuln_class(self) -> str:
        lowered = {tag.lower() for tag in self.tags}
        for tag, class_id in TAG_TO_CLASS.items():
            if tag in lowered or tag in self.template_id.lower():
                return class_id
        return ""


@dataclass(slots=True)
class TemplateReport:
    targets: int = 0
    hits: int = 0
    confirmed_cells: int = 0
    findings: int = 0
    blocked_cells: int = 0
    unmapped: int = 0
    argv: list[str] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "targets": self.targets,
            "hits": self.hits,
            "confirmed_cells": self.confirmed_cells,
            "findings": self.findings,
            "blocked_cells": self.blocked_cells,
            "unmapped": self.unmapped,
            "error": self.error,
        }

    def summary(self) -> str:
        if self.error:
            return f"nuclei did not run: {self.error}"
        return (
            f"{self.hits} template hit(s) across {self.targets} target(s); "
            f"{self.confirmed_cells} cell(s) closed, {self.findings} finding(s), "
            f"{self.blocked_cells} blocked, {self.unmapped} unmapped"
        )


def parse_jsonl(text: str) -> list[TemplateHit]:
    """Parse nuclei's `-jsonl` output, tolerating malformed lines."""
    hits: list[TemplateHit] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = record.get("info") or {}
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [tag.strip() for tag in tags.split(",") if tag.strip()]
        hits.append(
            TemplateHit(
                template_id=str(record.get("template-id") or record.get("templateID") or ""),
                name=str(info.get("name") or ""),
                severity=str(info.get("severity") or "info").lower(),
                matched_at=str(record.get("matched-at") or record.get("host") or ""),
                host=str(record.get("host") or ""),
                matcher=str(record.get("matcher-name") or ""),
                tags=[str(tag) for tag in tags],
                extracted=[str(item) for item in record.get("extracted-results") or []],
            )
        )
    return hits


class NucleiSweep:
    """Run nuclei against a campaign's in-scope hosts and feed the ledger."""

    def __init__(
        self,
        workspace: Workspace,
        ledger: Ledger,
        scope: Any,
        *,
        settings: Settings | None = None,
        store: FindingsStore | None = None,
        campaign_id: str = "",
        campaign_name: str = "",
        runner: ProcRunner | None = None,
    ) -> None:
        self.workspace = workspace
        self.ledger = ledger
        self.scope = scope
        self.settings = settings
        self.store = store
        self.campaign_id = campaign_id
        self.campaign_name = campaign_name
        self.runner = runner or ProcRunner(workspace, settings, timeout=1800)

    # -- targets ----------------------------------------------------------- #

    def targets(self, limit: int = 200) -> list[str]:
        hosts: dict[str, str] = {}
        for endpoint in self.ledger.endpoints():
            parsed = urlparse(endpoint["url"])
            if not parsed.hostname:
                continue
            base = f"{parsed.scheme}://{parsed.netloc}/"
            hosts.setdefault(base, endpoint["url"])
        return sorted(hosts)[:limit]

    # -- run --------------------------------------------------------------- #

    async def run(self, *, limit: int = 200, extra_args: list[str] | None = None) -> TemplateReport:
        report = TemplateReport()
        targets = self.targets(limit)
        report.targets = len(targets)
        if not targets:
            report.error = "no in-scope endpoints to scan"
            return report

        rps, concurrent = _rate(self.scope)
        args = [
            "-silent",
            "-jsonl",
            "-no-color",
            "-exclude-tags",
            ",".join(FORBIDDEN_TAGS),
            "-rl",
            str(rps),
            "-c",
            str(concurrent),
            "-timeout",
            "10",
            "-retries",
            "1",
        ]
        args.extend(extra_args or [])
        report.argv = list(args)

        result = await self.runner.run("nuclei", args, stdin_text="\n".join(targets))
        if not result.ok:
            report.error = result.error or f"nuclei exited {result.exit_code}"
            report.blocked_cells = self._block_open_cells(report.error)
            return report

        hits = parse_jsonl(result.stdout)
        report.hits = len(hits)
        self._ensure_campaign()

        for hit in hits:
            vuln_class = hit.vuln_class
            endpoint = self._endpoint_for(hit)
            if endpoint is None:
                report.unmapped += 1
                continue
            if vuln_class:
                self.ledger.record_test(
                    endpoint["id"],
                    vuln_class,
                    "confirmed",
                    reason=f"{hit.template_id}: {hit.name}"[:400],
                    evidence=hit.matched_at,
                )
                report.confirmed_cells += 1
            else:
                report.unmapped += 1
            if self._record_finding(hit, vuln_class, endpoint):
                report.findings += 1

        self.ledger.write_matrix()
        return report

    # -- internals --------------------------------------------------------- #

    def _endpoint_for(self, hit: TemplateHit) -> dict[str, Any] | None:
        matched = hit.matched_at or hit.host
        best: dict[str, Any] | None = None
        for endpoint in self.ledger.endpoints():
            base = endpoint["url"].split("?")[0]
            if matched.startswith(base) and (best is None or len(base) > len(best["url"])):
                best = endpoint
        if best is not None:
            return best
        # Fall back to host-level match: a template can report a URL slightly
        # different from the one catalogued (trailing slash, port normalisation).
        parsed = urlparse(matched)
        for endpoint in self.ledger.endpoints():
            if urlparse(endpoint["url"]).netloc == parsed.netloc:
                return endpoint
        return None

    def _block_open_cells(self, reason: str) -> int:
        blocked = 0
        for cell in self.ledger.pending_cells(limit=100_000):
            if cell.vuln_class in {"xss", "sqli", "ssrf", "lfi", "ssti", "crlf", "graphql"}:
                self.ledger.record_test(
                    cell.endpoint_id, cell.vuln_class, "blocked", reason=f"nuclei: {reason}"
                )
                blocked += 1
        return blocked

    def _ensure_campaign(self) -> None:
        if self.store is None or not self.campaign_id:
            return
        try:
            from ..core.system.models import Campaign

            if self.store.get_campaign(self.campaign_id) is None:
                self.store.create_campaign(
                    Campaign(
                        id=self.campaign_id,
                        name=self.campaign_name or self.campaign_id,
                        engagement=self.campaign_id,
                        objective="template sweep",
                        persona="nuclei",
                    )
                )
        except Exception:  # noqa: BLE001
            pass

    def _record_finding(
        self, hit: TemplateHit, vuln_class: str, endpoint: dict[str, Any]
    ) -> bool:
        if self.store is None:
            return False
        severity = hit.severity if hit.severity in SEVERITY_ORDER else "info"
        evidence_lines = "\n".join(hit.extracted[:10])
        try:
            finding = Finding.create(
                campaign_id=self.campaign_id,
                title=f"{hit.name or hit.template_id} on {endpoint['path_shape']}",
                severity=severity,
                # A matcher firing is a strong signal but not proof of impact; the
                # validation phase is what upgrades this to confirmed.
                confidence="high",
                target=hit.matched_at or endpoint["url"],
                description=(
                    f"Template `{hit.template_id}` matched at {hit.matched_at}"
                    + (f" (matcher: {hit.matcher})" if hit.matcher else "")
                    + (f"\nExtracted:\n{evidence_lines}" if evidence_lines else "")
                ),
                impact=(
                    "Impact depends on the template's class; this is a scanner match "
                    "that must be validated before submission."
                ),
                remediation="See the template reference and the affected component's vendor guidance.",
                references=[f"https://nuclei-templates.netlify.app/{hit.template_id}"]
                if hit.template_id
                else [],
                tags=[tag for tag in [vuln_class, *hit.tags] if tag],
                created_by="nuclei",
            )
        except (ValueError, KeyError):
            return False

        finding.evidence.append(
            Evidence.create(
                kind="http",
                ref=hit.matched_at,
                summary=f"{hit.template_id} matched",
                content=json.dumps(
                    {
                        "template": hit.template_id,
                        "matcher": hit.matcher,
                        "extracted": hit.extracted[:20],
                    },
                    sort_keys=True,
                ),
            )
        )
        try:
            self.store.add_finding(finding)
        except Exception:  # noqa: BLE001
            return False
        return True


def _rate(scope: Any) -> tuple[int, int]:
    limits = getattr(scope, "rate_limits", None)
    if limits is None:
        return 2, 5
    return (
        max(1, int(getattr(limits, "rps_per_host", 2))),
        max(1, min(int(getattr(limits, "concurrent", 5)), 20)),
    )
