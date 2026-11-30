"""The campaign report: the deliverable, assembled from artifacts only.

Every number in this document is read back from the workspace — the ledger, the
audit report, the process log — rather than taken from an agent's summary. That is
the point: a report a client can check is a report quoting its own evidence trail.

Structure follows what a reader needs, in order:

1. what was authorised (programme, brief hash, attestation, rate limits);
2. what was covered (matrix totals, per-class status, explicitly what was not);
3. what was found (findings with resolving evidence, severity, confidence);
4. whether the claims hold (the auditor's verdict, included even when it vetoes);
5. how it was done (tools exercised, requests made, gaps and refusals).

A campaign with pending cells produces a report that says so in the executive
summary. "Assessment complete" is not a phrase this module can emit while cells
remain open.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..campaign.workspace import Workspace
from ..coverage import classes as class_catalogue
from ..coverage.ledger import Ledger
from .submission import SEVERITY_WORDS, fingerprint, render_submission

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass(slots=True)
class CampaignReport:
    campaign_id: str
    markdown: str
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"campaign_id": self.campaign_id, "payload": self.payload}


def build_campaign_report(
    workspace: Workspace,
    campaign_id: str,
    *,
    program: Any = None,
    ledger: Ledger | None = None,
    findings: list[Any] | None = None,
    audit: dict[str, Any] | None = None,
    threat_model: dict[str, Any] | None = None,
    generated_at: float | None = None,
) -> CampaignReport:
    generated_at = generated_at or time.time()
    if threat_model is None and workspace.exists("raw/threat-model.json"):
        threat_model = workspace.read_json("raw/threat-model.json")
    known_vulns = (threat_model or {}).get("cve_matches") or []
    ledger = ledger or Ledger(workspace, campaign_id)
    findings = findings or []
    coverage = ledger.coverage()
    deterministic = ledger.coverage(deterministic_only=True)
    cells = ledger.matrix()
    assets = ledger.assets()
    endpoints = ledger.endpoints()

    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        severity = str(getattr(getattr(finding, "severity", ""), "value", "info"))
        counts[severity if severity in counts else "info"] += 1

    per_class = _class_rollup(cells)
    pending = [cell for cell in cells if cell.status == "pending"]
    blocked = [cell for cell in cells if cell.status == "blocked"]
    out_of_scope = _refusals(workspace)
    tools = _tools_used(workspace)
    requests = _request_count(workspace)

    verdict = "complete" if not pending else "incomplete"
    lines: list[str] = []
    add = lines.append

    add(f"# Campaign report — {campaign_id}")
    add("")
    add(f"**Generated:** {_stamp(generated_at)}  ")
    if program is not None:
        add(f"**Programme:** {getattr(program, 'platform', '')}:{getattr(program, 'handle', '')}  ")
        add(f"**Brief hash:** `{str(getattr(program, 'brief_sha256', ''))[:32]}`  ")
        attestation = getattr(program, "attestation", None)
        if attestation is not None:
            add(
                f"**Attested by:** {getattr(attestation, 'operator', '') or 'not recorded'}"
                f" (expires {getattr(attestation, 'expires_at', '') or 'no expiry'})  "
            )
        limits = getattr(program, "rate_limits", None)
        if limits is not None:
            add(f"**Rate limits:** {limits.describe()}  ")
    add("")

    add("## Executive summary")
    add("")
    add(
        f"{len(findings)} finding(s): "
        + ", ".join(f"{counts[name]} {name}" for name in SEVERITY_ORDER if counts[name])
        if findings
        else "No findings were recorded."
    )
    add("")
    add(
        f"Coverage: **{coverage.get('terminal', 0)}/{coverage.get('cells', 0)}** cells "
        f"terminal, **{coverage.get('pending', 0)}** pending "
        f"({deterministic.get('terminal', 0)}/{deterministic.get('cells', 0)} deterministic "
        f"cells closed)."
    )
    add("")
    if verdict == "incomplete":
        add(
            "> This assessment is **not complete**: cells remain untested. Absence of a "
            "finding for those areas means nothing."
        )
    else:
        add("> Every applicable coverage cell reached a terminal status.")
    add("")
    if audit is not None:
        add(f"**Audit:** {audit.get('summary', audit.get('verdict', 'not run'))}")
        add("")

    add("## Scope and attack surface")
    add("")
    add(f"- Assets recorded: {len(assets)} (in scope: "
        f"{sum(1 for a in assets if a.get('scope_status') == 'in_scope')})")
    add(f"- Endpoints catalogued: {len(endpoints)}")
    add(f"- Requests made: {requests}")
    if tools:
        add(f"- Tools exercised: {', '.join(tools)}")
    add("")

    add("## Coverage by class")
    add("")
    add("| class | cells | terminal | confirmed | pending |")
    add("|---|---:|---:|---:|---:|")
    for class_id in sorted(per_class):
        row = per_class[class_id]
        add(
            f"| {class_id} | {row['cells']} | {row['terminal']} | {row['confirmed']} | "
            f"{row['pending']} |"
        )
    add("")

    add("## Findings")
    add("")
    if not findings:
        add("_No findings recorded._")
        add("")
    for finding in _sorted_findings(findings):
        severity = str(getattr(getattr(finding, "severity", ""), "value", "info"))
        title = str(getattr(finding, "title", ""))
        add(f"### [{SEVERITY_WORDS.get(severity, severity.upper())}] {title}")
        add("")
        add(f"- ID: `{getattr(finding, 'id', '')}`")
        add(f"- Target: `{getattr(finding, 'target', '') or 'not recorded'}`")
        confidence = str(getattr(getattr(finding, "confidence", ""), "value", ""))
        add(f"- Confidence: {confidence or 'not recorded'}")
        add(f"- Fingerprint: `{fingerprint(finding)}`")
        evidence = list(getattr(finding, "evidence", None) or [])
        add(f"- Evidence: {', '.join(f'`{e.ref}`' for e in evidence) or 'none'}")
        add("")
        description = str(getattr(finding, "description", "") or "").strip()
        if description:
            add(description)
            add("")
        impact = str(getattr(finding, "impact", "") or "").strip()
        if impact:
            add(f"**Impact** _(assessment, not observation)_: {impact}")
            add("")

    add("## Coverage gaps")
    add("")
    if pending:
        add(f"{len(pending)} cell(s) were never tested:")
        add("")
        for cell in pending[:50]:
            add(f"- `{cell.method} {cell.path_shape}` — {cell.vuln_class} (pending)")
        if len(pending) > 50:
            add(f"- … and {len(pending) - 50} more")
        add("")
    else:
        add("No pending cells at report time.")
        add("")
    if blocked:
        add(f"{len(blocked)} cell(s) could not be tested:")
        add("")
        for cell in blocked[:25]:
            add(f"- `{cell.method} {cell.path_shape}` — {cell.vuln_class}: {cell.reason}")
        add("")
    if out_of_scope:
        add(f"{len(out_of_scope)} discovery(ies) were refused as out of scope (not contacted):")
        add("")
        for item in out_of_scope[:15]:
            add(f"- `{item.get('value')}` — {item.get('reason')}")
        add("")

    if known_vulns:
        add("## Known vulnerabilities (version-inferred)")
        add("")
        add(
            "These are **hypotheses from version matching**, not confirmed findings: "
            "the version falls inside a published affected range, and reachability "
            "has not been proven. Treat them as leads with a named CVE."
        )
        add("")
        add("| CVE | product | version | severity | KEV | EPSS |")
        add("|---|---|---|---|---|---:|")
        for item in known_vulns[:50]:
            add(
                f"| {item.get('cve_id')} | {item.get('product')} | {item.get('version')} | "
                f"{item.get('severity')} | {'yes' if item.get('kev') else 'no'} | "
                f"{item.get('epss', 0)} |"
            )
        add("")

    if audit is not None:
        add("## Audit")
        add("")
        add(f"**Verdict:** {audit.get('verdict', 'unknown')} — {audit.get('summary', '')}")
        add("")
        violations = audit.get("violations") or []
        if violations:
            add("| check | verdict | detail |")
            add("|---|---|---|")
            for violation in violations[:25]:
                detail = str(violation.get("detail", "")).replace("|", "\\|")
                add(f"| {violation.get('check')} | {violation.get('verdict')} | {detail} |")
            add("")

    add("---")
    add("")
    add(
        "_Generated by Vayavya from the campaign workspace: ledger, request log, "
        "process log and audit. Every claim above is traceable to an artifact._"
    )

    payload = {
        "campaign_id": campaign_id,
        "generated_at": generated_at,
        "verdict": verdict,
        "programme": {
            "platform": getattr(program, "platform", ""),
            "handle": getattr(program, "handle", ""),
            "brief_sha256": getattr(program, "brief_sha256", ""),
        }
        if program is not None
        else {},
        "summary": {
            "findings": len(findings),
            "by_severity": counts,
            "coverage": coverage,
            "deterministic_coverage": deterministic,
            "requests": requests,
            "tools": tools,
        },
        "coverage_by_class": per_class,
        "findings": [
            {
                "id": getattr(finding, "id", ""),
                "title": getattr(finding, "title", ""),
                "severity": getattr(getattr(finding, "severity", ""), "value", ""),
                "confidence": getattr(getattr(finding, "confidence", ""), "value", ""),
                "target": getattr(finding, "target", ""),
                "fingerprint": fingerprint(finding),
            }
            for finding in _sorted_findings(findings)
        ],
        "gaps": {
            "pending": [
                {"endpoint": f"{cell.method} {cell.path_shape}", "class": cell.vuln_class}
                for cell in pending
            ],
            "blocked": [
                {"endpoint": f"{cell.method} {cell.path_shape}", "class": cell.vuln_class,
                 "reason": cell.reason}
                for cell in blocked
            ],
            "out_of_scope": out_of_scope,
        },
        "known_vulnerabilities": known_vulns,
        "audit": audit or {},
    }
    return CampaignReport(campaign_id=campaign_id, markdown="\n".join(lines) + "\n", payload=payload)


def write_campaign_report(report: CampaignReport, workspace: Workspace) -> dict[str, str]:
    markdown_path = workspace.path("reports", f"campaign-{report.campaign_id}.md")
    json_path = workspace.path("reports", f"campaign-{report.campaign_id}.json")
    markdown_path.parent.mkdir(parents=True, exist_ok=True)
    markdown_path.write_text(report.markdown, encoding="utf-8")
    json_path.write_text(json.dumps(report.payload, indent=2, default=str), encoding="utf-8")
    return {"markdown": str(markdown_path), "json": str(json_path)}


def submission_documents(findings: list[Any], **kwargs: Any) -> list[dict[str, str]]:
    """Per-finding submission documents, ready to review before sending."""
    documents = []
    for finding in _sorted_findings(findings):
        text = render_submission(finding, **kwargs)
        documents.append(
            {
                "id": getattr(finding, "id", ""),
                "title": getattr(finding, "title", ""),
                "markdown": text,
            }
        )
    return documents


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _class_rollup(cells: list[Any]) -> dict[str, dict[str, int]]:
    rollup: dict[str, dict[str, int]] = {}
    for cell in cells:
        row = rollup.setdefault(
            cell.vuln_class, {"cells": 0, "terminal": 0, "confirmed": 0, "pending": 0}
        )
        row["cells"] += 1
        if cell.status != "pending":
            row["terminal"] += 1
        if cell.status == "confirmed":
            row["confirmed"] += 1
        if cell.status == "pending":
            row["pending"] += 1
    return rollup


def _sorted_findings(findings: list[Any]) -> list[Any]:
    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    return sorted(
        findings,
        key=lambda finding: rank.get(
            str(getattr(getattr(finding, "severity", ""), "value", "info")), 99
        ),
    )


def _refusals(workspace: Workspace) -> list[dict[str, Any]]:
    if not workspace.exists("raw/out-of-scope.jsonl"):
        return []
    return workspace.read_jsonl("raw/out-of-scope.jsonl")


def _tools_used(workspace: Workspace) -> list[str]:
    names: list[str] = []
    if workspace.exists("logs/proc.jsonl"):
        for row in workspace.read_jsonl("logs/proc.jsonl"):
            name = str(row.get("binary", ""))
            if name and name not in names:
                names.append(name)
    return names


def _request_count(workspace: Workspace) -> int:
    if not workspace.exists("raw/http.jsonl"):
        return 0
    return sum(1 for line in workspace.read_text("raw/http.jsonl").splitlines() if line.strip())


def _stamp(ts: float) -> str:
    return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(ts))


def catalogue_size() -> int:
    return len(class_catalogue.CLASSES)


def report_path(workspace: Workspace, campaign_id: str) -> Path:
    return workspace.path("reports", f"campaign-{campaign_id}.md")
