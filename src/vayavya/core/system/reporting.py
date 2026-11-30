"""Assembling a report: the one place that decides what goes in one.

The CLI could generate a report; the web API could not. A user working in the
browser console — the product surface — had to drop to the terminal to obtain the
deliverable, and there was no second implementation to notice the absence, because
the assembly logic lived inside the CLI command.

So assembly moves here, and both surfaces call it. Anything a report depends on is
decided once:

- which findings (scoped to the campaign, never a global list)
- which audit log (the campaign's own binding, with a stated caveat when absent)
- whether that chain verifies
- the counts a methodology section quotes
- whether each evidence citation resolves

Getting any of those wrong produces a document that looks authoritative and is
wrong, which is the failure mode this project spends most of its effort avoiding.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .evidence import build_bundle
from .models import Campaign, Finding
from .report import ReportContext, render_json, render_markdown
from .store import FindingsStore


@dataclass(slots=True)
class ReportBundle:
    """Everything needed to hand a report to a reader, in either form."""

    campaign: Campaign
    findings: list[Finding]
    context: ReportContext
    markdown: str
    json_payload: str
    #: Human-readable problems the reader should know before publishing.
    warnings: list[str] = field(default_factory=list)

    @property
    def audit_verified(self) -> bool | None:
        return self.context.audit_verified

    @property
    def evidence_verified(self) -> tuple[int, int]:
        bundle = self.context.evidence
        if bundle is None:
            return (0, 0)
        return (bundle.verified_items, bundle.total_items)


def _resolve_audit_log(
    campaign: Campaign, audit_dir: Path | None
) -> tuple[Path | None, list[str]]:
    """The log this campaign wrote, falling back to the newest with a warning.

    A campaign created before the binding existed has none, and a caller may have
    launched it with a different audit directory. Guessing is allowed — the
    alternative is no report at all — but the guess is reported, because a report
    citing another engagement's trail is worse than one that admits uncertainty.
    """
    warnings: list[str] = []

    if campaign.audit_log:
        bound = Path(campaign.audit_log)
        if bound.exists():
            return bound, warnings
        warnings.append(
            f"the campaign's bound audit log is missing ({bound}); falling back "
            f"to the most recent log found"
        )

    candidates: list[Path] = []
    for directory in filter(None, [audit_dir, Path.cwd() / "audit"]):
        if directory.exists():
            found = sorted(directory.glob("run-*.jsonl"))
            if found:
                candidates = found
                break

    if not candidates:
        warnings.append("no audit log was found; the report cannot verify its evidence")
        return None, warnings

    chosen = candidates[-1]
    warnings.append(
        f"the audit log could not be matched to this campaign by identifier; "
        f"{chosen.name} was used. Verify it belongs to this engagement before "
        f"relying on the evidence appendix."
    )
    return chosen, warnings


def _action_counts(log: Path | None) -> tuple[int, int]:
    """Executed and refused tool calls, read back from the audit trail."""
    from .report import _iter_audit_records

    if log is None:
        return (0, 0)

    executed = 0
    denied = 0
    for record in _iter_audit_records(log):
        kind = record.get("kind")
        if kind == "tool_result":
            executed += 1
        elif kind == "policy_decision" and (record.get("data") or {}).get(
            "decision"
        ) == "deny":
            denied += 1
    return (executed, denied)


def build_report(
    store: FindingsStore,
    campaign: Campaign,
    *,
    audit_dir: Path | None = None,
    coverage_gaps: list[str] | None = None,
    title: str = "",
    include_evidence: bool = True,
) -> ReportBundle:
    """Assemble the report for one campaign.

    Both the CLI and the HTTP API call this, so the document a client downloads
    from the browser is the same one the operator generates in a terminal.
    """
    findings = store.list_findings(campaign_id=campaign.id, limit=1000)
    warnings: list[str] = []

    log, log_warnings = _resolve_audit_log(campaign, audit_dir)
    warnings.extend(log_warnings)

    executed, denied = _action_counts(log)

    context = ReportContext.from_run(
        campaign=campaign,
        agent=None,
        audit_logs=[log] if log else [],
        total_tool_calls=executed,
        denied_tool_calls=denied,
        coverage_gaps=list(coverage_gaps or []),
        report_title=title,
    )
    context.scope_summary = context.scope_summary or campaign.scope_summary
    context.operator = context.operator or campaign.operator

    if include_evidence:
        bundle = build_bundle(findings, [log] if log else [])
        context.evidence = bundle
        verified, total = bundle.verified_items, bundle.total_items
        if total and verified < total:
            warnings.append(
                f"{total - verified} of {total} evidence item(s) did not verify; "
                f"check the appendix before publishing"
            )
        elif not total:
            warnings.append("no findings carry evidence; the report says so")

    return ReportBundle(
        campaign=campaign,
        findings=findings,
        context=context,
        markdown=render_markdown(findings, context),
        json_payload=render_json(findings, context),
        warnings=warnings,
    )


def build_report_for(
    store: FindingsStore,
    campaign_id: str,
    *,
    audit_dir: Path | None = None,
    coverage_gaps: list[str] | None = None,
    title: str = "",
    include_evidence: bool = True,
) -> ReportBundle | None:
    """Convenience wrapper that resolves the campaign by id, or None."""
    campaign = store.get_campaign(campaign_id)
    if campaign is None:
        return None
    return build_report(
        store,
        campaign,
        audit_dir=audit_dir,
        coverage_gaps=coverage_gaps,
        title=title,
        include_evidence=include_evidence,
    )


def report_filename(campaign: Campaign, *, suffix: str = "md") -> str:
    """A stable, filesystem-safe name derived from the campaign."""
    stamp = time.strftime("%Y-%m-%d-%H%M", time.localtime(campaign.created_at))
    slug = "".join(
        ch if ch.isalnum() or ch in "-_" else "-" for ch in campaign.name.lower()
    ).strip("-")[:60]
    return f"{slug or 'report'}-{stamp}.{suffix}"


def as_http_payload(bundle: ReportBundle) -> dict[str, Any]:
    """A JSON body for the API, with the derived facts a client would want."""
    verified, total = bundle.evidence_verified
    return {
        "campaign": bundle.campaign.to_dict(),
        "markdown": bundle.markdown,
        "json": bundle.json_payload,
        "findings": len(bundle.findings),
        "audit_verified": bundle.audit_verified,
        "evidence_verified": verified,
        "evidence_total": total,
        "warnings": bundle.warnings,
    }
