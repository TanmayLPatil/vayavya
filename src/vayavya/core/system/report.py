"""Report generation: turn the findings record into a client deliverable.

This is the artefact the whole system exists to produce. Three principles shape
it, each drawn from how security reports actually fail:

1. **Facts and judgement are visually separated.** A report that mixes "port 443
   accepted TLS 1.0" with "this would let an attacker decrypt traffic" as if both
   were observed facts is unusable — the reader cannot tell what was measured
   from what was inferred. Every finding carries an explicit evidence section and
   an explicitly-labelled impact section.

2. **Coverage gaps are part of the report, not an omission.** What was *not*
   tested bounds the confidence of everything else. A report that lists only
   findings implies completeness it does not have.

3. **The methodology is stated.** Which scope, which tools, which persona, when,
   and whether the audit chain verified. Without it the report is an assertion;
   with it, it is evidence.

Output is Markdown (reviewable, diffable, convertible) and JSON (machine-readable
for ingestion elsewhere). Not PDF: generating PDFs requires a rendering stack, and
the Markdown converts cleanly with tools the client already has.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .models import (
    Campaign,
    Finding,
    Severity,
    severity_counts,
)

SEVERITY_ORDER: list[Severity] = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]

SEVERITY_WEIGHT = {
    Severity.CRITICAL: "Critical",
    Severity.HIGH: "High",
    Severity.MEDIUM: "Medium",
    Severity.LOW: "Low",
    Severity.INFO: "Informational",
}


@dataclass(slots=True)
class ReportContext:
    """Engagement metadata that goes in the methodology section.

    Everything here is a fact about the run, not about the target. Collecting it
    into one object keeps the generator honest: if a value is missing, the report
    says "not recorded" rather than inventing a plausible one.
    """

    campaign: Campaign
    generated_at: float = field(default_factory=time.time)
    persona: str = ""
    provider: str = ""
    model: str = ""
    scope_summary: str = ""
    tools_used: list[str] = field(default_factory=list)
    audit_log: str = ""
    audit_verified: bool | None = None
    audit_records: int = 0
    total_tool_calls: int = 0
    denied_tool_calls: int = 0
    coverage_gaps: list[str] = field(default_factory=list)
    operator: str = ""
    report_title: str = ""

    #: Tools the engagement actually invoked, per the audit log.
    tools_available: list[str] = field(default_factory=list)

    #: Tools that were attempted but refused by policy — not exercised.
    tools_denied: list[str] = field(default_factory=list)

    #: Tools whose attempt produced no result and no denial — a crash or timeout.
    tools_incomplete: list[str] = field(default_factory=list)

    # -- construction ------------------------------------------------------ #

    @classmethod
    def from_run(
        cls,
        *,
        campaign: Campaign,
        agent: Any = None,
        audit_logs: list[Any] | None = None,
        total_tool_calls: int = 0,
        denied_tool_calls: int = 0,
        coverage_gaps: list[str] | None = None,
        evidence: Any = None,
        report_title: str = "",
    ) -> ReportContext:
        """Build a context from a completed run rather than by hand.

        Every call site used to assemble this object manually, which meant the
        methodology section routinely said "not recorded" for provider, model
        and tools even though the run knew all three. A report whose methodology
        is blank looks unaudited, so the values are resolved here from the agent
        that actually performed the work.

        `agent` is typed loosely to avoid importing the assembly layer into the
        system tier; only `provider`, `tools` and `persona` are read.
        """
        logs = [Path(p) for p in (audit_logs or [])]
        logs = [p for p in logs if p.exists()]

        audit_log = ""
        audit_verified: bool | None = None
        audit_records = 0
        if logs:
            from ..security.audit import verify_chain

            audit_log = str(logs[-1])
            verification = verify_chain(logs[-1])
            audit_verified = verification.ok
            audit_records = verification.records_checked

        persona = campaign.persona
        provider = ""
        model = ""
        tools_available: list[str] = []

        if agent is not None:
            provider = getattr(getattr(agent, "provider", None), "name", "") or ""
            model = getattr(getattr(agent, "provider", None), "default_model", "") or ""
            if getattr(agent, "persona", None) is not None:
                persona = agent.persona.id or persona
            tools = getattr(agent, "tools", None)
            if tools is not None:
                try:
                    tools_available = list(tools.names())
                except Exception:  # noqa: BLE001
                    tools_available = []

        # What was actually invoked, read back from the audit log.
        #
        # The list of *available* tools is not the list of *exercised* tools.
        # Reporting all 34 because they were loaded makes the methodology claim
        # work that never happened, which is exactly the kind of quiet
        # inaccuracy a client deliverable must not contain.
        #
        # A denied call is tracked separately from an executed one: an attempt
        # the policy refused did not exercise the tool, and conflating them would
        # overstate coverage in the very section that describes it.
        exercised: list[str] = []
        denied: list[str] = []
        attempted: list[str] = []
        if logs:
            for path in logs:
                for record in _iter_audit_records(path):
                    kind = record.get("kind")
                    data = record.get("data") or {}
                    tool = str(data.get("tool") or "")
                    if not tool:
                        continue
                    if kind == "tool_result" and tool not in exercised:
                        exercised.append(tool)
                    elif kind == "tool_call" and tool not in attempted:
                        attempted.append(tool)
                    elif kind == "policy_decision" and data.get("decision") == "deny":
                        if tool not in denied:
                            denied.append(tool)

        # A tool that both ran and was denied elsewhere counts as exercised.
        denied = [t for t in denied if t not in exercised]

        # An attempt with neither a result nor a denial means execution started
        # and produced nothing — a crash, a timeout, or a process kill. It is a
        # coverage gap and must be visible: silently dropping it would let a
        # report imply the tool worked.
        incomplete = [
            t for t in attempted if t not in exercised and t not in denied
        ]

        return cls(
            campaign=campaign,
            persona=persona,
            provider=provider,
            model=model,
            scope_summary=campaign.scope_summary,
            tools_used=exercised,
            tools_available=[t for t in tools_available if t not in exercised],
            tools_denied=denied,
            tools_incomplete=incomplete,
            audit_log=audit_log,
            audit_verified=audit_verified,
            audit_records=audit_records,
            total_tool_calls=total_tool_calls,
            denied_tool_calls=denied_tool_calls,
            coverage_gaps=coverage_gaps or [],
            operator=campaign.operator,
            report_title=report_title,
            evidence=evidence,
        )

    #: Resolved evidence, joined from the audit log. When present the report gains
    #: an appendix a reader can verify; when absent the report says so.
    evidence: Any = None


# --------------------------------------------------------------------------- #
# Markdown
# --------------------------------------------------------------------------- #


def _stamp(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _iter_audit_records(path: Any):
    """Yield parsed audit records, skipping anything unreadable.

    A malformed line in an audit log must not prevent a report being generated:
    the chain verification already reports tampering, and losing the whole
    report because of one bad byte would be worse than losing one record.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            yield record


def _by_severity(findings: list[Finding]) -> dict[Severity, list[Finding]]:
    grouped: dict[Severity, list[Finding]] = {s: [] for s in SEVERITY_ORDER}
    for finding in findings:
        grouped[finding.severity].append(finding)
    return grouped


def render_markdown(
    findings: list[Finding], context: ReportContext
) -> str:
    """Render a complete engagement report as Markdown."""
    campaign = context.campaign
    counts = severity_counts(findings)
    title = context.report_title or f"Security Assessment — {campaign.name}"

    lines: list[str] = []
    add = lines.append

    # -- header --------------------------------------------------------- #
    add(f"# {title}")
    add("")
    if campaign.client:
        add(f"**Client:** {campaign.client}  ")
    if context.operator or campaign.operator:
        add(f"**Operator:** {context.operator or campaign.operator}  ")
    add(f"**Engagement:** {campaign.engagement or 'not recorded'}  ")
    add(f"**Report generated:** {_stamp(context.generated_at)}  ")
    add("")

    # -- executive summary ---------------------------------------------- #
    add("## Executive summary")
    add("")
    total = len(findings)
    if total == 0:
        add(
            "No findings were recorded during this engagement. This means the "
            "authorised scope was assessed and nothing reportable was observed — "
            "it does not mean the environment is free of issues. See coverage "
            "gaps below for what was not tested."
        )
    else:
        high_water = max(
            (f.severity for f in findings), key=lambda s: s.rank, default=Severity.INFO
        )
        add(
            f"{total} finding{'s were' if total != 1 else ' was'} recorded. "
            f"The highest severity observed was **{SEVERITY_WEIGHT[high_water]}**."
        )
        add("")
        add("| Severity | Count |")
        add("|---|---:|")
        for severity in SEVERITY_ORDER:
            add(f"| {SEVERITY_WEIGHT[severity]} | {counts[severity.value]} |")
        add(f"| **Total** | **{total}** |")
    add("")

    # -- methodology ---------------------------------------------------- #
    add("## Methodology")
    add("")
    add("What was done, with what, and under what authority.")
    add("")
    add("| | |")
    add("|---|---|")
    add(f"| Objective | {campaign.objective or 'not recorded'} |")
    add(f"| Persona | {context.persona or campaign.persona or 'not recorded'} |")
    add(f"| Provider / model | {context.provider or 'not recorded'}"
        + (f" · {context.model}" if context.model else "") + " |")
    scope_text = context.scope_summary or campaign.scope_summary or "not recorded"
    add(f"| Authorised scope | {scope_text} |")
    executed = ", ".join(context.tools_used) or "not recorded"
    add(f"| Tools exercised | {executed} |")
    if context.tools_denied:
        # A refused attempt is a coverage fact: the technique was not tried,
        # because the engagement would not permit it.
        add(f"| Tools refused by policy | {', '.join(context.tools_denied)} |")
    if context.tools_incomplete:
        add(
            f"| Tools attempted without result | "
            f"{', '.join(context.tools_incomplete)} — crashed or timed out |"
        )
    if context.tools_available:
        # Naming the untouched tools matters for a reader judging coverage: a
        # capability that was loaded but never used is not evidence of testing.
        add(
            f"| Tools available but unused | "
            f"{len(context.tools_available)} "
            f"({', '.join(context.tools_available[:10])}"
            f"{'…' if len(context.tools_available) > 10 else ''}) |"
        )
    add(f"| Tool calls executed | {context.total_tool_calls} |")
    add(f"| Actions refused by policy | {context.denied_tool_calls} |")
    add("")

    if context.audit_log:
        if context.audit_verified is True:
            verdict = f"verified intact ({context.audit_records} records)"
        elif context.audit_verified is False:
            verdict = "**FAILED VERIFICATION — this report's evidence cannot be trusted**"
        else:
            verdict = "not verified"
        add(f"**Audit trail:** `{context.audit_log}` — {verdict}")
        add("")
        if context.audit_verified:
            add(
                "The audit log is hash-chained: each record commits to its "
                "predecessor, so any edit, deletion, or reordering of the record "
                "is detectable. Verification above confirms the chain is intact."
            )
            add("")

    # Evidence status belongs in the methodology, not only the appendix: a reader
    # deciding whether to act on the report needs to know before they reach page
    # ten whether the claims are verifiable.
    bundle = context.evidence
    if bundle is not None:
        add(f"**Evidence:** {bundle.headline()}")
        add("")

    # -- findings ------------------------------------------------------- #
    add("## Findings")
    add("")
    if not findings:
        add("_No findings recorded._")
        add("")
    else:
        grouped = _by_severity(findings)
        # Number continuously across the whole report: a reader who says
        # "finding 3" must be able to find exactly one finding 3.
        counter = 0
        for severity in SEVERITY_ORDER:
            group = grouped[severity]
            if not group:
                continue
            add(f"### {SEVERITY_WEIGHT[severity]} ({len(group)})")
            add("")
            for finding in group:
                counter += 1
                lines.extend(_render_finding(finding, severity, counter))
            add("")

    # -- coverage gaps -------------------------------------------------- #
    add("## Coverage gaps and limitations")
    add("")
    add(
        "The findings above are bounded by what follows. Anything listed here "
        "was not assessed, so absence of a finding for it means nothing."
    )
    add("")
    if context.coverage_gaps:
        for gap in context.coverage_gaps:
            add(f"- {gap}")
    else:
        add(
            "- No coverage gaps were recorded by the operator. This is unusual; "
            "confirm that the assessment was complete before relying on it."
        )
    if context.denied_tool_calls:
        add(
            f"- {context.denied_tool_calls} action(s) were refused by the policy "
            "engine or the scope boundary during this engagement. Each refusal "
            "represents a technique that was NOT attempted, and is recorded in "
            "the audit log."
        )
    add("")

    # -- appendix ------------------------------------------------------- #
    add("## Appendix: findings index")
    add("")
    add("| ID | Severity | Confidence | Status | Title |")
    add("|---|---|---|---|---|")
    for finding in findings:
        add(
            f"| `{finding.id}` | {SEVERITY_WEIGHT[finding.severity]} | "
            f"{finding.confidence.value} | {finding.status.value} | "
            f"{_escape_pipes(finding.title)} |"
        )
    add("")
    add("---")
    add("")
    add(
        f"_Generated by Vayavya. Campaign `{campaign.id}`, "
        f"{_stamp(context.generated_at)}._"
    )
    add("")

    # -- evidence appendix ---------------------------------------------- #
    if bundle is not None:
        from .evidence import render_appendix

        add("")
        add(render_appendix(bundle))

    return "\n".join(lines)


def _render_finding(
    finding: Finding, severity: Severity, index: int
) -> list[str]:
    """Render one finding with observation and inference kept apart."""
    lines: list[str] = []
    add = lines.append

    add(f"#### {index}. {finding.title}")
    add("")
    add("| | |")
    add("|---|---|")
    add(f"| ID | `{finding.id}` |")
    add(f"| Severity | {SEVERITY_WEIGHT[severity]} |")
    add(f"| Confidence | {finding.confidence.value} |")
    add(f"| Status | {finding.status.value} |")
    if finding.target:
        add(f"| Target | `{finding.target}` |")
    if finding.cwe:
        add(f"| CWE | {finding.cwe} |")
    if finding.cve:
        add(f"| CVE | {finding.cve} |")
    if finding.created_by:
        add(f"| Recorded by | {finding.created_by} |")
    add("")

    # Observation
    add("**Observed**")
    add("")
    if finding.description:
        for paragraph in finding.description.split("\n\n"):
            add(paragraph.strip())
            add("")
    else:
        add("_No description recorded._")
        add("")

    # Evidence
    if finding.evidence:
        add("**Evidence**")
        add("")
        for evidence in finding.evidence:
            digest = f" `sha256:{evidence.sha256[:16]}`" if evidence.sha256 else ""
            summary = f" — {evidence.summary}" if evidence.summary else ""
            add(f"- `{evidence.ref}` ({evidence.kind}){summary}{digest}")
        add("")

    # Impact — explicitly labelled as interpretation
    if finding.impact:
        add("**Impact** _(assessment, not observation)_")
        add("")
        add(finding.impact.strip())
        add("")

    # Remediation
    if finding.remediation:
        add("**Remediation**")
        add("")
        add(finding.remediation.strip())
        add("")

    if finding.references:
        add("**References**")
        add("")
        for reference in finding.references:
            add(f"- {reference}")
        add("")

    return lines


def _escape_pipes(value: str) -> str:
    return value.replace("|", "\\|")


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #


def render_json(findings: list[Finding], context: ReportContext) -> str:
    """Machine-readable report, for ingestion by other tools."""
    payload = {
        "report": {
            "title": context.report_title or f"Security Assessment — {context.campaign.name}",
            "generated_at": context.generated_at,
            "generated_at_iso": _stamp(context.generated_at),
            "generator": "vayavya 0.1",
        },
        "campaign": context.campaign.to_dict(),
        "methodology": {
            "persona": context.persona or context.campaign.persona,
            "provider": context.provider,
            "model": context.model,
            "scope": context.scope_summary or context.campaign.scope_summary,
            "tools_used": context.tools_used,
            "total_tool_calls": context.total_tool_calls,
            "denied_tool_calls": context.denied_tool_calls,
        },
        "audit": {
            "log": context.audit_log,
            "verified": context.audit_verified,
            "records": context.audit_records,
        },
        "summary": {
            "total": len(findings),
            "by_severity": severity_counts(findings),
            "by_status": _status_counts(findings),
        },
        "findings": [f.to_dict() for f in findings],
        "coverage_gaps": context.coverage_gaps,
    }
    if context.evidence is not None:
        from .evidence import bundle_to_dict

        payload["evidence"] = bundle_to_dict(context.evidence)
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _status_counts(findings: Iterable[Finding]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for finding in findings:
        key = finding.status.value
        counts[key] = counts.get(key, 0) + 1
    return counts


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class WrittenReport:
    markdown: Path
    json_path: Path | None = None

    def describe(self) -> str:
        parts = [str(self.markdown)]
        if self.json_path:
            parts.append(str(self.json_path))
        return ", ".join(parts)


def write_report(
    findings: list[Finding],
    context: ReportContext,
    out_dir: str | Path,
    *,
    name: str | None = None,
    include_json: bool = True,
) -> WrittenReport:
    """Write the report to disk. Returns the paths written."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    stem = name or _default_name(context.campaign)
    markdown_path = out / f"{stem}.md"
    markdown_path.write_text(
        render_markdown(findings, context), encoding="utf-8"
    )

    json_path = None
    if include_json:
        json_path = out / f"{stem}.json"
        json_path.write_text(render_json(findings, context), encoding="utf-8")

    return WrittenReport(markdown=markdown_path, json_path=json_path)


def _default_name(campaign: Campaign) -> str:
    slug = "".join(
        char if char.isalnum() or char in "-_" else "-"
        for char in campaign.name.lower()
    )
    slug = "-".join(part for part in slug.split("-") if part) or "report"
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return f"{slug}-{stamp}"
