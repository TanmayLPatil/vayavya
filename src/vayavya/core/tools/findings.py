"""Finding tool: the bridge from the kernel to the System tier.

This is how a finding gets recorded. It is a *tool*, which matters:

- It goes through the same policy gate as everything else, so recording a
  finding is scoped, audited, and attributable like any other action.
- The model supplies structured fields rather than free prose, so the findings
  table contains observations instead of a summary of what the model said.
- It declares no targets: writing to our own database is not a target action.

The `risk` is PASSIVE because it touches nothing external. That is the correct
classification, and it means an agent can always record what it learned even when
its scope forbids further probing.
"""

from __future__ import annotations

from typing import Any

from .base import Tool, ToolContext
from ..kernel.types import Risk, Target, ToolResult

# Severity and confidence vocabularies, validated at the tool boundary so a model
# cannot invent a severity level the store would reject later with a worse error.
SEVERITIES = ["info", "low", "medium", "high", "critical"]
CONFIDENCES = ["low", "medium", "high", "confirmed"]


class RecordFindingTool(Tool):
    name = "record_finding"
    description = (
        "Record a security finding with structured fields. Use this the moment "
        "you have an observation worth reporting, rather than saving findings "
        "for a final summary — findings recorded as you go carry evidence and "
        "survive an interrupted run.\n\n"
        "Guidance:\n"
        "- `title` is a short factual statement ('TLS 1.0 accepted on port 443'), "
        "not a category ('weak crypto').\n"
        "- `severity` reflects impact if exploited: info, low, medium, high, critical.\n"
        "- `confidence` reflects how well your evidence supports it: low, medium, "
        "high, confirmed. A critical issue with low confidence is legitimate — say so.\n"
        "- `description` must contain what you actually observed, not what it might "
        "imply. Put interpretation in `impact`.\n"
        "- `target` is the specific host, URL, or path concerned.\n"
        "- Do not record a finding you have not observed."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "title": {
                "type": "string",
                "description": "Short factual statement of what was observed",
            },
            "severity": {
                "type": "string",
                "description": "Impact if exploited",
                "enum": SEVERITIES,
                "default": "info",
            },
            "confidence": {
                "type": "string",
                "description": "How strongly the evidence supports the finding",
                "enum": CONFIDENCES,
                "default": "medium",
            },
            "target": {
                "type": "string",
                "description": "Host, URL, or path concerned",
                "default": "",
            },
            "description": {
                "type": "string",
                "description": "What was directly observed, with specifics",
                "default": "",
            },
            "impact": {
                "type": "string",
                "description": "What an attacker could do with it (clearly interpretation)",
                "default": "",
            },
            "remediation": {
                "type": "string",
                "description": "Concrete fix",
                "default": "",
            },
            "cwe": {"type": "string", "description": "CWE id if applicable", "default": ""},
            "cve": {"type": "string", "description": "CVE id if applicable", "default": ""},
            "references": {
                "type": "array",
                "description": "Supporting URLs",
                "items": {"type": "string"},
            },
            "tags": {
                "type": "array",
                "description": "Free-form tags for grouping",
                "items": {"type": "string"},
            },
            "evidence_ref": {
                "type": "string",
                "description": "Reference to the observation backing this (a tool call id, URL, or path)",
                "default": "",
            },
            "evidence_summary": {
                "type": "string",
                "description": "One-line description of the evidence",
                "default": "",
            },
        },
        "required": ["title"],
    }
    risk = Risk.PASSIVE

    def __init__(self, store: Any, campaign_id: str | None = None) -> None:
        self.store = store
        self.campaign_id = campaign_id

    def targets(self, args: dict[str, Any]) -> list[Target]:
        # Recording to our own store touches no external target.
        return []

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        from ..system.models import Evidence, Finding

        campaign_id = self.campaign_id
        if campaign_id is None:
            return ToolResult.error(
                "no campaign is attached to this session; cannot record findings"
            )

        severity = str(args.get("severity", "info")).strip().lower()
        confidence = str(args.get("confidence", "medium")).strip().lower()
        if severity not in SEVERITIES:
            return ToolResult.error(
                f"invalid severity {severity!r}; must be one of {', '.join(SEVERITIES)}"
            )
        if confidence not in CONFIDENCES:
            return ToolResult.error(
                f"invalid confidence {confidence!r}; must be one of "
                f"{', '.join(CONFIDENCES)}"
            )

        finding = Finding.create(
            campaign_id=campaign_id,
            title=args["title"],
            severity=severity,
            confidence=confidence,
            target=args.get("target", ""),
            description=args.get("description", ""),
            impact=args.get("impact", ""),
            remediation=args.get("remediation", ""),
            cwe=args.get("cwe", ""),
            cve=args.get("cve", ""),
            references=args.get("references") or [],
            tags=args.get("tags") or [],
            created_by=args.get("_persona", ""),
        )

        evidence_ref = str(args.get("evidence_ref", "")).strip()
        if evidence_ref:
            finding.evidence.append(
                Evidence.create(
                    kind="tool_result",
                    ref=evidence_ref,
                    summary=args.get("evidence_summary") or finding.title,
                )
            )

        try:
            stored = self.store.add_finding(finding)
        except Exception as exc:  # noqa: BLE001
            return ToolResult.error(f"could not store finding: {exc}")

        return ToolResult.ok(
            f"Recorded finding {stored.id} "
            f"[{stored.severity.value}/{stored.confidence.value}]: {stored.title}",
            data={"finding_id": stored.id, "severity": stored.severity.value},
        )


class ListFindingsTool(Tool):
    name = "list_findings"
    description = (
        "List findings recorded so far in this engagement. Use this before "
        "recording a duplicate, and when summarising — it returns what is "
        "actually in the record rather than what you remember."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "severity": {
                "type": "string",
                "description": "Filter by severity",
                "enum": SEVERITIES,
            },
            "limit": {
                "type": "integer",
                "description": "Maximum findings to return",
                "default": 50,
            },
        },
    }
    risk = Risk.PASSIVE

    def __init__(self, store: Any, campaign_id: str | None = None) -> None:
        self.store = store
        self.campaign_id = campaign_id

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return []

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        findings = self.store.list_findings(
            campaign_id=self.campaign_id,
            severity=args.get("severity"),
            limit=min(int(args.get("limit", 50)), 200),
        )
        if not findings:
            return ToolResult.ok("No findings recorded yet.", data={"count": 0})

        lines = [f"[{len(findings)} findings]"]
        for finding in findings:
            lines.append(
                f"- {finding.id} [{finding.severity.value}/{finding.confidence.value}] "
                f"{finding.title}"
                + (f"  (target: {finding.target})" if finding.target else "")
            )
        return ToolResult.ok(
            "\n".join(lines), data={"count": len(findings)}
        )
