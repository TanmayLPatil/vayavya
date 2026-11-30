"""System tier data model: campaigns, findings, evidence.

This is the product surface. The Harness knows nothing about these types, and
that separation is deliberate: an engagement record outlives the model that
produced it, so it must not be shaped by any provider's vocabulary.

Design rule that matters most: **a finding is recorded explicitly, never inferred
from model prose.** The agent calls a tool with structured fields; the System tier
stores them. Parsing findings out of generated text would make the findings table
a summary of what the model *said* rather than what it *observed*, which is the
difference between evidence and marketing.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity.

    Ordered, because the UI sorts and filters on it and reports aggregate it.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)

    def __ge__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank > other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank < other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, Severity):
            return self.rank <= other.rank
        return NotImplemented


_SEVERITY_ORDER: list[Severity] = [
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
]


def severity_from_str(value: str) -> Severity:
    normalised = value.strip().lower()
    for severity in Severity:
        if severity.value == normalised:
            return severity
    raise ValueError(f"unknown severity: {value!r}")


class FindingStatus(str, Enum):
    OPEN = "open"
    TRIAGED = "triaged"
    CONFIRMED = "confirmed"
    REMEDIATED = "remediated"
    ACCEPTED_RISK = "accepted-risk"
    FALSE_POSITIVE = "false-positive"


class Confidence(str, Enum):
    """How strongly the evidence supports the finding.

    Separate from severity on purpose. A critical-severity issue observed once
    through an ambiguous signal is not the same as one reproduced five times, and
    conflating them is how reports lose credibility.
    """

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CONFIRMED = "confirmed"


@dataclass(slots=True)
class Evidence:
    """A pointer to something observed, with a hash so it can be verified.

    Evidence is a reference, not a copy: `ref` points at an audit-log call id, a
    file path, or a URL. `sha256` binds the content so a later reader can prove
    it has not been altered.
    """

    id: str
    kind: str                 # "tool_result" | "file" | "http" | "note"
    ref: str                  # call id, path, or URL
    summary: str = ""
    sha256: str = ""
    captured_at: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def create(
        cls,
        *,
        kind: str,
        ref: str,
        summary: str = "",
        content: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> Evidence:
        digest = hashlib.sha256(content.encode("utf-8", "replace")).hexdigest() if content else ""
        return cls(
            id=f"ev_{uuid.uuid4().hex[:12]}",
            kind=kind,
            ref=ref,
            summary=summary[:500],
            sha256=digest,
            metadata=metadata or {},
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "ref": self.ref,
            "summary": self.summary,
            "sha256": self.sha256,
            "captured_at": self.captured_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Evidence:
        return cls(
            id=raw["id"],
            kind=raw["kind"],
            ref=raw["ref"],
            summary=raw.get("summary", ""),
            sha256=raw.get("sha256", ""),
            captured_at=raw.get("captured_at", time.time()),
            metadata=raw.get("metadata") or {},
        )


@dataclass(slots=True)
class Finding:
    """One recorded observation worth reporting."""

    id: str
    campaign_id: str
    title: str
    severity: Severity = Severity.INFO
    status: FindingStatus = FindingStatus.OPEN
    confidence: Confidence = Confidence.MEDIUM

    target: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""

    cwe: str = ""
    cve: str = ""
    references: list[str] = field(default_factory=list)

    evidence: list[Evidence] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)

    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)
    created_by: str = ""      # persona id or "operator"

    @classmethod
    def create(
        cls,
        *,
        campaign_id: str,
        title: str,
        severity: Severity | str = Severity.INFO,
        target: str = "",
        description: str = "",
        impact: str = "",
        remediation: str = "",
        confidence: Confidence | str = Confidence.MEDIUM,
        cwe: str = "",
        cve: str = "",
        references: list[str] | None = None,
        tags: list[str] | None = None,
        created_by: str = "",
    ) -> Finding:
        if isinstance(severity, str):
            severity = severity_from_str(severity)
        if isinstance(confidence, str):
            confidence = Confidence(confidence.strip().lower())
        return cls(
            id=f"fnd_{uuid.uuid4().hex[:12]}",
            campaign_id=campaign_id,
            title=title.strip(),
            severity=severity,
            confidence=confidence,
            target=target.strip(),
            description=description.strip(),
            impact=impact.strip(),
            remediation=remediation.strip(),
            cwe=cwe.strip(),
            cve=cve.strip(),
            references=list(references or []),
            tags=list(tags or []),
            created_by=created_by,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "campaign_id": self.campaign_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "confidence": self.confidence.value,
            "target": self.target,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "cwe": self.cwe,
            "cve": self.cve,
            "references": self.references,
            "evidence": [e.to_dict() for e in self.evidence],
            "tags": self.tags,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "created_by": self.created_by,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Finding:
        return cls(
            id=raw["id"],
            campaign_id=raw["campaign_id"],
            title=raw["title"],
            severity=severity_from_str(raw.get("severity", "info")),
            status=FindingStatus(raw.get("status", "open")),
            confidence=Confidence(raw.get("confidence", "medium")),
            target=raw.get("target", ""),
            description=raw.get("description", ""),
            impact=raw.get("impact", ""),
            remediation=raw.get("remediation", ""),
            cwe=raw.get("cwe", ""),
            cve=raw.get("cve", ""),
            references=list(raw.get("references") or []),
            evidence=[Evidence.from_dict(e) for e in raw.get("evidence") or []],
            tags=list(raw.get("tags") or []),
            created_at=raw.get("created_at", time.time()),
            updated_at=raw.get("updated_at", time.time()),
            created_by=raw.get("created_by", ""),
        )


class CampaignStatus(str, Enum):
    PLANNED = "planned"
    ACTIVE = "active"
    PAUSED = "paused"
    COMPLETE = "complete"
    ABORTED = "aborted"


@dataclass(slots=True)
class Campaign:
    """An engagement: the container for findings and their evidence."""

    id: str
    name: str
    engagement: str = ""          # scope engagement id
    client: str = ""
    operator: str = ""
    status: CampaignStatus = CampaignStatus.ACTIVE
    objective: str = ""
    persona: str = ""
    scope_summary: str = ""
    #: Path to the audit log this campaign's runs wrote, relative to the audit
    #: directory when possible.
    #:
    #: Without this, report generation had to guess — and it guessed by taking the
    #: newest `run-*.jsonl` in the directory, which is whatever engagement ran most
    #: recently, not necessarily this one. A report for client A then cited client
    #: B's audit trail, and the evidence appendix verified against the wrong run.
    #: Cross-client leakage in a deliverable, from a plausible-looking line of code.
    audit_log: str = ""
    created_at: float = field(default_factory=time.time)
    updated_at: float = field(default_factory=time.time)

    @classmethod
    def create(
        cls,
        *,
        name: str,
        engagement: str = "",
        client: str = "",
        operator: str = "",
        objective: str = "",
        persona: str = "",
        scope_summary: str = "",
    ) -> Campaign:
        return cls(
            id=f"cmp_{uuid.uuid4().hex[:12]}",
            name=name.strip(),
            engagement=engagement,
            client=client,
            operator=operator,
            objective=objective,
            persona=persona,
            scope_summary=scope_summary,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "engagement": self.engagement,
            "client": self.client,
            "operator": self.operator,
            "status": self.status.value,
            "objective": self.objective,
            "persona": self.persona,
            "scope_summary": self.scope_summary,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Campaign:
        return cls(
            id=raw["id"],
            name=raw["name"],
            engagement=raw.get("engagement", ""),
            client=raw.get("client", ""),
            operator=raw.get("operator", ""),
            status=CampaignStatus(raw.get("status", "active")),
            objective=raw.get("objective", ""),
            persona=raw.get("persona", ""),
            scope_summary=raw.get("scope_summary", ""),
            audit_log=raw.get("audit_log", ""),
            created_at=raw.get("created_at", time.time()),
            updated_at=raw.get("updated_at", time.time()),
        )


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Aggregate by severity, always including every level (zero-filled).

    Zero-filled on purpose: a summary that omits absent severities makes the UI
    flicker and the report read as if the categories changed between runs.
    """
    counts = {s.value: 0 for s in Severity}
    for finding in findings:
        counts[finding.severity.value] += 1
    return counts
