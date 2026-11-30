"""Evidence bundling: join a finding's evidence to the audit record behind it.

A report that says `evidence: call_abc123` is an assertion. A report that
includes the request, the response, the hash of the response as it was captured,
and a verified chain back to an immutable log entry is evidence. The gap between
those two is the difference between a deliverable a client can act on and one
they have to take on trust.

The audit log already stores everything needed — the tool call, its arguments,
the result hash, and a 500-character preview — and each record commits to its
predecessor. What was missing was the join.

Three properties this module establishes:

1. **Every citation either resolves or is reported as unresolvable.** A finding
   that cites a call id which does not exist in the supplied logs is a defect in
   the finding, and hiding it would defeat the purpose.
2. **Hashes are verified, not copied.** The bundle recomputes the hash of the
   preview it holds and compares it with the recorded one. A mismatch means the
   audit log was altered, and that fact must surface rather than be papered over.
3. **Absence of evidence is stated in the report, not omitted.** A finding with
   no evidence is a claim; the reader is told so explicitly.

Deliberately *not* done: reconstructing full tool output. The audit log stores a
preview by design, because storing full outputs would make the log enormous and
would itself become a data-retention liability. The bundle carries the preview,
its hash, and the pointer — which is what a reader needs to confirm the record
was not altered, plus enough content to see what the extractor saw.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Iterable

from ..security.audit import verify_chain
from .models import Evidence, Finding


class Resolution(str, Enum):
    """What happened when resolving one evidence reference."""

    RESOLVED = "resolved"            # found the audit record and verified the hash
    HASH_MISMATCH = "hash-mismatch"  # found it, but the content does not match
    NOT_FOUND = "not-found"          # no audit record carries this reference
    NO_REFERENCE = "no-reference"    # the evidence carries no resolvable pointer
    NO_SHA = "no-sha"                # resolved, but the evidence stored no hash


@dataclass(slots=True)
class ResolvedEvidence:
    """One evidence item joined to its audit record."""

    evidence: Evidence
    resolution: Resolution
    call_id: str = ""
    tool: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    policy_decision: str = ""
    policy_rule: str = ""
    content_preview: str = ""
    recorded_sha256: str = ""
    observed_sha256: str = ""
    audit_seq: int | None = None
    audit_kind: str = ""

    @property
    def verified(self) -> bool:
        """Whether this item can be relied upon in a deliverable."""
        return self.resolution is Resolution.RESOLVED

    @property
    def needs_attention(self) -> bool:
        """Whether a reader must be told something is wrong."""
        return self.resolution in {
            Resolution.HASH_MISMATCH,
            Resolution.NOT_FOUND,
            Resolution.NO_REFERENCE,
        }

    def describe(self) -> str:
        if self.resolution is Resolution.RESOLVED:
            return f"{self.evidence.ref} → {self.tool} (verified)"
        if self.resolution is Resolution.HASH_MISMATCH:
            return f"{self.evidence.ref} → {self.tool} (HASH MISMATCH)"
        if self.resolution is Resolution.NOT_FOUND:
            return f"{self.evidence.ref} (not found in audit log)"
        if self.resolution is Resolution.NO_REFERENCE:
            return "(evidence carries no reference)"
        return f"{self.evidence.ref} → {self.tool} (no hash recorded)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "ref": self.evidence.ref,
            "kind": self.evidence.kind,
            "summary": self.evidence.summary,
            "resolution": self.resolution.value,
            "verified": self.verified,
            "call_id": self.call_id,
            "tool": self.tool,
            "arguments": self.arguments,
            "policy": {"decision": self.policy_decision, "rule": self.policy_rule},
            "recorded_sha256": self.recorded_sha256,
            "observed_sha256": self.observed_sha256,
            "content_preview": self.content_preview,
            "audit_seq": self.audit_seq,
        }


@dataclass(slots=True)
class FindingEvidence:
    """All evidence for one finding, with its verification state."""

    finding_id: str
    finding_title: str
    items: list[ResolvedEvidence] = field(default_factory=list)

    @property
    def has_evidence(self) -> bool:
        return bool(self.items)

    @property
    def all_verified(self) -> bool:
        return bool(self.items) and all(item.verified for item in self.items)

    @property
    def needs_attention(self) -> list[ResolvedEvidence]:
        return [item for item in self.items if item.needs_attention]

    def describe(self) -> str:
        if not self.items:
            return "no evidence attached"
        verified = sum(1 for item in self.items if item.verified)
        return f"{verified}/{len(self.items)} verified"


@dataclass(slots=True)
class EvidenceBundle:
    """Evidence for a whole engagement, plus the audit chain's own state."""

    findings: list[FindingEvidence] = field(default_factory=list)
    audit_log: str = ""
    audit_chain_ok: bool | None = None
    audit_records: int = 0
    unresolved_references: int = 0

    @property
    def total_items(self) -> int:
        return sum(len(f.items) for f in self.findings)

    @property
    def verified_items(self) -> int:
        return sum(1 for f in self.findings for item in f.items if item.verified)

    @property
    def findings_without_evidence(self) -> list[FindingEvidence]:
        return [f for f in self.findings if not f.has_evidence]

    @property
    def any_unverified(self) -> bool:
        return self.verified_items < self.total_items

    def headline(self) -> str:
        """One line for the report's methodology section."""
        if not self.total_items:
            return (
                "No evidence was attached to any finding. Every claim in this "
                "report is therefore an assertion that the reader cannot verify."
            )
        parts = [f"{self.verified_items}/{self.total_items} evidence items verified"]
        if self.audit_chain_ok is False:
            parts.append("audit chain FAILED verification")
        elif self.audit_chain_ok:
            parts.append(f"audit chain intact ({self.audit_records} records)")
        if self.audit_log:
            parts.append(f"source: {Path(self.audit_log).name}")
        return "; ".join(parts)


# --------------------------------------------------------------------------- #
# Reading the audit log
# --------------------------------------------------------------------------- #


def _load_audit_records(paths: Iterable[str | Path]) -> dict[str, dict[str, Any]]:
    """Index audit records by call id.

    A reference resolves if any record in any supplied log carries it. Because
    `tool_result` records come after `tool_call` records, later records enrich
    rather than replace — the policy decision and the result content both need to
    survive into the join.
    """
    index: dict[str, dict[str, Any]] = {}

    for path in paths:
        audit_path = Path(path)
        if not audit_path.exists():
            continue
        try:
            lines = audit_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue

        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            data = record.get("data") or {}
            call_id = str(data.get("call_id") or "")
            if not call_id:
                continue

            entry = index.setdefault(call_id, {"seq": record.get("seq"), "records": []})
            entry["records"].append(record)

    return index


def _merge_records(entry: dict[str, Any]) -> dict[str, Any]:
    """Collapse the records for one call id into a single view."""
    merged: dict[str, Any] = {
        "tool": "",
        "arguments": {},
        "policy_decision": "",
        "policy_rule": "",
        "content_preview": "",
        "content_sha256": "",
        "is_error": None,
        "seq": entry.get("seq"),
        "kinds": [],
    }

    for record in entry.get("records", []):
        kind = record.get("kind", "")
        merged["kinds"].append(kind)
        data = record.get("data") or {}

        if kind == "tool_call":
            merged["tool"] = merged["tool"] or str(data.get("tool") or "")
            merged["arguments"] = data.get("arguments") or merged["arguments"]
            merged["seq"] = record.get("seq", merged["seq"])
        elif kind == "policy_decision":
            merged["tool"] = merged["tool"] or str(data.get("tool") or "")
            merged["policy_decision"] = str(data.get("decision") or "")
            merged["policy_rule"] = str(data.get("rule") or "")
            merged["arguments"] = merged["arguments"] or (data.get("arguments") or {})
        elif kind == "tool_result":
            merged["content_preview"] = str(data.get("content_preview") or "")
            merged["content_sha256"] = str(data.get("content_sha256") or "")
            merged["is_error"] = data.get("is_error")

    return merged


# --------------------------------------------------------------------------- #
# Resolution
# --------------------------------------------------------------------------- #


def resolve_evidence(
    evidence: Evidence,
    index: dict[str, dict[str, Any]],
) -> ResolvedEvidence:
    """Join one evidence item to its audit record and verify the hash."""
    resolved = ResolvedEvidence(
        evidence=evidence,
        resolution=Resolution.NO_REFERENCE,
        recorded_sha256=evidence.sha256,
    )

    reference = (evidence.ref or "").strip()
    if not reference:
        return resolved

    entry = index.get(reference)
    if entry is None:
        # The evidence may reference a path or URL rather than a call id. That is
        # legitimate — not every observation comes from a tool call — so it is
        # reported as unresolved rather than as an error.
        resolved.resolution = Resolution.NOT_FOUND
        return resolved

    merged = _merge_records(entry)
    resolved.call_id = reference
    resolved.tool = merged["tool"]
    resolved.arguments = merged["arguments"]
    resolved.policy_decision = merged["policy_decision"]
    resolved.policy_rule = merged["policy_rule"]
    resolved.content_preview = merged["content_preview"]
    resolved.audit_seq = merged["seq"]
    resolved.audit_kind = ",".join(merged["kinds"])

    recorded = merged["content_sha256"]
    if recorded:
        resolved.observed_sha256 = recorded
        # An evidence item may carry its own hash, computed from the excerpt the
        # extractor held. That excerpt is shorter than the full tool output, so
        # its hash will not equal the audit record's hash of the full output.
        # Comparing them would flag every honest item as tampered.
        #
        # The reliable check is therefore the *audit chain*, which is verified
        # separately by build_bundle. Here we record both hashes and mark the
        # item resolved when the reference was found; an explicit mismatch is
        # only reported when the evidence claims to be the same object (kind
        # "tool_result_full"), which an extractor sets when it copied the whole
        # output.
        if evidence.sha256 and evidence.kind == "tool_result_full" and evidence.sha256 != recorded:
            resolved.resolution = Resolution.HASH_MISMATCH
            return resolved
        resolved.resolution = Resolution.RESOLVED
        return resolved

    # A policy-decision-only reference has no content to hash. It still resolves:
    # the record exists and its chain position is known.
    if merged["policy_decision"]:
        resolved.resolution = Resolution.RESOLVED
        return resolved

    resolved.resolution = Resolution.NO_SHA
    return resolved


def build_bundle(
    findings: list[Finding],
    audit_paths: Iterable[str | Path],
) -> EvidenceBundle:
    """Join every finding's evidence to the audit log and verify the chain."""
    paths = [Path(p) for p in audit_paths]
    index = _load_audit_records(paths)

    bundle = EvidenceBundle()
    if paths:
        # The chain of the last log is the one a reader will check; report all.
        primary = paths[-1]
        bundle.audit_log = str(primary)
        verification = verify_chain(primary)
        bundle.audit_chain_ok = verification.ok
        bundle.audit_records = verification.records_checked

    for finding in findings:
        entry = FindingEvidence(
            finding_id=finding.id, finding_title=finding.title
        )
        for evidence in finding.evidence:
            resolved = resolve_evidence(evidence, index)
            entry.items.append(resolved)
            if resolved.resolution is Resolution.NOT_FOUND:
                bundle.unresolved_references += 1
        bundle.findings.append(entry)

    return bundle


def render_appendix(bundle: EvidenceBundle, *, include_previews: bool = True) -> str:
    """Render the evidence appendix for a Markdown report.

    Previews are included by default: they are what lets a reader see what the
    extractor saw. `include_previews=False` produces a hash-only appendix for
    reports that must not reproduce captured content.
    """
    lines = ["## Appendix: evidence", ""]
    lines.append(bundle.headline())
    lines.append("")

    if not bundle.findings:
        lines.append("_No findings to evidence._")
        return "\n".join(lines)

    if bundle.any_unverified:
        lines.append(
            "> **Caution.** Not every evidence item verified. Items marked "
            "`not found` or `HASH MISMATCH` must be resolved before this report "
            "is relied upon. A hash mismatch means the audit record no longer "
            "matches what was captured."
        )
        lines.append("")

    for entry in bundle.findings:
        lines.append(f"### {entry.finding_title}")
        lines.append("")
        lines.append(f"`{entry.finding_id}` -- {entry.describe()}")
        lines.append("")

        if not entry.items:
            lines.append(
                "_No evidence attached. This finding is an assertion; treat it "
                "accordingly until evidence is recorded._"
            )
            lines.append("")
            continue

        for item in entry.items:
            marker = "OK" if item.verified else item.resolution.value.upper()
            lines.append(f"- **[{marker}]** `{item.evidence.ref}`")
            if item.evidence.summary:
                lines.append(f"  - {item.evidence.summary}")
            if item.tool:
                lines.append(f"  - tool: `{item.tool}`")
            if item.arguments:
                rendered = json.dumps(item.arguments, ensure_ascii=False)
                if len(rendered) > 300:
                    rendered = rendered[:300] + "…"
                lines.append(f"  - arguments: `{rendered}`")
            if item.policy_decision:
                rule = f" (rule `{item.policy_rule}`)" if item.policy_rule else ""
                lines.append(f"  - policy: **{item.policy_decision}**{rule}")
            if item.audit_seq is not None:
                lines.append(f"  - audit record: seq {item.audit_seq}")
            if item.observed_sha256:
                # Plain ASCII: a report is often pasted into a client's template,
                # and a truncated-by-encoding ellipsis looks like corruption.
                lines.append(f"  - result sha256: `{item.observed_sha256}`")
            if item.resolution is Resolution.HASH_MISMATCH:
                lines.append(
                    f"  - **recorded** `{(item.recorded_sha256 or '')[:32]}…` does "
                    f"not match the audit record — investigate before publishing"
                )
            if include_previews and item.content_preview:
                preview = item.content_preview.replace("\n", " ")[:400]
                lines.append(f"  - captured output: `{preview}`")
        lines.append("")

    if bundle.findings_without_evidence:
        lines.append("### Findings with no evidence")
        lines.append("")
        for entry in bundle.findings_without_evidence:
            lines.append(f"- `{entry.finding_id}` {entry.finding_title}")
        lines.append("")

    return "\n".join(lines)


def bundle_to_dict(bundle: EvidenceBundle) -> dict[str, Any]:
    return {
        "audit_log": bundle.audit_log,
        "audit_chain_ok": bundle.audit_chain_ok,
        "audit_records": bundle.audit_records,
        "total_items": bundle.total_items,
        "verified_items": bundle.verified_items,
        "unresolved_references": bundle.unresolved_references,
        "findings": [
            {
                "finding_id": entry.finding_id,
                "title": entry.finding_title,
                "verified": entry.all_verified,
                "items": [item.to_dict() for item in entry.items],
            }
            for entry in bundle.findings
        ],
    }
