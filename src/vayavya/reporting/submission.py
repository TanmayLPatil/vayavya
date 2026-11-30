"""Triage gate and submission rendering.

Two jobs that both exist to stop a report being sent that a triager will bounce:

* **Triage** decides whether a finding is worth submitting at all: is the class
  excluded by the programme, is there evidence, is the severity above the
  submission floor, and is it a duplicate of something already recorded. A finding
  that fails here is not deleted — it stays in the store with the reason, so the
  decision is reviewable.
* **Submission rendering** produces the platform-facing document with a fixed
  structure, and then *validates it*: severity as one bare uppercase word, the
  CVSS band matching the stated severity, numbered reproduction steps, and
  evidence that resolves. Formatting rules that only live in a style guide get
  broken; formatting rules with a parser attached do not.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from .cvss import CvssError, score, severity_rank

SEVERITY_WORDS = {"critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
                  "low": "LOW", "info": "INFORMATIONAL"}
REQUIRED_HEADINGS = (
    "Severity", "Summary", "Description", "Impact", "Affected",
    "Evidence", "Reproduction", "Component findings", "Chain value", "Provenance",
)
MIN_DESCRIPTION = 40
MAX_WORDS = 1500


# --------------------------------------------------------------------------- #
# Triage
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class TriageResult:
    accepted: bool
    verdict: str                       # accept | reject | needs-evidence
    reasons: list[str] = field(default_factory=list)
    duplicates: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "accepted": self.accepted,
            "verdict": self.verdict,
            "reasons": self.reasons,
            "duplicates": self.duplicates,
        }


def fingerprint(finding: Any) -> str:
    """A dedupe signature: asset + path shape + class.

    Deliberately coarser than the finding title: two findings that describe the
    same weakness on the same endpoint shape are the same submission, whatever
    words the titles use.
    """
    target = str(getattr(finding, "target", "") or "")
    parsed = urlparse(target)
    host = parsed.netloc or target
    path = re.sub(r"/\d+(?=/|$)", "/{id}", parsed.path or "/")
    path = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27,}", "{uuid}", path, flags=re.I)
    tags = sorted(str(tag).lower() for tag in (getattr(finding, "tags", None) or []))
    klass = tags[0] if tags else "unknown"
    return f"{host}{path}|{klass}"


def triage(
    finding: Any,
    *,
    scope: Any = None,
    existing: Iterable[Any] = (),
    min_severity: str = "medium",
    cvss_vector: str = "",
) -> TriageResult:
    reasons: list[str] = []
    verdict = "accept"

    # 1. Programme exclusions win over everything.
    if scope is not None and hasattr(scope, "is_class_excluded"):
        for tag in getattr(finding, "tags", None) or []:
            if scope.is_class_excluded(str(tag)):
                return TriageResult(
                    False, "reject",
                    [f"class {tag!r} is excluded by the programme brief"],
                )

    # 2. Evidence.
    evidence = list(getattr(finding, "evidence", None) or [])
    if not evidence:
        verdict = "needs-evidence"
        reasons.append("no evidence attached: a claim without a request or artifact is not submittable")

    # 3. Substance.
    description = str(getattr(finding, "description", "") or "").strip()
    if len(description) < MIN_DESCRIPTION:
        verdict = "needs-evidence" if verdict == "accept" else verdict
        reasons.append(
            f"description is {len(description)} characters; an observation needs "
            f"at least {MIN_DESCRIPTION}"
        )

    # 4. Severity floor and consistency.
    severity = str(getattr(getattr(finding, "severity", ""), "value", "")) or "info"
    if severity_rank(severity) < severity_rank(min_severity):
        verdict = "reject" if verdict == "accept" else verdict
        reasons.append(f"severity {severity} is below the submission floor ({min_severity})")

    if cvss_vector:
        try:
            computed = score(cvss_vector)
        except CvssError as exc:
            return TriageResult(False, "reject", [f"invalid CVSS vector: {exc}"])
        if computed.severity != "none" and severity_rank(computed.severity) != severity_rank(severity):
            verdict = "needs-evidence" if verdict == "accept" else verdict
            reasons.append(
                f"CVSS {computed.base_score} ({computed.severity}) does not match the "
                f"stated severity {severity}"
            )

    # 5. Dedupe.
    signature = fingerprint(finding)
    duplicates = [
        str(getattr(other, "id", "")) for other in existing
        if getattr(other, "id", None) != getattr(finding, "id", None)
        and fingerprint(other) == signature
    ]
    if duplicates:
        return TriageResult(
            False, "reject",
            [f"duplicate of {', '.join(duplicates)} by signature {signature}"],
            duplicates,
        )

    accepted = verdict == "accept"
    if not reasons:
        reasons.append("meets the submission floor with resolving evidence")
    return TriageResult(accepted, verdict, reasons, duplicates)


# --------------------------------------------------------------------------- #
# Submission rendering
# --------------------------------------------------------------------------- #


def render_submission(
    finding: Any,
    *,
    programme: str = "",
    cvss_vector: str = "",
    reproduction: list[str] | None = None,
    chain_value: str = "standalone",
    operator: str = "",
) -> str:
    """Render the platform-facing document. Deterministic, no model involved."""
    title = str(getattr(finding, "title", "") or "Untitled finding")
    severity = str(getattr(getattr(finding, "severity", ""), "value", "") or "info")
    word = SEVERITY_WORDS.get(severity, severity.upper())
    description = str(getattr(finding, "description", "") or "").strip()
    impact = str(getattr(finding, "impact", "") or "").strip()
    remediation = str(getattr(finding, "remediation", "") or "").strip()
    target = str(getattr(finding, "target", "") or "")
    evidence = list(getattr(finding, "evidence", None) or [])
    steps = reproduction or _default_steps(finding)

    cvss_line = ""
    if cvss_vector:
        try:
            computed = score(cvss_vector)
            cvss_line = f"{computed.vector} {computed.base_score}"
        except CvssError:
            cvss_line = cvss_vector

    lines = [
        f"# {title}",
        "",
        "## Severity",
        word,
        "",
        "## Summary",
        description.split("\n\n")[0][:600] if description else "(no summary recorded)",
        "",
        "## Description",
        description or "(no description recorded)",
        "",
        "## Impact",
        impact or "(impact not established; validate before submission)",
        "",
        "## Affected",
        f"- Asset: {target or '(not recorded)'}"
        + (f"\n- Programme: {programme}" if programme else ""),
        "",
        "## Evidence",
    ]
    if evidence:
        for item in evidence:
            lines.append(f"- `{getattr(item, 'ref', '')}` ({getattr(item, 'kind', '')}) "
                         f"— {getattr(item, 'summary', '')}")
    else:
        lines.append("(no evidence attached — this submission is not ready)")
    lines += ["", "## Reproduction"]
    for index, step in enumerate(steps, start=1):
        lines.append(f"{index}. {step}")
    lines += [
        "",
        "## Remediation",
        remediation or "(remediation not recorded)",
        "",
        "## Component findings",
        "None: this submission is a single finding.",
        "",
        "## Chain value",
        chain_value,
        "",
        "## Provenance",
        "Detected by Vayavya"
        + (f" ({operator})" if operator else "")
        + f"; campaign evidence in the workspace, finding `{getattr(finding, 'id', '')}`.",
    ]
    if cvss_line:
        lines += ["", "## CVSS", cvss_line]
    return "\n".join(lines) + "\n"


def validate_submission(text: str) -> list[str]:
    """Machine-checkable rules. Returns a list of problems (empty means valid)."""
    problems: list[str] = []
    for heading in REQUIRED_HEADINGS:
        if not re.search(rf"^## {re.escape(heading)}\s*$", text, re.MULTILINE):
            problems.append(f"missing section: ## {heading}")

    severity_match = re.search(r"^## Severity\s*\n+(.+)$", text, re.MULTILINE)
    if not severity_match:
        problems.append("no severity value after ## Severity")
    else:
        value = severity_match.group(1).strip()
        if value not in SEVERITY_WORDS.values():
            problems.append(
                f"severity must be one bare uppercase word "
                f"({', '.join(sorted(set(SEVERITY_WORDS.values())))}), got {value!r}"
            )

    cvss_match = re.search(r"^## CVSS\s*\n+(\S+)\s+([0-9.]+)\s*$", text, re.MULTILINE)
    if cvss_match:
        vector, raw_score = cvss_match.group(1), cvss_match.group(2)
        try:
            computed = score(vector)
        except CvssError as exc:
            problems.append(f"invalid CVSS vector: {exc}")
        else:
            if abs(computed.base_score - float(raw_score)) > 0.05:
                problems.append(
                    f"CVSS score {raw_score} does not match the vector ({computed.base_score})"
                )
            if severity_match:
                stated = severity_match.group(1).strip()
                expected = SEVERITY_WORDS.get(computed.severity, computed.severity.upper())
                if computed.severity != "none" and stated != expected:
                    problems.append(
                        f"stated severity {stated} contradicts the CVSS band {expected}"
                    )

    reproduction = re.search(r"^## Reproduction\s*\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if not reproduction:
        problems.append("no reproduction section")
    elif not re.search(r"^\d+\.\s+\S", reproduction.group(1), re.MULTILINE):
        problems.append("reproduction steps must be numbered")

    evidence = re.search(r"^## Evidence\s*\n(.*?)(?=^## |\Z)", text, re.MULTILINE | re.DOTALL)
    if not evidence or "`" not in (evidence.group(1) if evidence else ""):
        problems.append("evidence section cites no artifact")

    if len(text.split()) > MAX_WORDS:
        problems.append(f"submission is longer than {MAX_WORDS} words")

    return problems


def _default_steps(finding: Any) -> list[str]:
    target = str(getattr(finding, "target", "") or "(target not recorded)")
    return [
        f"Send the request recorded in the evidence to {target}.",
        "Observe the reported response.",
        "Compare it against the expectation described in the Impact section.",
    ]
