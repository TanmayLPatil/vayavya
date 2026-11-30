"""CVSS, triage gate and submission rules.

The CVSS vectors are the specification's own published examples; the triage tests
encode the reasons a submission gets rejected in practice; the submission tests
prove the validator catches the formatting failures that make a report unusable.
"""

from __future__ import annotations

import pytest

from vayavya.core.system.models import Evidence, Finding
from vayavya.program.models import ProgramScope
from vayavya.reporting.cvss import CvssError, band, score
from vayavya.reporting.submission import (
    fingerprint,
    render_submission,
    triage,
    validate_submission,
)

VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "critical"),
    ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "medium"),
    ("AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", 5.9, "medium"),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "high"),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "none"),
    ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "critical"),
]


@pytest.mark.parametrize("vector,expected,band_name", VECTORS)
def test_cvss_matches_the_specification_examples(vector, expected, band_name):
    computed = score(vector)
    assert computed.base_score == pytest.approx(expected)
    assert computed.severity == band_name


def test_cvss_rejects_malformed_vectors():
    with pytest.raises(CvssError):
        score("AV:N/AC:L")
    with pytest.raises(CvssError):
        score("CVSS:3.1/AV:Q/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_band_boundaries():
    assert band(9.0) == "critical"
    assert band(8.9) == "high"
    assert band(4.0) == "medium"
    assert band(0.1) == "low"
    assert band(0.0) == "none"


def _finding(**overrides) -> Finding:
    data = dict(
        campaign_id="cmp",
        title="Reflected XSS in the search field",
        severity="high",
        target="https://api.lab.test/search?q=1",
        description=(
            "Sending q=<svg onload=alert(1)> to /search returned the payload "
            "unencoded inside the results template."
        ),
        impact="Script executes in any visitor's session that follows the crafted link.",
        remediation="Encode the parameter on output, or apply a strict CSP.",
        tags=["xss"],
    )
    data.update(overrides)
    return Finding.create(**data)


def _with_evidence(finding: Finding) -> Finding:
    finding.evidence.append(
        Evidence.create(
            kind="http", ref="https://api.lab.test/search?q=1", summary="payload reflected"
        )
    )
    return finding


def test_triage_accepts_a_supported_finding():
    result = triage(_with_evidence(_finding()))
    assert result.accepted
    assert result.verdict == "accept"


def test_triage_blocks_a_programme_excluded_class():
    scope = ProgramScope(engagement="t", hosts=["api.lab.test"], paths=["."],
                         vuln_class_exclusions=["Self-XSS"])
    finding = _with_evidence(_finding(tags=["Self-XSS"]))
    result = triage(finding, scope=scope)
    assert not result.accepted
    assert result.verdict == "reject"
    assert "excluded" in result.reasons[0]


def test_triage_requires_evidence():
    result = triage(_finding())
    assert not result.accepted
    assert result.verdict == "needs-evidence"


def test_triage_rejects_below_the_floor():
    result = triage(_with_evidence(_finding(severity="low")))
    assert not result.accepted
    assert any("below the submission floor" in reason for reason in result.reasons)


def test_triage_detects_duplicates_by_signature():
    first = _with_evidence(_finding())
    second = _with_evidence(
        _finding(title="XSS on search", target="https://api.lab.test/search?q=2")
    )
    assert fingerprint(first) == fingerprint(second)
    result = triage(second, existing=[first])
    assert not result.accepted
    assert result.duplicates == [first.id]


def test_triage_catches_severity_that_contradicts_cvss():
    result = triage(
        _with_evidence(_finding(severity="low")),
        min_severity="info",
        cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    assert not result.accepted
    assert any("does not match" in reason for reason in result.reasons)


def test_submission_renders_and_validates():
    # Severity and CVSS band must agree; the vector below is a 6.1 (medium).
    finding = _with_evidence(_finding(severity="medium"))
    text = render_submission(
        finding,
        programme="lab",
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    )
    assert validate_submission(text) == []
    assert "\nMEDIUM\n" in text


def test_submission_without_evidence_fails_validation():
    text = render_submission(_finding())
    problems = validate_submission(text)
    assert any("evidence" in problem for problem in problems)


def test_validator_catches_severity_not_bare_uppercase():
    text = render_submission(_with_evidence(_finding())).replace("\nHIGH\n", "\nHigh\n")
    assert any("uppercase" in problem for problem in validate_submission(text))


def test_validator_catches_severity_cvss_mismatch():
    text = render_submission(
        _with_evidence(_finding()), cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    )
    problems = validate_submission(text)
    assert any("contradicts the CVSS band" in problem for problem in problems)


def test_validator_catches_unmatched_score():
    text = render_submission(
        _with_evidence(_finding(severity="medium")),
        cvss_vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    ).replace(" 6.1", " 9.9")
    assert any("does not match the vector" in problem for problem in validate_submission(text))


def test_validator_requires_numbered_reproduction():
    text = render_submission(_with_evidence(_finding()), reproduction=["single step"])
    assert "1. single step" in text, "renderer numbers steps"
    unnumbered = text.replace("1. single step", "single step")
    assert any("numbered" in problem for problem in validate_submission(unnumbered))
