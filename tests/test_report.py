"""Tests for report generation.

A security report fails in a specific way: it presents inference as observation.
These tests assert the structural separation that prevents it — evidence and
impact live in distinct labelled sections, coverage gaps are mandatory, and the
methodology states facts rather than plausible defaults.
"""

from __future__ import annotations

import json

import pytest

from vayavya.core.system.models import (
    Campaign,
    Evidence,
    Finding,
)
from vayavya.core.system.report import (
    ReportContext,
    render_json,
    render_markdown,
    write_report,
)


@pytest.fixture
def campaign() -> Campaign:
    return Campaign.create(
        name="Acme Q4 Assessment",
        engagement="acme-2026-q4",
        client="Acme Corp",
        operator="tester",
        objective="Assess the external web surface",
        persona="recon-external",
        scope_summary="networks=10.10.10.0/24 domains=*.lab.test max_risk=active-safe",
    )


@pytest.fixture
def findings() -> list[Finding]:
    critical = Finding.create(
        campaign_id="cmp_test",
        title="TLS 1.0 accepted on port 443",
        severity="critical",
        confidence="confirmed",
        target="lab.test:443",
        description="The service negotiated TLS 1.0 with a 1024-bit RSA key.",
        impact="An on-path attacker can downgrade and decrypt traffic.",
        remediation="Require TLS 1.2 or higher and rotate to a 2048-bit key.",
        cwe="CWE-326",
        references=["https://example.test/tls"],
        created_by="recon-external",
    )
    critical.evidence.append(
        Evidence.create(
            kind="tool_result",
            ref="call_abc123",
            summary="tls_inspect output",
            content="protocol: TLSv1",
        )
    )

    medium = Finding.create(
        campaign_id="cmp_test",
        title="Missing HSTS header",
        severity="medium",
        confidence="high",
        target="lab.test",
        description="No Strict-Transport-Security header was present.",
        remediation="Send HSTS with a long max-age.",
    )

    info = Finding.create(
        campaign_id="cmp_test",
        title="Server banner discloses version",
        severity="info",
        confidence="low",
        target="lab.test",
        description="Server header reported nginx/1.18.0.",
    )
    return [critical, medium, info]


@pytest.fixture
def context(campaign: Campaign) -> ReportContext:
    return ReportContext(
        campaign=campaign,
        persona="recon-external",
        provider="mock",
        model="mock-model",
        scope_summary="networks=10.10.10.0/24",
        tools_used=["dns_lookup", "tls_inspect", "http_fingerprint"],
        audit_log=".vayavya.core/audit/run-1.jsonl",
        audit_verified=True,
        audit_records=42,
        total_tool_calls=17,
        denied_tool_calls=2,
        coverage_gaps=["No authenticated testing was performed."],
    )


# --------------------------------------------------------------------------- #
# Markdown structure
# --------------------------------------------------------------------------- #


def test_report_has_all_sections(findings, context) -> None:
    md = render_markdown(findings, context)
    for heading in (
        "# Security Assessment",
        "## Executive summary",
        "## Methodology",
        "## Findings",
        "## Coverage gaps and limitations",
        "## Appendix: findings index",
    ):
        assert heading in md, f"missing section: {heading}"


def test_observation_and_impact_are_labelled_separately(findings, context) -> None:
    """The core anti-pattern this report exists to prevent."""
    md = render_markdown(findings, context)

    assert "**Observed**" in md
    assert "**Impact** _(assessment, not observation)_" in md

    # The observed section must come before the impact section within a finding.
    observed_at = md.index("**Observed**")
    impact_at = md.index("**Impact**")
    assert observed_at < impact_at


def test_evidence_included_with_hash(findings, context) -> None:
    md = render_markdown(findings, context)
    assert "call_abc123" in md
    assert "sha256:" in md


def test_findings_ordered_by_severity(findings, context) -> None:
    md = render_markdown(findings, context)
    crit = md.index("TLS 1.0 accepted")
    high = md.index("Missing HSTS")
    info = md.index("Server banner")
    assert crit < high < info


def test_severity_counts_in_summary(findings, context) -> None:
    md = render_markdown(findings, context)
    assert "| Critical | 1 |" in md
    assert "| Medium | 1 |" in md
    assert "| Informational | 1 |"
    assert "**Total** | **3**"


def test_methodology_states_facts(findings, context) -> None:
    md = render_markdown(findings, context)
    assert "recon-external" in md
    assert "mock-model" in md
    assert "networks=10.10.10.0/24" in md
    assert "| Tool calls executed | 17 |" in md
    assert "| Actions refused by policy | 2 |" in md


def test_audit_verification_stated(findings, context) -> None:
    md = render_markdown(findings, context)
    assert "verified intact (42 records)" in md


def test_failed_audit_is_loud(findings, context) -> None:
    context.audit_verified = False
    md = render_markdown(findings, context)
    assert "FAILED VERIFICATION" in md
    assert "cannot be trusted" in md


def test_unverified_audit_is_not_claimed_verified(findings, context) -> None:
    context.audit_verified = None
    md = render_markdown(findings, context)
    assert "not verified" in md
    assert "verified intact" not in md


def test_refusals_reported_as_coverage_gap(findings, context) -> None:
    md = render_markdown(findings, context)
    assert "2 action(s) were refused" in md
    assert "represents a technique that was NOT attempted" in md


def test_no_findings_does_not_claim_clean_bill(context) -> None:
    """An empty finding list must not read as 'no vulnerabilities exist'."""
    md = render_markdown([], context)
    assert "No findings were recorded" in md
    assert "does not mean the environment is free of issues" in md


def test_missing_coverage_gaps_is_flagged(context) -> None:
    context.coverage_gaps = []
    md = render_markdown([], context)
    assert "This is unusual" in md


def test_missing_fields_say_not_recorded(campaign) -> None:
    """Absent methodology must be stated, not invented."""
    bare = ReportContext(campaign=campaign)
    md = render_markdown([], bare)
    assert "not recorded" in md


def test_pipes_in_titles_are_escaped(context) -> None:
    finding = Finding.create(
        campaign_id="c", title="Header | value mismatch", severity="low"
    )
    md = render_markdown([finding], context)
    assert "Header \\| value mismatch" in md


def test_custom_title_used(campaign) -> None:
    context = ReportContext(campaign=campaign, report_title="Q4 External Assessment")
    md = render_markdown([], context)
    assert md.startswith("# Q4 External Assessment")


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #


def test_json_is_valid_and_complete(findings, context) -> None:
    payload = json.loads(render_json(findings, context))

    assert payload["report"]["generator"].startswith("vayavya")
    assert payload["campaign"]["name"] == "Acme Q4 Assessment"
    assert payload["methodology"]["provider"] == "mock"
    assert payload["audit"]["verified"] is True
    assert payload["summary"]["total"] == 3
    assert payload["summary"]["by_severity"]["critical"] == 1
    assert len(payload["findings"]) == 3
    assert payload["coverage_gaps"] == ["No authenticated testing was performed."]


def test_json_preserves_evidence(findings, context) -> None:
    payload = json.loads(render_json(findings, context))
    critical = next(
        f for f in payload["findings"] if f["severity"] == "critical"
    )
    assert critical["evidence"][0]["ref"] == "call_abc123"
    assert critical["evidence"][0]["sha256"]


# --------------------------------------------------------------------------- #
# Writing
# --------------------------------------------------------------------------- #


def test_write_report_creates_both_files(findings, context, tmp_path) -> None:
    written = write_report(findings, context, tmp_path)

    assert written.markdown.exists()
    assert written.json_path is not None and written.json_path.exists()
    assert written.markdown.suffix == ".md"
    assert "Security Assessment" in written.markdown.read_text(encoding="utf-8")


def test_write_report_markdown_only(findings, context, tmp_path) -> None:
    written = write_report(findings, context, tmp_path, include_json=False)
    assert written.json_path is None
    assert len(list(tmp_path.glob("*.md"))) == 1
    assert len(list(tmp_path.glob("*.json"))) == 0


def test_report_filename_is_slugged(findings, context, tmp_path) -> None:
    written = write_report(findings, context, tmp_path)
    assert "acme-q4-assessment" in written.markdown.name


def test_empty_findings_report_is_valid(context, tmp_path) -> None:
    written = write_report([], context, tmp_path)
    content = written.markdown.read_text(encoding="utf-8")
    assert "No findings were recorded" in content


def test_singular_finding_grammar(context) -> None:
    """'1 finding were recorded' in a client deliverable is a credibility bug."""
    finding = Finding.create(campaign_id="c", title="One issue", severity="high")
    md = render_markdown([finding], context)
    assert "1 finding was recorded" in md
    assert "1 finding were" not in md


def test_findings_numbered_continuously_across_severities(context) -> None:
    """A reader citing 'finding 2' must find exactly one finding 2."""
    findings = [
        Finding.create(campaign_id="c", title="Alpha", severity="critical"),
        Finding.create(campaign_id="c", title="Beta", severity="medium"),
        Finding.create(campaign_id="c", title="Gamma", severity="low"),
    ]
    md = render_markdown(findings, context)

    assert "#### 1. Alpha" in md
    assert "#### 2. Beta" in md
    assert "#### 3. Gamma" in md
    # Numbering must not restart inside each severity group.
    assert md.count("#### 1.") == 1
