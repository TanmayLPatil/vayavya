"""Report assembly is one function, used by both surfaces.

The CLI could produce a report deliverable; the web API could not. A user working in
the browser console — the product surface — had to drop to a terminal for the
product's main output, and there was no second implementation to reveal the gap
because the assembly logic lived *inside* the CLI command.

Consolidating it is the same lesson as §7.1's campaign five-times-over: a decision
made in one caller is a decision every other caller gets to make differently. These
tests pin the shared function and assert the HTTP form carries what a client needs.
"""

from __future__ import annotations

import pytest

from vayavya.core.system.models import Campaign, Evidence, Finding
from vayavya.core.system.reporting import (
    build_report,
    build_report_for,
    report_filename,
    as_http_payload,
)
from vayavya.core.system.store import FindingsStore


@pytest.fixture
def store(tmp_path) -> FindingsStore:
    return FindingsStore(tmp_path / "findings.db")


@pytest.fixture
def campaign(store) -> Campaign:
    return store.create_campaign(
        Campaign.create(name="Client A Q4", engagement="a", operator="tester")
    )


def add_finding(store, campaign, title="injection", evidence: bool = False) -> Finding:
    finding = Finding.create(
        campaign_id=campaign.id, title=title, severity="high", target="https://t"
    )
    if evidence:
        finding.evidence.append(
            Evidence.create(kind="tool_result", ref="call_missing", summary="unverified")
        )
    return store.add_finding(finding)


# --------------------------------------------------------------------------- #
# the bundle
# --------------------------------------------------------------------------- #


def test_report_scopes_findings_to_the_campaign(store, campaign) -> None:
    other = store.create_campaign(Campaign.create(name="Client B", engagement="b"))
    add_finding(store, campaign, "mine")
    add_finding(store, other, "theirs")

    bundle = build_report(store, campaign)
    assert [f.title for f in bundle.findings] == ["mine"]


def test_report_renders_markdown_and_json(store, campaign) -> None:
    add_finding(store, campaign)
    bundle = build_report(store, campaign)

    assert "# Security Assessment" in bundle.markdown
    assert "injection" in bundle.markdown
    assert '"findings"' in bundle.json_payload or "injection" in bundle.json_payload


def test_missing_evidence_is_reported_not_hidden(store, campaign) -> None:
    """A report must say when it cannot vouch for itself."""
    bundle = build_report(store, campaign)
    assert any("carry evidence" in w for w in bundle.warnings)


def test_unresolvable_citation_produces_a_warning(store, campaign) -> None:
    add_finding(store, campaign, evidence=True)
    bundle = build_report(store, campaign)

    verified, total = bundle.evidence_verified
    assert total >= 1
    assert verified < total
    assert any("did not verify" in w for w in bundle.warnings)


def test_no_audit_log_is_stated(store, campaign) -> None:
    bundle = build_report(store, campaign)
    assert bundle.audit_verified is None
    assert any("audit" in w.lower() for w in bundle.warnings)


def test_unknown_campaign_returns_none(store) -> None:
    assert build_report_for(store, "cmp_missing") is None


def test_coverage_gaps_reach_the_report(store, campaign) -> None:
    bundle = build_report(store, campaign, coverage_gaps=["no live target tested"])
    assert "no live target tested" in bundle.markdown


# --------------------------------------------------------------------------- #
# the HTTP form
# --------------------------------------------------------------------------- #


def test_http_payload_carries_the_derived_facts(store, campaign) -> None:
    """A browser client should not have to re-derive verification status."""
    bundle = build_report(store, campaign)
    payload = as_http_payload(bundle)

    assert "markdown" in payload
    assert "json" in payload
    assert payload["findings"] == 0
    assert payload["audit_verified"] is None
    assert "warnings" in payload
    assert payload["evidence_total"] == 0


def test_http_payload_is_json_serialisable(store, campaign) -> None:
    import json

    add_finding(store, campaign)
    payload = as_http_payload(build_report(store, campaign))
    json.dumps(payload)  # must not raise


def test_filename_is_safe_and_stable(campaign) -> None:
    name = report_filename(campaign)
    assert name.endswith(".md")
    assert "/" not in name and " " not in name
    assert report_filename(campaign) == name


# --------------------------------------------------------------------------- #
# one implementation
# --------------------------------------------------------------------------- #


