"""Campaign report: every number read back from artifacts.

The assertions are about honesty, not formatting: an incomplete campaign must say
so, pending cells must appear as gaps, refusals must be listed, and a finding's
evidence must be cited.
"""

from __future__ import annotations

from vayavya.campaign.workspace import Workspace
from vayavya.core.system.models import Evidence, Finding
from vayavya.coverage.ledger import Ledger
from vayavya.program.models import Attestation, Program, RateLimits
from vayavya.reporting.campaign import (
    build_campaign_report,
    submission_documents,
    write_campaign_report,
)


def _programme() -> Program:
    return Program(
        platform="yeswehack",
        handle="lab",
        name="Lab",
        brief_sha256="a" * 64,
        rate_limits=RateLimits(rps_per_host=2, concurrent=2, source="brief"),
        attestation=Attestation.create("operator", days=30),
    )


def _finding() -> Finding:
    finding = Finding.create(
        campaign_id="cmp",
        title="Permissive CORS on /api/me",
        severity="high",
        target="https://api.lab.test/api/me",
        description="The endpoint reflected an arbitrary Origin with credentials enabled.",
        impact="Any site can read the victim's profile.",
        tags=["cors"],
    )
    finding.evidence.append(
        Evidence.create(kind="http", ref="https://api.lab.test/api/me", summary="ACAO reflected")
    )
    return finding


def test_incomplete_campaign_says_so_and_lists_gaps(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    endpoint = ledger.add_endpoint(
        method="GET", url="https://api.lab.test/health", source="httpx"
    )
    ledger.record_test(endpoint, "headers", "dead", reason="all headers present")
    workspace.append_jsonl(
        "raw/out-of-scope.jsonl",
        {"value": "blog.lab.test", "reason": "excluded domain", "kind": "host", "source": "subfinder"},
    )

    report = build_campaign_report(workspace, "cmp", program=_programme(), ledger=ledger)
    assert report.payload["verdict"] == "incomplete"
    assert "not complete" in report.markdown
    assert "blog.lab.test" in report.markdown
    assert "Coverage gaps" in report.markdown
    assert report.payload["gaps"]["pending"], "pending cells must be reported as gaps"
    assert report.payload["gaps"]["out_of_scope"][0]["value"] == "blog.lab.test"


def test_complete_campaign_states_full_coverage(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    endpoint = ledger.add_endpoint(
        method="GET", url="https://api.lab.test/health", source="httpx"
    )
    for cell in ledger.matrix():
        ledger.record_test(cell.endpoint_id, cell.vuln_class, "dead", reason="checked")
    _ = endpoint

    report = build_campaign_report(workspace, "cmp", program=_programme(), ledger=ledger)
    assert report.payload["verdict"] == "complete"
    assert "Every applicable coverage cell" in report.markdown
    assert "not complete" not in report.markdown


def test_findings_are_rendered_with_evidence_and_fingerprint(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    finding = _finding()

    report = build_campaign_report(
        workspace, "cmp", program=_programme(), ledger=ledger, findings=[finding]
    )
    assert "[HIGH] Permissive CORS on /api/me" in report.markdown
    assert "https://api.lab.test/api/me" in report.markdown
    assert report.payload["summary"]["by_severity"]["high"] == 1
    assert report.payload["findings"][0]["fingerprint"].startswith("api.lab.test")


def test_audit_verdict_is_included_verbatim(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    audit = {
        "verdict": "veto",
        "summary": "VETO: 1 failure(s)",
        "violations": [{"check": "scope", "verdict": "fail", "detail": "left the scope"}],
    }
    report = build_campaign_report(workspace, "cmp", ledger=ledger, audit=audit)
    assert "VETO" in report.markdown
    assert "left the scope" in report.markdown


def test_report_files_are_written(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    report = build_campaign_report(workspace, "cmp", ledger=ledger)
    paths = write_campaign_report(report, workspace)
    from pathlib import Path

    assert Path(paths["markdown"]).exists()
    assert Path(paths["json"]).exists()
    assert Path(paths["markdown"]).name == "campaign-cmp.md"


def test_submission_documents_are_generated_per_finding():
    documents = submission_documents([_finding()], programme="lab")
    assert len(documents) == 1
    assert documents[0]["markdown"].startswith("# Permissive CORS")


def test_ordering_puts_critical_first():
    critical = Finding.create(campaign_id="c", title="critical bug", severity="critical",
                              description="x" * 60)
    low = Finding.create(campaign_id="c", title="low bug", severity="low",
                         description="x" * 60)
    from vayavya.reporting.campaign import _sorted_findings

    ordered = _sorted_findings([low, critical])
    assert ordered[0].title == "critical bug"
