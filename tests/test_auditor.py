"""Auditor: a deterministic second pair of eyes over a campaign's artifacts.

The scenarios here are the ones that actually happen: a finding whose evidence
pointer goes nowhere, a request that left the scope, a phase that marked itself
complete while the matrix still had open cells, and a finding that is a title with
no observation under it.
"""

from __future__ import annotations

import json


from vayavya.campaign.workspace import Workspace
from vayavya.coverage.audit import Auditor
from vayavya.coverage.ledger import Ledger
from vayavya.core.system.models import Evidence, Finding
from vayavya.program.models import ProgramScope, RateLimits


def _setup(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-audit")
    scope = ProgramScope(
        engagement="lab",
        hosts=["127.0.0.1"],
        domains=["*.lab.test", "lab.test"],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=100, concurrent=2),
    )
    return workspace, ledger, scope


def _close_all(ledger: Ledger) -> None:
    for cell in ledger.matrix():
        ledger.record_test(cell.endpoint_id, cell.vuln_class, "dead", reason="checked")


def test_clean_campaign_passes(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    workspace.append_jsonl(
        "raw/http.jsonl", {"url": "http://127.0.0.1:8080/health", "status": 200}
    )
    endpoint = ledger.add_endpoint(method="GET", url="http://127.0.0.1:8080/health")
    _close_all(ledger)

    finding = Finding.create(
        campaign_id="cmp-audit",
        title="Missing security headers",
        severity="info",
        target="http://127.0.0.1:8080/health",
        description="The response omitted Strict-Transport-Security and CSP headers.",
    )
    finding.evidence.append(
        Evidence.create(kind="http", ref="http://127.0.0.1:8080/health", summary="baseline")
    )

    report = Auditor(workspace, ledger, scope=scope, findings=[finding]).audit()
    assert not report.failed, report.to_dict()
    assert report.summary().startswith("PASS")
    assert (workspace.root / "state" / "audit.json").exists()
    _ = endpoint


def test_finding_with_unresolvable_evidence_is_a_failure(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    ledger.add_endpoint(method="GET", url="http://127.0.0.1:8080/health")
    _close_all(ledger)

    finding = Finding.create(
        campaign_id="cmp-audit",
        title="Something",
        description="A description long enough to look like an observation, but hollow.",
    )
    finding.evidence.append(
        Evidence.create(kind="delegated", ref="call_does_not_exist", summary="claim")
    )
    report = Auditor(workspace, ledger, scope=scope, findings=[finding]).audit()
    assert report.failed
    assert any("does not resolve" in item.detail for item in report.violations)


def test_out_of_scope_request_is_a_failure(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    workspace.append_jsonl(
        "raw/http.jsonl", {"url": "https://not-in-scope.test/admin", "status": 200}
    )
    report = Auditor(workspace, ledger, scope=scope).audit()
    assert report.failed
    assert any(violation.check == "scope" for violation in report.violations)


def test_phase_marked_complete_with_pending_cells_is_a_failure(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    ledger.add_endpoint(method="GET", url="http://127.0.0.1:8080/health")
    workspace.write_json(
        "state.json",
        {"id": "cmp-audit", "phases": [{"id": "P5-sweep", "status": "complete"}]},
    )
    report = Auditor(workspace, ledger, scope=scope).audit()
    assert report.failed
    assert any("deterministic cell" in item.detail for item in report.violations)


def test_complete_phase_with_closed_cells_passes(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    ledger.add_endpoint(method="GET", url="http://127.0.0.1:8080/health")
    _close_all(ledger)
    workspace.write_json(
        "state.json",
        {"id": "cmp-audit", "phases": [{"id": "P5-sweep", "status": "complete"}]},
    )
    report = Auditor(workspace, ledger, scope=scope).audit()
    assert not report.failed, report.to_dict()


def test_hollow_finding_is_a_failure(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    finding = Finding.create(campaign_id="cmp-audit", title="Bug", description="")
    report = Auditor(workspace, ledger, scope=scope, findings=[finding]).audit()
    assert report.failed
    assert any("too short" in item.detail for item in report.violations)


def test_missing_scope_is_a_warning_not_a_pass(tmp_path):
    workspace, ledger, _ = _setup(tmp_path)
    report = Auditor(workspace, ledger, scope=None).audit()
    assert not report.failed
    assert report.violations and report.violations[0].verdict == "warn"


def test_report_is_written_as_json(tmp_path):
    workspace, ledger, scope = _setup(tmp_path)
    report = Auditor(workspace, ledger, scope=scope).audit()
    payload = json.loads((workspace.root / "state" / "audit.json").read_text(encoding="utf-8"))
    assert payload["verdict"] == "pass"
    assert payload["checks_run"] == report.checks_run
