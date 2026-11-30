"""CVE wiring: matches become hypotheses and reach the report.

The property under test is the one that keeps the engine honest: a version match is
labelled a hypothesis everywhere it appears, and the report says reachability is
unproven rather than implying an exploitable finding.
"""

from __future__ import annotations

from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.threat import build_threat_model
from vayavya.intel.cve import IntelStore
from vayavya.reporting.campaign import build_campaign_report

FINGERPRINTS = [{"product": "nginx", "version": "1.24.0"}]


def _intel(tmp_path) -> IntelStore:
    store = IntelStore(tmp_path / "intel.db")
    store.import_normalised(
        [
            {
                "cve_id": "CVE-2024-0001",
                "product": "nginx",
                "summary": "nginx before 1.25.3 mishandles X.",
                "severity": "high",
                "cvss": 8.1,
                "published": "2024-03-04",
                "kev": True,
                "epss": 0.71,
                "ranges": [{"start": "1.18.0", "end": "1.25.3"}],
            }
        ]
    )
    return store


def test_version_match_becomes_a_labelled_hypothesis(tmp_path):
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-cve")
    model = build_threat_model(ledger, intel=_intel(tmp_path), fingerprints=FINGERPRINTS)

    assert model.cve_matches and model.cve_matches[0]["cve_id"] == "CVE-2024-0001"
    cve_hypotheses = [item for item in model.hypotheses if item.vuln_class == "cve"]
    assert cve_hypotheses
    hypothesis = cve_hypotheses[0]
    assert "CVE-2024-0001" in hypothesis.rationale
    assert "CISA KEV" in hypothesis.rationale
    assert hypothesis.severity == "high"
    assert "non-destructive" in hypothesis.test
    assert model.to_dict()["cve_matches"]


def test_fingerprints_without_an_index_are_a_blind_spot(tmp_path):
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-cve2")
    model = build_threat_model(ledger, fingerprints=FINGERPRINTS)
    assert model.cve_matches == []
    assert any("no CVE index" in spot for spot in model.blind_spots)


def test_report_renders_version_inferred_section_with_the_caveat(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-cve3")
    workspace.write_json(
        "raw/threat-model.json",
        {
            "campaign_id": "cmp-cve3",
            "hypotheses": [],
            "cve_matches": [
                {
                    "cve_id": "CVE-2024-0001",
                    "product": "nginx",
                    "version": "1.24.0",
                    "severity": "high",
                    "kev": True,
                    "epss": 0.71,
                    "published": "2024-03-04",
                    "summary": "nginx before 1.25.3 mishandles X.",
                }
            ],
            "blind_spots": [],
        },
    )

    report = build_campaign_report(workspace, "cmp-cve3", ledger=ledger)
    assert "Known vulnerabilities (version-inferred)" in report.markdown
    assert "CVE-2024-0001" in report.markdown
    assert "hypotheses from version matching" in report.markdown
    assert "has not been proven" in report.markdown
    assert report.payload["known_vulnerabilities"][0]["cve_id"] == "CVE-2024-0001"


def test_report_without_a_threat_model_has_no_section(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-none")
    report = build_campaign_report(workspace, "cmp-none", ledger=ledger)
    assert "version-inferred" not in report.markdown
    assert report.payload["known_vulnerabilities"] == []
