"""CVE matcher: version comparison, range matching, ranking, NVD import.

The fixture document is deliberately NVD-shaped, because the importer is the part
that will meet real data first, and a happy-path test on our own normal form would
not exercise it.
"""

from __future__ import annotations

import pytest

from vayavya.intel.cve import (
    Cve,
    IntelStore,
    VersionRange,
    compare_versions,
    version_tokens,
)

NVD_DOCUMENT = {
    "vulnerabilities": [
        {
            "cve": {
                "id": "CVE-2024-0001",
                "published": "2024-03-04T10:00:00.000",
                "descriptions": [
                    {"lang": "es", "value": "no importa"},
                    {"lang": "en", "value": "nginx before 1.25.3 mishandles X."},
                ],
                "metrics": {
                    "cvssMetricV31": [{"cvssData": {"baseScore": 8.1, "baseSeverity": "HIGH"}}]
                },
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {
                                        "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*",
                                        "versionStartIncluding": "1.18.0",
                                        "versionEndExcluding": "1.25.3",
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        },
        {
            "cve": {
                "id": "CVE-2025-0002",
                "published": "2025-01-09T00:00:00.000",
                "descriptions": [{"lang": "en", "value": "Exact-version defect in libx 2.0.1."}],
                "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 5.5,
                                                            "baseSeverity": "MEDIUM"}}]},
                "configurations": [
                    {"nodes": [{"cpeMatch": [
                        {"criteria": "cpe:2.3:a:vendor:libx:2.0.1:*:*:*:*:*:*:*"}
                    ]}]}
                ],
            }
        },
    ]
}


def test_version_comparison_is_numeric_not_lexical():
    assert compare_versions("1.18.10", "1.18.9") == 1
    assert compare_versions("1.18", "1.18.0") == 0
    assert compare_versions("2.0.0", "10.0.0") == -1
    assert version_tokens("1.2.3-rc1") == [(0, 1), (0, 2), (0, 3), (1, "rc"), (0, 1)]


def test_range_inclusivity():
    inclusive = VersionRange(start="1.0.0", start_inclusive=True, end="2.0.0",
                             end_inclusive=False)
    assert inclusive.contains("1.0.0")
    assert inclusive.contains("1.9.9")
    assert not inclusive.contains("2.0.0")
    assert not inclusive.contains("0.9.9")

    exclusive_start = VersionRange(start="1.0.0", start_inclusive=False, end="2.0.0",
                                   end_inclusive=True)
    assert not exclusive_start.contains("1.0.0")
    assert exclusive_start.contains("2.0.0")


def test_nvd_import_parses_product_ranges_and_severity(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    assert store.import_nvd(NVD_DOCUMENT) == 2
    assert store.count() == 2

    entries = store.for_product("nginx")
    assert entries and entries[0].cve_id == "CVE-2024-0001"
    assert entries[0].severity == "high"
    assert entries[0].cvss == pytest.approx(8.1)
    assert entries[0].published.startswith("2024-03-04")
    assert entries[0].summary.startswith("nginx before")

    exact = store.for_product("libx")
    assert exact and exact[0].affects("2.0.1")
    assert not exact[0].affects("2.0.2")


def test_matching_respects_ranges_and_reports_hypotheses(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    store.import_nvd(NVD_DOCUMENT)

    inside = store.match([{"product": "nginx", "version": "1.24.0"}])
    assert [match.cve.cve_id for match in inside] == ["CVE-2024-0001"]

    outside = store.match([{"product": "nginx", "version": "1.25.3"}])
    assert outside == []

    unknown = store.match([{"product": "apache", "version": "2.4.1"}])
    assert unknown == []


def test_ranking_prefers_kev_then_epss_then_recency(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    store.import_normalised(
        [
            {"cve_id": "CVE-2023-0001", "product": "app", "severity": "high",
             "published": "2023-01-01", "epss": 0.10, "kev": False,
             "ranges": [{"start": "1.0", "end": "9.0"}]},
            {"cve_id": "CVE-2022-0002", "product": "app", "severity": "critical",
             "published": "2022-01-01", "epss": 0.30, "kev": True,
             "ranges": [{"start": "1.0", "end": "9.0"}]},
            {"cve_id": "CVE-2024-0003", "product": "app", "severity": "medium",
             "published": "2024-06-01", "epss": 0.90, "kev": False,
             "ranges": [{"start": "1.0", "end": "9.0"}]},
        ]
    )
    matches = store.match([{"product": "app", "version": "2.0"}])
    assert [match.cve.cve_id for match in matches] == [
        "CVE-2022-0002",  # KEV first regardless of EPSS
        "CVE-2024-0003",  # then highest EPSS
        "CVE-2023-0001",
    ]


def test_upsert_is_idempotent(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    store.import_nvd(NVD_DOCUMENT)
    store.import_nvd(NVD_DOCUMENT)
    assert store.count() == 2


def test_recent_orders_by_publication(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    store.import_nvd(NVD_DOCUMENT)
    assert store.recent(limit=1)[0].cve_id == "CVE-2025-0002"


def test_entries_without_a_product_are_skipped(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    payload = {"vulnerabilities": [{"cve": {"id": "CVE-2024-9999",
                                            "descriptions": [{"lang": "en", "value": "x"}]}}]}
    assert store.import_nvd(payload) == 0
    assert store.count() == 0


def test_a_manual_entry_round_trips(tmp_path):
    store = IntelStore(tmp_path / "intel.db")
    store.upsert([Cve(cve_id="CVE-2026-0001", product="thing", summary="s",
                      severity="high", cvss=7.5, published="2026-01-01",
                      ranges=[VersionRange(start="1.0", end="1.1")])])
    entry = store.for_product("thing")[0]
    assert entry.cve_id == "CVE-2026-0001"
    assert entry.affects("1.0.5")
