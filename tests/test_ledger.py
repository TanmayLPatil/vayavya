"""Coverage ledger: uniqueness, applicability, and the completion rule.

The tests here are the ones that stop the two failure modes the plan was written
against: the same endpoint being tested over and over, and a phase declaring
itself complete while most of the matrix is untouched.
"""

from __future__ import annotations

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger, path_shape


@pytest.fixture()
def ledger(tmp_path) -> Ledger:
    return Ledger(Workspace(tmp_path / "ws"), "cmp-test")


def test_path_shape_normalises_identifiers():
    assert path_shape("https://a.test/api/events/123") == "/api/events/{id}"
    assert path_shape("https://a.test/api/events/123/attendees/456") == (
        "/api/events/{id}/attendees/{id}"
    )
    assert (
        path_shape("https://a.test/files/3f2504e0-4f89-11d3-9a0c-0305e82c3301")
        == "/files/{uuid}"
    )
    assert path_shape("https://a.test/x/0123456789abcdef0123") == "/x/{hex}"
    assert path_shape("https://a.test/") == "/"


def test_endpoints_are_unique_by_method_and_shape(ledger):
    first = ledger.add_endpoint(method="GET", url="https://a.test/api/events/1")
    second = ledger.add_endpoint(method="GET", url="https://a.test/api/events/2")
    third = ledger.add_endpoint(method="POST", url="https://a.test/api/events/1")
    assert first == second, "the same shape must not create a second row"
    assert third != first, "a different method is a different endpoint"


def test_assets_are_unique_and_scope_tagged(ledger):
    assert ledger.add_asset("host", "api.test") is True
    assert ledger.add_asset("host", "api.test") is False
    ledger.record_out_of_scope("evil.test", kind="host", reason="not in scope", source="dnsx")
    in_scope = ledger.assets(scope_status="in_scope")
    out = ledger.assets(scope_status="out_of_scope")
    assert [row["value"] for row in in_scope] == ["api.test"]
    assert [row["value"] for row in out] == ["evil.test"]


def test_out_of_scope_discoveries_are_logged_as_artifacts(ledger):
    ledger.record_out_of_scope("evil.test", kind="host", reason="not in scope", source="dnsx")
    rows = ledger.workspace.read_jsonl("raw/out-of-scope.jsonl")
    assert rows[0]["value"] == "evil.test"
    assert rows[0]["reason"] == "not in scope"


def test_repeated_out_of_scope_discovery_is_logged_once(ledger):
    assert ledger.record_out_of_scope(
        "10.0.0.9", kind="ip", reason="no authorised network", source="dnsx"
    ) is True
    assert ledger.record_out_of_scope(
        "10.0.0.9", kind="ip", reason="no authorised network", source="dnsx"
    ) is False
    rows = ledger.workspace.read_jsonl("raw/out-of-scope.jsonl")
    assert len(rows) == 1


def test_matrix_only_contains_applicable_cells(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    cells = {cell.vuln_class for cell in ledger.matrix() if cell.endpoint_id == endpoint_id}
    # No parameters, so parameter-driven classes must not appear at all.
    assert "sqli" not in cells
    assert "xss" not in cells
    assert "ssrf" not in cells
    # Deterministic content classes still apply.
    assert "headers" in cells
    assert "cors" in cells


def test_parameterised_endpoint_gets_injection_cells(ledger):
    ledger.add_endpoint(
        method="GET", url="https://a.test/search?q=x", params=["q"]
    )
    cells = {cell.vuln_class for cell in ledger.matrix()}
    assert {"xss", "sqli", "ssti", "ssrf", "redirect"} <= cells


def test_authenticated_endpoints_get_access_control_cells(ledger):
    ledger.add_endpoint(
        method="PATCH", url="https://a.test/api/users/1", params=["email"], auth=True
    )
    cells = {cell.vuln_class for cell in ledger.matrix()}
    assert {"idor", "authz", "massassign", "csrf"} <= cells


def test_unauthenticated_endpoint_does_not_get_idor(ledger):
    ledger.add_endpoint(method="GET", url="https://a.test/api/users/1?x=1", params=["x"])
    assert "idor" not in {cell.vuln_class for cell in ledger.matrix()}


def test_completion_requires_every_applicable_cell(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    coverage = ledger.coverage()
    assert coverage["complete"] is False
    assert coverage["pending"] == coverage["cells"]

    for cell in list(ledger.matrix()):
        ledger.record_test(endpoint_id, cell.vuln_class, "dead", reason="checked")
    coverage = ledger.coverage()
    assert coverage["complete"] is True
    assert coverage["pending"] == 0


def test_one_pending_cell_blocks_completion(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    cells = ledger.matrix()
    for cell in cells[:-1]:
        ledger.record_test(endpoint_id, cell.vuln_class, "dead", reason="checked")
    assert ledger.coverage()["complete"] is False
    assert ledger.coverage()["pending"] == 1


def test_skip_without_a_reason_is_refused(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    with pytest.raises(ValueError) as captured:
        ledger.record_test(endpoint_id, "headers", "skipped")
    assert "reason" in str(captured.value)


def test_unknown_status_is_refused(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    with pytest.raises(ValueError):
        ledger.record_test(endpoint_id, "headers", "probably-fine")


def test_retest_updates_instead_of_duplicating(ledger):
    endpoint_id = ledger.add_endpoint(method="GET", url="https://a.test/health")
    ledger.record_test(endpoint_id, "headers", "partial", reason="first pass")
    ledger.record_test(endpoint_id, "headers", "dead", reason="second pass")
    rows = [
        cell for cell in ledger.matrix()
        if cell.endpoint_id == endpoint_id and cell.vuln_class == "headers"
    ]
    assert len(rows) == 1
    assert rows[0].status == "dead"
    assert rows[0].reason == "second pass"


def test_matrix_artifact_is_written(ledger):
    ledger.add_endpoint(method="GET", url="https://a.test/health")
    path = ledger.write_matrix()
    assert path.exists()
    import json

    payload = json.loads(path.read_text(encoding="utf-8"))
    assert payload["coverage"]["cells"] > 0
    assert payload["cells"][0]["class"]


def test_summary_shape(ledger):
    ledger.add_endpoint(method="GET", url="https://a.test/health")
    summary = ledger.summary()
    assert summary["endpoints"] == 1
    assert summary["coverage"]["cells"] > 0
    assert summary["assets"] == 0


def test_ledger_survives_a_new_instance(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    first = Ledger(workspace, "cmp-test")
    first.add_endpoint(method="GET", url="https://a.test/health")
    second = Ledger(workspace, "cmp-test")
    assert len(second.endpoints()) == 1
