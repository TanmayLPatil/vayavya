"""HTTP surface: the console's contract, and the guarantees behind it.

These tests use FastAPI's TestClient against a real app object, so routing,
validation, error codes and the attestation gate are exercised the same way the
browser exercises them.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from vayavya.server.app import create_app

from helpers import write_config

CONFIG = """
backend: manual
default_profile: test
providers:
  test: { type: mock }
"""

BRIEF = """
In scope:
- lab.test
- "*.lab.test"
Out of scope:
- blog.lab.test
Out of scope vulnerabilities:
- Self-XSS
Rate limits: 2 requests per second.
"""


@pytest.fixture()
def client(tmp_path):
    settings = write_config(tmp_path, CONFIG)
    return TestClient(create_app(settings))


def _parsed(client) -> dict:
    response = client.post(
        "/api/program/parse",
        json={"text": BRIEF, "platform": "custom", "handle": "lab"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_health_reports_state(client):
    payload = client.get("/api/health").json()
    assert payload["ok"] is True
    assert "campaigns" in payload


def test_empty_campaign_list(client):
    assert client.get("/api/campaigns").json() == []


def test_parsing_a_brief_returns_a_draft_and_writes_nothing(client, tmp_path):
    payload = _parsed(client)
    assert payload["program"]["handle"] == "lab"
    assert "*.lab.test" in payload["parse"]["in_scope"]["domains"]
    assert "blog.lab.test" in payload["parse"]["out_of_scope"]["domains"]
    # Nothing was created: a preview must not authorise anything.
    assert client.get("/api/campaigns").json() == []


def test_creating_a_campaign_requires_attestation(client):
    program = _parsed(client)["program"]
    response = client.post(
        "/api/campaigns",
        json={"program": program, "operator": "operator", "authorised": False, "name": "lab"},
    )
    assert response.status_code == 400
    assert "attestation" in response.json()["detail"]


def test_creating_a_campaign_writes_frozen_scope_and_state(client):
    program = _parsed(client)["program"]
    response = client.post(
        "/api/campaigns",
        json={"program": program, "operator": "operator", "authorised": True, "name": "lab"},
    )
    assert response.status_code == 200, response.text
    payload = response.json()
    campaign_id = payload["campaign"]["id"]

    listed = client.get("/api/campaigns").json()
    assert any(item["id"] == campaign_id for item in listed)

    detail = client.get(f"/api/campaigns/{campaign_id}").json()
    assert detail["state"]["id"] == campaign_id
    assert len(detail["state"]["phases"]) == 10
    assert detail["coverage"] == {}
    assert detail["endpoints"] == 0

    from pathlib import Path

    workspace = Path(payload["workspace"])
    assert (workspace / "program.yaml").exists()
    assert (workspace / "scope.yaml").exists()
    assert (workspace / "state.json").exists()


def test_unknown_campaign_is_404(client):
    assert client.get("/api/campaigns/cmp-nope").status_code == 404
    assert client.get("/api/campaigns/cmp-nope/matrix").json() == []


def test_audit_without_a_ledger_is_404(client):
    program = _parsed(client)["program"]
    campaign_id = client.post(
        "/api/campaigns",
        json={"program": program, "operator": "t", "authorised": True, "name": "lab"},
    ).json()["campaign"]["id"]
    assert client.get(f"/api/campaigns/{campaign_id}/audit").status_code == 404


def test_tools_page_lists_backends_and_tools(client):
    payload = client.get("/api/tools").json()
    names = {tool["name"] for tool in payload["tools"]}
    assert {"scope_check", "artifact_write"} <= names
    backends = {backend["name"] for backend in payload["backends"]}
    assert "api" in backends and "manual" in backends


def test_static_console_is_served(client):
    index = client.get("/")
    assert index.status_code == 200
    assert "Vayavya" in index.text
    script = client.get("/ui/app.js")
    assert script.status_code == 200
    assert "renderCampaigns" in script.text


def test_token_guard_rejects_unauthenticated_requests(tmp_path):
    settings = write_config(tmp_path, CONFIG)
    guarded = TestClient(create_app(settings, token="secret"))
    assert guarded.get("/api/campaigns").status_code == 401
    allowed = guarded.get("/api/campaigns", headers={"Authorization": "Bearer secret"})
    assert allowed.status_code == 200
    # Health stays open so a monitor can probe without the token.
    assert guarded.get("/api/health").status_code == 200


def test_invalid_body_is_a_validation_error(client):
    response = client.post("/api/program/parse", json={"text": ""})
    assert response.status_code == 422
