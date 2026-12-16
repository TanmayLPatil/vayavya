"""OpenAPI ingestion and path-template handling."""

from __future__ import annotations

from vayavya.campaign.workspace import Workspace
from vayavya.capabilities.openapi import ingest_file, ingest_spec
from vayavya.coverage.checks import _with_param, sample_url
from vayavya.coverage.ledger import Ledger

SPEC = {
    "openapi": "3.0.0",
    "paths": {
        "/users/{username}": {
            "get": {
                "parameters": [{"name": "username", "in": "path", "required": True}]
            },
            "delete": {
                "parameters": [{"name": "username", "in": "path", "required": True}]
            },
        },
        "/items": {
            "get": {
                "parameters": [{"name": "next", "in": "query"}]
            },
            "post": {},
        },
    },
}


def test_ingest_spec_registers_methods_and_parameters(tmp_path):
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-openapi")
    added = ingest_spec(ledger, __import__("json").dumps(SPEC), base_url="http://lab.test")
    assert len(added) == 4
    endpoints = {(row["method"], row["path_shape"]): row for row in ledger.endpoints()}
    assert ("GET", "/users/{username}") in endpoints
    assert endpoints[("GET", "/users/{username}")]["params"] == ["username"]
    assert endpoints[("GET", "/items")]["params"] == ["next"]
    assert endpoints[("POST", "/items")]["url"].endswith("/items")


def test_ingest_file_reads_yaml(tmp_path):
    spec = tmp_path / "openapi.yml"
    spec.write_text("openapi: 3.0.0\npaths:\n  /health:\n    get: {}\n", encoding="utf-8")
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-openapi-file")
    added = ingest_file(ledger, spec, base_url="http://lab.test")
    assert added and added[0]["path"] == "/health"


def test_path_templates_are_sampled_and_injected():
    url = "http://lab.test/users/{username}?x=1"
    assert sample_url(url) == "http://lab.test/users/1?x=1"
    assert sample_url(url, {"username": "name1"}) == "http://lab.test/users/name1?x=1"
    injected = _with_param(url, "username", "'")
    assert injected == "http://lab.test/users/%27?x=1"
    query = _with_param("http://lab.test/search", "q", "abc")
    assert query == "http://lab.test/search?q=abc"
