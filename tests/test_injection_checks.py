"""Deterministic injection checks against a real local HTTP server."""

from __future__ import annotations

import threading
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.core.system.store import FindingsStore
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.sweep import Sweep
from vayavya.program.models import ProgramScope, RateLimits

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype="text/html"):
        raw = body.encode()
        self.send_response(status)
        for name, value in SECURITY_HEADERS.items():
            self.send_header(name, value)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        if parsed.path == "/xss":
            self._send(200, f"<html><body>{query.get('q', [''])[0]}</body></html>")
        elif parsed.path == "/sqli":
            email = query.get("email", [""])[0]
            if "'" in email:
                self._send(500, "sqlite3.OperationalError: unrecognized token", "text/plain")
            else:
                self._send(200, "ok", "text/plain")
        elif parsed.path == "/lfi":
            if "passwd" in query.get("file", [""])[0]:
                self._send(200, "root:x:0:0:root:/root:/bin/bash", "text/plain")
            else:
                self._send(200, "not found", "text/plain")
        elif parsed.path == "/ssti":
            template = query.get("template", [""])[0]
            self._send(200, "vayavya49" if "{{7*7}}" in template else escape(template))
        elif parsed.path == "/debug":
            self._send(200, '{"users":[{"password":"p","secret":"s"}]}', "application/json")
        else:
            self._send(200, "<html><body>ok</body></html>")


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://{httpd.server_address[0]}:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


async def test_injection_checkers_find_real_signals(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-inj")
    ledger.add_endpoint(method="GET", url=f"{server}/xss", params=["q"])
    ledger.add_endpoint(method="GET", url=f"{server}/sqli", params=["email"])
    ledger.add_endpoint(method="GET", url=f"{server}/lfi", params=["file"])
    ledger.add_endpoint(method="GET", url=f"{server}/ssti", params=["template"])
    ledger.add_endpoint(method="GET", url=f"{server}/debug")

    scope = ProgramScope(
        engagement="lab",
        hosts=["127.0.0.1"],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=500, concurrent=8, source="test"),
    )
    store = FindingsStore(tmp_path / "findings.db")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-inj")
    report = await sweep.run()
    assert report.deterministic_pending == 0

    classes = {finding.tags[0] for finding in store.list_findings(campaign_id="cmp-inj")}
    assert {"xss", "sqli", "lfi", "ssti", "debugpage"} <= classes
    assert ledger.test_for(1, "xss")["status"] == "confirmed"
    assert ledger.test_for(2, "sqli")["status"] == "confirmed"
    assert ledger.test_for(3, "lfi")["status"] == "confirmed"
    assert ledger.test_for(4, "ssti")["status"] == "confirmed"
    assert ledger.test_for(5, "debugpage")["status"] == "confirmed"


async def test_safe_endpoint_produces_no_injection_findings(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-safe")
    endpoint = ledger.add_endpoint(method="GET", url=f"{server}/", params=["q"])
    scope = ProgramScope(
        engagement="lab", hosts=["127.0.0.1"], paths=["."], max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=500, concurrent=8, source="test"),
    )
    store = FindingsStore(tmp_path / "findings.db")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-safe")
    await sweep.run()
    for klass in ("xss", "sqli", "lfi", "ssti", "debugpage"):
        cell = ledger.test_for(endpoint, klass)
        assert cell is not None
        assert cell["status"] == "dead"
