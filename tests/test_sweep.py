"""Deterministic sweep against a real local server.

The fixture server is a tiny deliberately-flawed app: missing security headers,
reflected CORS with credentials, an insecure cookie, and an open redirect. The
point is that every matrix cell closed here comes from an actual exchange — the
same code path a real campaign uses, minus the network.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.capabilities.ratelimit import RateLimitExhausted, RateLimiter, TokenBucket
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.sweep import Sweep, supported_classes
from vayavya.core.system.store import FindingsStore
from vayavya.program.models import ProgramScope, RateLimits

SECURE_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/secure":
            self.send_response(200)
            for name, value in SECURE_HEADERS.items():
                self.send_header(name, value)
            self.send_header("Set-Cookie", "sid=abc; Secure; HttpOnly; SameSite=Strict")
            self._body(b"secure endpoint")

        elif path == "/insecure":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "session=plainvalue")
            self._body(b"insecure endpoint")

        elif path == "/cors":
            origin = self.headers.get("Origin", "*")
            self.send_response(200)
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
            for name, value in SECURE_HEADERS.items():
                self.send_header(name, value)
            self._body(b"cors endpoint")

        elif path == "/redirect":
            target = query.get("next", ["/"])[0]
            self.send_response(302)
            self.send_header("Location", target)
            self.end_headers()

        elif path == "/hostheader":
            host = self.headers.get("Host", "")
            if host.startswith("vayavya-probe"):
                self.send_response(302)
                self.send_header("Location", f"http://{host}/login")
                self.end_headers()
            else:
                self.send_response(200)
                for name, value in SECURE_HEADERS.items():
                    self.send_header(name, value)
                self._body(b"normal")

        else:
            self.send_response(200)
            for name, value in SECURE_HEADERS.items():
                self.send_header(name, value)
            self._body(b"root")

    def _body(self, payload: bytes) -> None:
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[0], httpd.server_address[1]
    yield f"http://{host}:{port}"
    httpd.shutdown()
    httpd.server_close()


def _scope(host: str) -> ProgramScope:
    scope = ProgramScope(
        engagement="lab",
        hosts=[host],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=200, concurrent=4, source="test"),
    )
    return scope


def _setup(tmp_path, base_url: str):
    host = urlparse(base_url).hostname or ""
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-sweep")
    store = FindingsStore(tmp_path / "findings.db")
    scope = _scope(host)
    return workspace, ledger, store, scope


async def test_sweep_confirms_and_clears_deterministic_cells(tmp_path, server):
    workspace, ledger, store, scope = _setup(tmp_path, server)
    ledger.add_endpoint(method="GET", url=f"{server}/insecure", source="test")
    ledger.add_endpoint(method="GET", url=f"{server}/cors", source="test")
    ledger.add_endpoint(method="GET", url=f"{server}/redirect", source="test", params=["next"])
    ledger.add_endpoint(method="GET", url=f"{server}/secure", source="test")
    ledger.add_endpoint(method="GET", url=f"{server}/hostheader", source="test")

    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    report = await sweep.run()

    assert report.cells > 0
    assert report.terminal == report.cells, report.to_dict()
    assert report.deterministic_pending == 0
    assert report.confirmed >= 4
    assert report.findings == report.confirmed
    assert report.requests > 0

    titles = {finding.title for finding in store.list_findings(campaign_id="cmp-sweep")}
    assert any("Security headers absent" in title for title in titles)
    assert any("Permissive CORS" in title for title in titles)
    assert any("Open redirect" in title for title in titles)
    assert any("Host header injection" in title for title in titles)
    assert any("Cookie session" in title for title in titles)


async def test_secure_endpoint_is_dead_not_confirmed(tmp_path, server):
    workspace, ledger, store, scope = _setup(tmp_path, server)
    endpoint_id = ledger.add_endpoint(method="GET", url=f"{server}/secure", source="test")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    await sweep.run()

    headers_cell = ledger.test_for(endpoint_id, "headers")
    assert headers_cell is not None
    assert headers_cell["status"] == "dead"
    assert "all tracked security headers present" in headers_cell["reason"]


async def test_redirect_without_parameters_has_no_cell_at_all(tmp_path, server):
    """A class that needs parameters is not applicable to a parameterless path.

    "Not applicable" and "not tested" must not be confused: inventing a cell here
    would let a report claim redirect coverage on an endpoint that cannot redirect.
    """
    workspace, ledger, store, scope = _setup(tmp_path, server)
    endpoint_id = ledger.add_endpoint(method="GET", url=f"{server}/plain", source="test")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    await sweep.run()

    assert ledger.test_for(endpoint_id, "redirect") is None
    assert all(
        cell.vuln_class != "redirect"
        for cell in ledger.matrix()
        if cell.endpoint_id == endpoint_id
    )


async def test_cookies_skip_is_recorded_with_reason(tmp_path, server):
    workspace, ledger, store, scope = _setup(tmp_path, server)
    endpoint_id = ledger.add_endpoint(method="GET", url=f"{server}/root", source="test")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    await sweep.run()

    cell = ledger.test_for(endpoint_id, "cookies")
    assert cell is not None
    assert cell["status"] == "skipped"
    assert "no cookies" in cell["reason"]


async def test_agent_only_classes_are_left_pending(tmp_path, server):
    workspace, ledger, store, scope = _setup(tmp_path, server)
    ledger.add_endpoint(
        method="PATCH", url=f"{server}/api/user/1?name=x", params=["name"], auth=True
    )
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    await sweep.run()

    coverage = ledger.coverage()
    assert coverage["pending"] > 0, "idor/logic cells must not be closed by the sweep"
    deterministic = ledger.coverage(deterministic_only=True)
    assert deterministic["pending"] == 0


async def test_out_of_scope_endpoint_is_blocked_not_contacted(tmp_path, server):
    workspace, ledger, store, scope = _setup(tmp_path, server)
    # Same server, different hostname: the scope allows only 127.0.0.1.
    ledger.add_endpoint(method="GET", url="https://not-in-scope.test/x", source="test")
    sweep = Sweep(workspace, ledger, scope, store=store, campaign_id="cmp-sweep")
    report = await sweep.run()

    assert report.blocked > 0
    endpoint_id = ledger.endpoints()[0]["id"]
    cell = ledger.test_for(endpoint_id, "headers")
    assert cell["status"] == "blocked"
    assert "scope" in cell["reason"].lower()


def test_supported_classes_are_the_deterministic_ones():
    classes = set(supported_classes())
    assert {"headers", "cors", "cookies", "redirect", "hostheader"} <= classes
    # Judgement-heavy classes must not appear: the sweep cannot close them.
    assert "idor" not in classes
    assert "logic" not in classes


async def test_token_bucket_allows_burst_then_waits():
    bucket = TokenBucket(rate=50, burst=3)
    for _ in range(3):
        assert await bucket.acquire() == 0.0
    waited = await bucket.acquire()
    assert waited > 0


async def test_hourly_budget_is_enforced_by_the_limiter():
    limiter = RateLimiter(rps_per_host=1000, concurrent=1, per_hour=2)
    await limiter.wait("example.com")
    await limiter.wait("example.com")
    with pytest.raises(RateLimitExhausted):
        await limiter.wait("example.com")
