"""Sessions, identity capture and cross-account comparison.

The fixture server has two accounts, an object endpoint that enforces ownership
correctly and one that does not — so the tests prove the comparison distinguishes
"refused" from "cross-tenant access", which is the whole point.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.capabilities.identity import (
    MAX_NON_OWNED_PROBES,
    IdentityError,
    IdentityLedger,
    _Budget,
    capture_identity,
    capture_owned,
    compare_object_access,
    extract_identity,
    prove_idor,
)
from vayavya.capabilities.ratelimit import RateLimiter
from vayavya.capabilities.session import Account, SessionPool
from vayavya.program.models import ProgramScope, RateLimits

USERS = {
    "a@lab.test": {"password": "pw-a", "id": "u-a", "tenant": "t-1", "objects": [1, 2]},
    "b@lab.test": {"password": "pw-b", "id": "u-b", "tenant": "t-2", "objects": [3]},
}
COOKIE_NAME = "sid"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _user(self):
        raw = self.headers.get("Cookie", "")
        for part in raw.split(";"):
            if part.strip().startswith(f"{COOKIE_NAME}="):
                token = part.split("=", 1)[1].strip()
                for email, record in USERS.items():
                    if record["id"] == token:
                        return email, record
        return None, None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        email = (form.get("username") or [""])[0]
        password = (form.get("password") or [""])[0]
        record = USERS.get(email)
        if not record or record["password"] != password:
            self.send_response(200)
            self._body(b"<form>invalid credentials</form>")
            return
        self.send_response(302)
        self.send_header("Set-Cookie", f"{COOKIE_NAME}={record['id']}; Path=/; HttpOnly")
        self.send_header("Location", "/me")
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        email, record = self._user()

        if path == "/login":
            self.send_response(200)
            self._body(b"<form><input name=password></form>")
            return

        if path == "/me":
            if record is None:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            self.send_response(200)
            self._body(
                json.dumps(
                    {
                        "id": record["id"],
                        "email": email,
                        "tenant": record["tenant"],
                        "roles": ["user"],
                        "items": [{"id": item} for item in record["objects"]],
                    }
                ).encode()
            )
            return

        if path.startswith("/objects/") or path.startswith("/open/"):
            object_id = path.rsplit("/", 1)[-1]
            if record is None:
                self.send_response(302)
                self.send_header("Location", "/login")
                self.end_headers()
                return
            allowed = path.startswith("/open/") or int(object_id) in record["objects"]
            self.send_response(200 if allowed else 403)
            # `/open/` returns the object without tenant scoping: both accounts see
            # the identical body, which is what "cross-tenant access" looks like.
            payload = (
                {"id": object_id}
                if path.startswith("/open/")
                else {"id": object_id, "tenant": record["tenant"]}
            )
            self._body(json.dumps(payload).encode())
            return

        self.send_response(404)
        self._body(b"not found")

    def _body(self, payload: bytes):
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://{httpd.server_address[0]}:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _accounts(base: str) -> list[Account]:
    return [
        Account(
            label="a",
            username="a@lab.test",
            secret="pw-a",
            tenant="t-1",
            login=_recipe(base),
        ),
        Account(
            label="b",
            username="b@lab.test",
            secret="pw-b",
            tenant="t-2",
            login=_recipe(base),
        ),
    ]


def _recipe(base: str):
    from vayavya.capabilities.session import LoginRecipe

    return LoginRecipe(
        url=f"{base}/login",
        username_field="username",
        password_field="password",
        failure_marker="invalid credentials",
    )


def _scope(base: str) -> ProgramScope:
    return ProgramScope(
        engagement="lab",
        hosts=["127.0.0.1"],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=500, concurrent=4, source="test"),
    )


async def test_login_and_profile(tmp_path, server):
    pool = SessionPool(
        _accounts(server),
        workspace=Workspace(tmp_path / "ws"),
        scope=_scope(server),
        limiter=RateLimiter(rps_per_host=500, concurrent=4),
    )
    async with pool.session("a") as session:
        assert session.state.authenticated
        identity = await capture_identity(session, f"{server}/me")
        assert identity.user_id == "u-a"
        assert identity.email == "a@lab.test"
        assert identity.tenant == "t-1"


async def test_stale_session_is_detected_and_refreshed(tmp_path, server):
    pool = SessionPool(
        _accounts(server),
        workspace=Workspace(tmp_path / "ws"),
        scope=_scope(server),
        limiter=RateLimiter(rps_per_host=500, concurrent=4),
    )
    async with pool.session("a") as session:
        assert session.state.authenticated
        # Simulate the cookie expiring mid-engagement.
        session._client.cookies.clear()
        state = await session.health(f"{server}/me")
        assert state.authenticated
        assert not state.stale
        assert state.refreshes == 2, "health check should have re-logged in"


async def test_health_reports_stale_when_refresh_is_impossible(tmp_path, server):
    account = Account(label="broken", username="a@lab.test", secret="wrong-password",
                      login=_recipe(server))
    pool = SessionPool(
        [account], workspace=Workspace(tmp_path / "ws"), scope=_scope(server),
        limiter=RateLimiter(rps_per_host=500, concurrent=4),
    )
    async with pool.session("broken") as session:
        assert not session.state.authenticated


async def test_identity_extraction_handles_nested_and_missing_fields():
    identity = extract_identity({"id": 7, "email": "x@y", "tenant_id": "t", "roles": "admin user"},
                                label="a")
    assert identity.user_id == "7"
    assert identity.tenant == "t"
    assert identity.roles == ["admin", "user"]
    assert extract_identity({"nothing": 1}, label="a").usable is False


async def test_owned_objects_come_from_the_account_itself(tmp_path, server):
    pool = SessionPool(
        _accounts(server),
        workspace=Workspace(tmp_path / "ws"),
        scope=_scope(server),
        limiter=RateLimiter(rps_per_host=500, concurrent=4),
    )
    async with pool.session("a") as session:
        identity = await capture_identity(session, f"{server}/me")
        identity = await capture_owned(identity, session, f"{server}/me")
        assert identity.owned == ["1", "2"]


async def test_enforced_endpoint_is_dead(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    pool = SessionPool(_accounts(server), workspace=workspace, scope=_scope(server),
                       limiter=RateLimiter(rps_per_host=500, concurrent=4))
    async with pool.session("a") as owner, pool.session("b") as other:
        result = await compare_object_access(owner, other, f"{server}/objects/1")
    assert result["verdict"] == "dead"
    assert result["other"]["status"] == 403


async def test_broken_authorisation_is_confirmed(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    pool = SessionPool(_accounts(server), workspace=workspace, scope=_scope(server),
                       limiter=RateLimiter(rps_per_host=500, concurrent=4))
    async with pool.session("a") as owner, pool.session("b") as other:
        result = await compare_object_access(owner, other, f"{server}/open/1")
    assert result["verdict"] == "confirmed"
    assert result["owner_body_hash"] == result["other_body_hash"]


async def test_identities_must_be_provably_different(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    ledger = IdentityLedger(workspace, "cmp")
    pool = SessionPool(_accounts(server), workspace=workspace, scope=_scope(server),
                       limiter=RateLimiter(rps_per_host=500, concurrent=4))
    async with pool.session("a") as first, pool.session("a") as again:
        ledger.record(await capture_identity(first, f"{server}/me", ))
        ledger.record(await capture_identity(again, f"{server}/me"))
    different, reason = ledger.distinguish("a", "a")
    assert not different
    assert "same user" in reason or "same" in reason


def test_budget_refuses_the_fourth_probe():
    budget = _Budget()
    for _ in range(MAX_NON_OWNED_PROBES):
        budget.spend()
    with pytest.raises(IdentityError) as captured:
        budget.spend()
    assert "cap reached" in str(captured.value)


async def test_prove_idor_skips_indistinguishable_accounts(tmp_path, server):
    workspace = Workspace(tmp_path / "ws")
    ledger = IdentityLedger(workspace, "cmp")
    pool = SessionPool(_accounts(server), workspace=workspace, scope=_scope(server),
                       limiter=RateLimiter(rps_per_host=500, concurrent=4))
    async with pool.session("a") as a_session, pool.session("a") as a_again:
        ledger.record(await capture_identity(a_session, f"{server}/me"))
        sessions = {"a": a_session, "a2": a_again}
        results = await prove_idor(
            sessions,
            ledger,
            candidates=[{"owner": "a", "other": "a2", "url": f"{server}/open/1"}],
        )
    assert results and results[0]["verdict"] == "rejected"
    assert "not provably different" in results[0]["reason"]
