"""Flow runner: create objects as a specific account, with evidence.

The fixture server is a tiny CRUD app with a CSRF token, so the tests cover the
three things that actually break: token extraction, variable substitution, and the
expectation checks that stop a failed creation from being recorded as success.
"""

from __future__ import annotations

import json
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.capabilities.flows import Flow, FlowError, FlowRunner, _extract, _substitute
from vayavya.capabilities.ratelimit import RateLimiter
from vayavya.capabilities.session import Account, LoginRecipe, SessionPool
from vayavya.program.models import ProgramScope, RateLimits

TOKEN = "csrf-token-123"
ITEMS: dict[str, dict[str, str]] = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _user(self):
        for part in self.headers.get("Cookie", "").split(";"):
            if part.strip().startswith("sid="):
                return part.split("=", 1)[1].strip()
        return None

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(length).decode("utf-8"))
        user = self._user()
        if self.path == "/login":
            email = (form.get("username") or [""])[0]
            self.send_response(302)
            self.send_header("Set-Cookie", f"sid={email}; Path=/")
            self.send_header("Location", "/items/new")
            self.end_headers()
            return
        if self.path == "/items":
            if (form.get("csrf_token") or [""])[0] != TOKEN:
                self.send_response(403)
                self._body({"error": "bad csrf"})
                return
            item_id = uuid.uuid4().hex[:8]
            ITEMS[item_id] = {"name": (form.get("name") or [""])[0], "owner": user}
            self.send_response(201)
            self._body({"id": item_id, "name": ITEMS[item_id]["name"]})
            return
        self.send_response(404)
        self._body({"error": "not found"})

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/items/new":
            self.send_response(200)
            self._body_html(f'<form><input name="csrf_token" value="{TOKEN}"></form>')
            return
        if path.startswith("/items/"):
            item_id = path.rsplit("/", 1)[-1]
            item = ITEMS.get(item_id)
            if item is None:
                self.send_response(404)
                self._body({"error": "missing"})
                return
            self.send_response(200)
            self._body(item)
            return
        self.send_response(200)
        self._body_html("<html>ok</html>")

    def _body(self, payload):
        raw = json.dumps(payload).encode()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _body_html(self, text: str):
        raw = text.encode()
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture()
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://{httpd.server_address[0]}:{httpd.server_address[1]}"
    httpd.shutdown()
    httpd.server_close()


def _scope(base: str) -> ProgramScope:
    return ProgramScope(
        engagement="lab", hosts=["127.0.0.1"], paths=["."], max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=500, concurrent=4, source="test"),
    )


CREATE_FLOW = {
    "name": "create-item",
    "steps": [
        {
            "name": "form",
            "method": "GET",
            "url": "{base}/items/new",
            "extract": {"token": 'name="csrf_token" value="([^"]+)"'},
        },
        {
            "name": "create",
            "method": "POST",
            "url": "{base}/items",
            "data": {"name": "vayavya-{{uuid}}", "csrf_token": "{{token}}"},
            "extract": {"item_id": "json:id"},
            "expect_status": [201],
        },
    ],
}


async def _session(tmp_path, base: str, label: str = "a"):
    account = Account(
        label=label, username=f"{label}@lab.test", secret="x",
        login=LoginRecipe(url=f"{base}/login", username_field="username",
                          password_field="password"),
    )
    pool = SessionPool(
        [account], workspace=Workspace(tmp_path / "ws"), scope=_scope(base),
        limiter=RateLimiter(rps_per_host=500, concurrent=4),
    )
    return pool.session(label)


async def test_flow_creates_an_object_for_the_account(tmp_path, server):
    flow = Flow.from_dict({**CREATE_FLOW, "steps": [
        {**step, "url": step["url"].replace("{base}", server)} for step in CREATE_FLOW["steps"]
    ]})
    runner = FlowRunner(Workspace(tmp_path / "ws"))
    async with await _session(tmp_path, server) as session:
        result = await runner.run(flow, session)

    assert result.ok
    assert "item_id" in result.variables
    item_id = result.variables["item_id"]
    assert ITEMS[item_id]["owner"] == "a@lab.test"
    assert [step["step"] for step in result.steps] == ["form", "create"]

    ledger = Workspace(tmp_path / "ws").read_jsonl("raw/flows.jsonl")
    assert ledger and ledger[-1]["variables"]["item_id"] == item_id


async def test_flow_for_a_second_account_creates_a_separate_object(tmp_path, server):
    runner = FlowRunner(Workspace(tmp_path / "ws"))
    created = {}
    for label in ("a", "b"):
        flow = Flow.from_dict({**CREATE_FLOW, "steps": [
            {**step, "url": step["url"].replace("{base}", server)}
            for step in CREATE_FLOW["steps"]
        ]})
        async with await _session(tmp_path, server, label) as session:
            result = await runner.run(flow, session)
        created[label] = result.variables["item_id"]

    assert created["a"] != created["b"]
    assert ITEMS[created["a"]]["owner"] == "a@lab.test"
    assert ITEMS[created["b"]]["owner"] == "b@lab.test"


async def test_missing_expectation_is_a_loud_failure(tmp_path, server):
    flow = Flow.from_dict({
        "name": "strict",
        "steps": [
            {"name": "create", "method": "POST", "url": f"{server}/items",
             "data": {"name": "x", "csrf_token": "wrong"}, "expect_status": [201]},
        ],
    })
    runner = FlowRunner(Workspace(tmp_path / "ws"))
    async with await _session(tmp_path, server) as session:
        with pytest.raises(FlowError) as captured:
            await runner.run(flow, session)
    assert "expected status" in str(captured.value)


async def test_extraction_failure_names_the_step_and_variable(tmp_path, server):
    flow = Flow.from_dict({
        "name": "bad-extract",
        "steps": [
            {"name": "create", "method": "POST", "url": f"{server}/items",
             "data": {"name": "x", "csrf_token": TOKEN}, "extract": {"nope": "json:missing.key"}},
        ],
    })
    runner = FlowRunner(Workspace(tmp_path / "ws"))
    async with await _session(tmp_path, server) as session:
        with pytest.raises(FlowError) as captured:
            await runner.run(flow, session)
    assert "nope" in str(captured.value)
    assert "form probably changed" in str(captured.value)


def test_substitution_supports_builtins_and_unknowns_stay_literal():
    values = {"token": "abc"}
    rendered = _substitute("{{token}}-{{uuid}}", values)
    assert rendered.startswith("abc-")
    import re as _re

    assert _re.fullmatch(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", rendered[4:]
    ), rendered
    assert _substitute("{{missing}}", values) == "{{missing}}"
    assert _substitute("{{rand:4}}", values).isdigit()


def test_extraction_supports_json_paths_and_regexes():
    payload = '{"item": {"id": 42, "tags": ["x"]}}'
    assert _extract(payload, "json:item.id") == "42"
    assert _extract(payload, "json:item.tags.0") == "x"
    assert _extract(payload, "json:item.missing") is None
    assert _extract("<a href='/x/7'>", r"href='/x/(\d+)'") == "7"
    assert _extract("nothing", r"(\d+)") is None


def test_flow_validation_rejects_an_empty_flow():
    problems = Flow(name="empty").validate()
    assert problems and "no steps" in problems[0]
