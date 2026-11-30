"""Recon: scope filtering happens before storage, and never after contact.

Every fixture scanner here deliberately returns something the brief excludes —
a sibling host, a third-party URL — because that is what real scanners do, and the
pipeline's job is to notice.
"""

from __future__ import annotations

import json
import sys

import pytest

from vayavya.capabilities.recon import Recon
from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger
from vayavya.program.models import ProgramScope

from helpers import scanner_script, scanner_settings

BRIEF = """
In scope:
- example.com
- "*.example.com"
Out of scope:
- blog.example.com
"""


@pytest.fixture(autouse=True)
def _no_real_binaries(monkeypatch):
    """Recon tests must only ever run the fake scanners they write themselves."""
    monkeypatch.setenv("VAYAVYA_DISABLE_DISCOVERY", "1")


def _scope() -> ProgramScope:
    from vayavya.program.files import program_from_brief

    program, _ = program_from_brief(BRIEF, platform="custom", handle="example")
    return program.to_scope()


def _recon(tmp_path, scripts: dict[str, str]) -> tuple[Recon, Ledger, Workspace]:
    binaries = {}
    for name, body in scripts.items():
        script = scanner_script(tmp_path, name, body)
        binaries[name] = [sys.executable, str(script)]
    settings = scanner_settings(tmp_path, binaries)
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-recon")
    return Recon(workspace, ledger, scope=_scope(), settings=settings), ledger, workspace


async def test_subdomains_out_of_scope_are_recorded_but_not_stored_as_targets(tmp_path):
    recon, ledger, workspace = _recon(
        tmp_path,
        {
            "subfinder": """
                print("api.example.com")
                print("blog.example.com")
                print("evil.test")
            """
        },
    )
    found = await recon.subdomains("example.com")

    values = {item.value: item.in_scope for item in found}
    assert values == {
        "api.example.com": True,
        "blog.example.com": False,
        "evil.test": False,
    }

    in_scope = [row["value"] for row in ledger.assets(scope_status="in_scope")]
    assert in_scope == ["api.example.com"]

    refused = workspace.read_jsonl("raw/out-of-scope.jsonl")
    assert {row["value"] for row in refused} == {"blog.example.com", "evil.test"}
    reasons = {row["value"]: row["reason"] for row in refused}
    assert all(reasons.values()), "a refusal without a reason is not auditable"
    assert "excluded" in reasons["blog.example.com"]
    assert "not in scope" in reasons["evil.test"]


async def test_no_scope_means_nothing_is_authorised(tmp_path):
    binaries = {
        "subfinder": [
            sys.executable,
            str(scanner_script(tmp_path, "subfinder", 'print("api.example.com")')),
        ]
    }
    settings = scanner_settings(tmp_path, binaries)
    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp")
    recon = Recon(workspace, ledger, scope=None, settings=settings)

    found = await recon.subdomains("example.com")
    assert found and found[0].in_scope is False
    assert ledger.assets(scope_status="in_scope") == []


async def test_dnsx_json_is_parsed_into_hosts_and_addresses(tmp_path):
    recon, ledger, _ = _recon(
        tmp_path,
        {
            "dnsx": """
                import json
                print(json.dumps({"host": "api.example.com", "a": ["203.0.113.10"]}))
                print(json.dumps({"host": "evil.test", "a": ["198.51.100.9"]}))
            """
        },
    )
    found = await recon.resolve(["api.example.com", "evil.test"])

    kinds = {(item.kind, item.value): item.in_scope for item in found}
    assert kinds[("host", "api.example.com")] is True
    assert kinds[("host", "evil.test")] is False
    # An IP is its own asset and is scope-checked on its own merits.
    assert any(kind == "ip" for kind, _ in kinds)


async def test_httpx_records_endpoints_only_for_in_scope_urls(tmp_path):
    recon, ledger, _ = _recon(
        tmp_path,
        {
            "httpx": """
                import json
                print(json.dumps({"url": "https://api.example.com/health",
                                  "status_code": 200, "title": "ok",
                                  "tech": ["fastapi"], "content_type": "text/html"}))
                print(json.dumps({"url": "https://third.party.test/x",
                                  "status_code": 200, "title": "nope"}))
            """
        },
    )
    found = await recon.probe(["api.example.com"])

    assert found[0].in_scope is True
    assert found[0].extra["tech"] == "fastapi"
    assert found[1].in_scope is False

    endpoints = ledger.endpoints()
    assert [row["path_shape"] for row in endpoints] == ["/health"]
    assert endpoints[0]["status"] == 200


async def test_gau_history_is_deduped_by_shape_and_scope_filtered(tmp_path):
    recon, ledger, _ = _recon(
        tmp_path,
        {
            "gau": """
                print("https://app.example.com/events/1")
                print("https://app.example.com/events/2")
                print("https://app.example.com/search?q=x&page=2")
                print("https://someone-else.test/leak")
            """
        },
    )
    found = await recon.history("example.com")

    assert any(not item.in_scope for item in found)
    shapes = [row["path_shape"] for row in ledger.endpoints()]
    assert shapes.count("/events/{id}") == 1
    assert "/search" in shapes
    search = next(row for row in ledger.endpoints() if row["path_shape"] == "/search")
    assert search["params"] == ["page", "q"]


async def test_probe_carries_programme_rate_limits_into_argv(tmp_path):
    recorder = tmp_path / "argv.json"
    recon, _, _ = _recon(
        tmp_path,
        {
            "httpx": f"""
                import json, sys
                open(r"{recorder}", "w").write(json.dumps(sys.argv[1:]))
                print(json.dumps({{"url": "https://api.example.com/", "status_code": 200}}))
            """
        },
    )
    await recon.probe(["api.example.com"])
    argv = json.loads(recorder.read_text(encoding="utf-8"))
    assert "-rl" in argv
    assert "-t" in argv


async def test_scanner_failure_yields_no_discoveries(tmp_path):
    recon, _, _ = _recon(
        tmp_path,
        {
            "subfinder": """
                import sys
                sys.exit(3)
            """
        },
    )
    assert await recon.subdomains("example.com") == []


async def test_matrix_after_recon_is_pending_not_complete(tmp_path):
    recon, ledger, _ = _recon(
        tmp_path,
        {"subfinder": 'print("api.example.com")'},
    )
    await recon.subdomains("example.com")
    ledger.add_endpoint(method="GET", url="https://api.example.com/health")
    coverage = ledger.coverage()
    assert coverage["cells"] > 0
    assert coverage["pending"] == coverage["cells"]
    assert coverage["complete"] is False
