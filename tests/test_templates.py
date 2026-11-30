"""Nuclei sweep: safety denylist, ledger integration, and honest failure.

A fake nuclei emits fixed JSONL so the pipeline — target selection, exclusion
flags, cell mapping, finding creation, blocked-on-failure — is what is tested,
without needing the real scanner or a network.
"""

from __future__ import annotations

import json
import sys

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.capabilities.ratelimit import RateLimiter
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.templates import FORBIDDEN_TAGS, NucleiSweep, parse_jsonl
from vayavya.core.system.store import FindingsStore
from vayavya.program.models import ProgramScope, RateLimits

from helpers import scanner_script, scanner_settings

HIT = {
    "template-id": "CVE-2024-1234",
    "info": {
        "name": "Example RCE detector",
        "severity": "high",
        "tags": ["cve", "rce", "sqli"],
    },
    "host": "https://api.lab.test",
    "matched-at": "https://api.lab.test/v1/search?q=1",
    "matcher-name": "word",
    "extracted-results": ["root:x:0:0"],
}


@pytest.fixture(autouse=True)
def _no_real_binaries(monkeypatch):
    monkeypatch.setenv("VAYAVYA_DISABLE_DISCOVERY", "1")


def _setup(tmp_path, *, script_body: str | None = None, disable: bool = False):
    binaries: dict[str, object] = {}
    if disable:
        binaries["nuclei"] = None
    elif script_body is not None:
        script = scanner_script(tmp_path, "nuclei", script_body)
        binaries["nuclei"] = [sys.executable, str(script)]
    settings = scanner_settings(tmp_path, binaries)  # type: ignore[arg-type]

    workspace = Workspace(tmp_path / "ws")
    ledger = Ledger(workspace, "cmp-nuclei")
    store = FindingsStore(tmp_path / "findings.db")
    scope = ProgramScope(
        engagement="lab",
        hosts=["api.lab.test"],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=3, concurrent=2, source="test"),
    )
    return workspace, ledger, store, scope, settings


def test_parse_jsonl_tolerates_junk_and_string_tags():
    text = json.dumps(HIT) + "\n" + "not json\n" + json.dumps(
        {"template-id": "x", "info": {"tags": "cors,exposure", "severity": "low"}, "matched-at": "https://a/"}
    )
    hits = parse_jsonl(text)
    assert len(hits) == 2
    assert hits[0].tags == ["cve", "rce", "sqli"]
    assert hits[1].tags == ["cors", "exposure"]
    assert hits[1].severity == "low"


async def test_forbidden_tags_and_rate_limits_are_always_in_argv(tmp_path):
    argv_file = tmp_path / "argv.json"
    script = f"""
import json, sys
open(r"{argv_file}", "w").write(json.dumps(sys.argv[1:]))
sys.stdin.read()
"""
    workspace, ledger, store, scope, settings = _setup(tmp_path, script_body=script)
    ledger.add_endpoint(method="GET", url="https://api.lab.test/v1/search?q=1", params=["q"])

    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    await sweep.run()

    argv = json.loads(argv_file.read_text(encoding="utf-8"))
    assert "-exclude-tags" in argv
    excluded = argv[argv.index("-exclude-tags") + 1].split(",")
    for tag in FORBIDDEN_TAGS:
        assert tag in excluded
    assert argv[argv.index("-rl") + 1] == "3"
    assert argv[argv.index("-c") + 1] == "2"


async def test_a_firing_template_closes_the_cell_and_records_a_finding(tmp_path):
    body = f"""
import json, sys
sys.stdin.read()
print(json.dumps({HIT!r}))
"""
    workspace, ledger, store, scope, settings = _setup(tmp_path, script_body=body)
    endpoint_id = ledger.add_endpoint(
        method="GET", url="https://api.lab.test/v1/search?q=1", params=["q"]
    )

    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    report = await sweep.run()

    assert report.hits == 1
    assert report.confirmed_cells == 1
    assert report.findings == 1

    cell = ledger.test_for(endpoint_id, "sqli")
    assert cell["status"] == "confirmed"
    assert "CVE-2024-1234" in cell["reason"]

    findings = store.list_findings(campaign_id="cmp-nuclei")
    assert findings and findings[0].severity.value == "high"
    assert findings[0].evidence and "api.lab.test" in findings[0].evidence[0].ref


async def test_missing_scanner_blocks_cells_instead_of_marking_them_dead(tmp_path):
    workspace, ledger, store, scope, settings = _setup(tmp_path, disable=True)
    endpoint_id = ledger.add_endpoint(
        method="GET", url="https://api.lab.test/v1/search?q=1", params=["q"]
    )

    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    report = await sweep.run()

    assert report.error
    assert report.blocked_cells > 0
    cell = ledger.test_for(endpoint_id, "sqli")
    assert cell is not None
    assert cell["status"] == "blocked"
    assert "nuclei" in cell["reason"]


async def test_scanner_failure_is_blocked_with_the_reason(tmp_path):
    body = """
import sys
sys.stdin.read()
sys.stderr.write("template download failed")
sys.exit(2)
"""
    workspace, ledger, store, scope, settings = _setup(tmp_path, script_body=body)
    ledger.add_endpoint(method="GET", url="https://api.lab.test/x?y=1", params=["y"])

    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    report = await sweep.run()
    assert "exited 2" in report.error
    assert report.blocked_cells > 0


async def test_unmappable_template_still_becomes_a_finding(tmp_path):
    hit = {
        "template-id": "tech-detect",
        "info": {"name": "Technology detection", "severity": "info", "tags": ["tech"]},
        "matched-at": "https://api.lab.test/v1/search?q=1",
    }
    body = f"""
import json, sys
sys.stdin.read()
print(json.dumps({hit!r}))
"""
    workspace, ledger, store, scope, settings = _setup(tmp_path, script_body=body)
    ledger.add_endpoint(method="GET", url="https://api.lab.test/v1/search?q=1", params=["q"])

    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    report = await sweep.run()

    assert report.confirmed_cells == 0
    assert report.unmapped == 1
    assert report.findings == 1


async def test_no_targets_is_reported_not_silently_successful(tmp_path):
    workspace, ledger, store, scope, settings = _setup(tmp_path, disable=True)
    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    report = await sweep.run()
    assert report.targets == 0
    assert "no in-scope endpoints" in report.error


def test_targets_are_unique_hosts_not_every_endpoint(tmp_path):
    workspace, ledger, store, scope, settings = _setup(tmp_path, disable=True)
    ledger.add_endpoint(method="GET", url="https://api.lab.test/a")
    ledger.add_endpoint(method="GET", url="https://api.lab.test/b")
    sweep = NucleiSweep(workspace, ledger, scope, settings=settings, store=store,
                        campaign_id="cmp-nuclei")
    assert sweep.targets() == ["https://api.lab.test/"]
    _ = RateLimiter
