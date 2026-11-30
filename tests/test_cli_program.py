"""CLI: programme ingestion, attestation, scope and campaign creation.

The ordering matters and is asserted: nothing may create a campaign before an
attestation exists, and nothing may be in scope merely because it was discovered.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vayavya.cli import app

runner = CliRunner()

BRIEF = """\
In scope:
- *.example.com
- example.com
- https://api.example.com/v1/*
Out of scope:
- admin.example.com
Out of scope vulnerabilities:
- Self-XSS
- Clickjacking
Rate limits: 2 requests per second.
"""


@pytest.fixture()
def brief_file(tmp_path: Path) -> Path:
    path = tmp_path / "brief.md"
    path.write_text(BRIEF, encoding="utf-8")
    return path


def test_program_import_writes_a_reviewable_draft(tmp_path, brief_file):
    out = tmp_path / "program.yaml"
    result = runner.invoke(
        app,
        [
            "program", "import", str(brief_file),
            "--platform", "yeswehack",
            "--handle", "example",
            "--out", str(out),
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    payload = json.loads(result.output.strip())
    assert "*.example.com" in payload["in_scope"]["domains"]
    assert out.exists()

    text = out.read_text(encoding="utf-8")
    assert "example" in text
    # Nothing is authorised until a human attests.
    assert "authorised: false" in text


def test_program_import_refuses_an_unparseable_brief(tmp_path):
    blank = tmp_path / "blank.md"
    blank.write_text("Log in to view this programme.", encoding="utf-8")
    result = runner.invoke(
        app, ["program", "import", str(blank), "--out", str(tmp_path / "p.yaml")]
    )
    assert result.exit_code == 1
    assert "no in-scope assets" in result.output


def test_attestation_requires_explicit_confirmation(tmp_path, brief_file):
    out = tmp_path / "program.yaml"
    runner.invoke(app, ["program", "import", str(brief_file), "--handle", "example",
                        "--out", str(out)])

    refused = runner.invoke(app, ["program", "attest", "-f", str(out), "-o", "operator"])
    assert refused.exit_code == 1
    assert "--confirm" in refused.output

    accepted = runner.invoke(
        app, ["program", "attest", "-f", str(out), "-o", "operator", "--confirm", "--json"]
    )
    assert accepted.exit_code == 0
    payload = json.loads(accepted.output.strip())
    assert payload["valid"] is True
    assert payload["attestation"]["operator"] == "operator"


def test_campaign_creation_requires_attestation(tmp_path, brief_file):
    program = tmp_path / "program.yaml"
    runner.invoke(app, ["program", "import", str(brief_file), "--handle", "example",
                        "--out", str(program)])

    blocked = runner.invoke(
        app, ["campaign", "new", "-p", str(program), "--root", str(tmp_path / "campaigns")]
    )
    assert blocked.exit_code == 1
    assert "not attested" in blocked.output

    runner.invoke(app, ["program", "attest", "-f", str(program), "-o", "operator", "--confirm"])
    created = runner.invoke(
        app,
        ["campaign", "new", "-p", str(program), "--root", str(tmp_path / "campaigns"), "--json"],
    )
    assert created.exit_code == 0, created.output
    payload = json.loads(created.output.strip())
    campaign_id = payload["campaign"]["id"]
    assert campaign_id.startswith("cmp-example-")
    workspace = Path(payload["workspace"])
    assert (workspace / "program.yaml").exists()
    assert (workspace / "scope.yaml").exists()
    assert (workspace / "state.json").exists()

    listed = runner.invoke(
        app, ["campaign", "list", "--root", str(tmp_path / "campaigns"), "--json"]
    )
    assert json.loads(listed.output.strip())[0]["id"] == campaign_id

    status = runner.invoke(
        app,
        ["campaign", "status", campaign_id, "--root", str(tmp_path / "campaigns"), "--json"],
    )
    assert status.exit_code == 0
    state = json.loads(status.output.strip())["state"]
    assert len(state["phases"]) == 10
    assert all(phase["status"] == "pending" for phase in state["phases"])


def test_scope_check_uses_programme_url_patterns(tmp_path, brief_file):
    program = tmp_path / "program.yaml"
    runner.invoke(app, ["program", "import", str(brief_file), "--handle", "example",
                        "--out", str(program)])

    allowed = runner.invoke(
        app,
        ["scope", "check", "https://api.example.com/v1/users", "--program", str(program), "--json"],
    )
    assert allowed.exit_code == 0
    assert json.loads(allowed.output.strip())[0]["in_scope"] is True

    denied = runner.invoke(
        app,
        ["scope", "check", "https://api.example.com/v2/users", "--program", str(program), "--json"],
    )
    assert denied.exit_code == 1
    row = json.loads(denied.output.strip())[0]
    assert row["rule"] == "url_patterns"

    excluded = runner.invoke(
        app,
        ["scope", "check", "https://admin.example.com/", "--program", str(program), "--json"],
    )
    assert excluded.exit_code == 1
    assert json.loads(excluded.output.strip())[0]["in_scope"] is False


def test_program_show_reports_attestation_state(tmp_path, brief_file):
    program = tmp_path / "program.yaml"
    runner.invoke(app, ["program", "import", str(brief_file), "--handle", "example",
                        "--out", str(program)])
    before = runner.invoke(app, ["program", "show", "-f", str(program), "--json"])
    assert json.loads(before.output.strip())["attestation_valid"] is False

    runner.invoke(app, ["program", "attest", "-f", str(program), "-o", "operator", "--confirm"])
    after = runner.invoke(app, ["program", "show", "-f", str(program), "--json"])
    assert json.loads(after.output.strip())["attestation_valid"] is True


def test_program_scope_writes_a_loadable_scope_file(tmp_path, brief_file):
    program = tmp_path / "program.yaml"
    runner.invoke(app, ["program", "import", str(brief_file), "--handle", "example",
                        "--out", str(program)])
    scope = tmp_path / "scope.yaml"
    result = runner.invoke(app, ["program", "scope", "-f", str(program), "-o", str(scope)])
    assert result.exit_code == 0
    assert scope.exists()

    check = runner.invoke(
        app, ["scope", "check", "api.example.com", "--scope", str(scope), "--json"]
    )
    assert check.exit_code == 0
