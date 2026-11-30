"""CLI surface: the contract every other client depends on.

The web console, the skills and any script call the same operations. So these
tests check exit codes and machine-readable output, not prose: an exit code that
does not distinguish "ran" from "refused" is how automation silently proceeds on a
failed check.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vayavya.cli import app

REPO = Path(__file__).resolve().parent.parent
runner = CliRunner()


def test_version():
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "vayavya" in result.output


def test_init_writes_config_and_scope(tmp_path):
    result = runner.invoke(app, ["init", str(tmp_path)])
    assert result.exit_code == 0
    assert (tmp_path / "vayavya.yaml").exists()
    assert (tmp_path / "scope.yaml").exists()

    again = runner.invoke(app, ["init", str(tmp_path)])
    assert again.exit_code == 0
    assert "exists" in again.output


def test_scope_check_json_and_exit_codes(tmp_path):
    scope = tmp_path / "scope.yaml"
    scope.write_text(
        "engagement: t\ntargets:\n  domains:\n    - '*.example.com'\n", encoding="utf-8"
    )

    ok = runner.invoke(
        app, ["scope", "check", "api.example.com", "--scope", str(scope), "--json"]
    )
    assert ok.exit_code == 0
    payload = json.loads(ok.output.strip())
    assert payload[0]["in_scope"] is True

    denied = runner.invoke(
        app,
        ["scope", "check", "api.example.com", "evil.test", "--scope", str(scope), "--json"],
    )
    assert denied.exit_code == 1
    rows = json.loads(denied.output.strip())
    assert rows[1]["in_scope"] is False
    assert rows[1]["rule"]


def test_workspace_init_and_index(tmp_path):
    init = runner.invoke(app, ["workspace", "init", str(tmp_path / "ws")])
    assert init.exit_code == 0
    assert (tmp_path / "ws" / "raw").is_dir()

    (tmp_path / "ws" / "raw" / "a.json").write_text("{}", encoding="utf-8")
    index = runner.invoke(app, ["workspace", "index", str(tmp_path / "ws")])
    assert index.exit_code == 0
    assert "raw/a.json" in index.output


def test_skills_list_and_export(tmp_path):
    listed = runner.invoke(app, ["skills", "list", "--json"])
    assert listed.exit_code == 0
    skills = json.loads(listed.output.strip())
    assert skills and skills[0]["issues"] == []

    out = tmp_path / "dist"
    exported = runner.invoke(
        app, ["skills", "export", "--target", "codex", "--out", str(out), "--json"]
    )
    assert exported.exit_code == 0
    payload = json.loads(exported.output.strip())
    assert any(path.endswith("SKILL.md") for path in payload["files"])


def test_doctor_json_is_machine_readable(tmp_path):
    result = runner.invoke(app, ["doctor", "--json"])
    payload = json.loads(result.output.strip())
    assert "checks" in payload and "blocking" in payload
    names = {check["name"] for check in payload["checks"]}
    assert {"python", "core", "state", "selected-backend"} <= names


def test_phase_run_with_mock_provider(tmp_path):
    config = tmp_path / "vayavya.yaml"
    config.write_text(
        """
backend: api
default_profile: test
providers:
  test:
    type: mock
    script:
      - tool_calls:
          - name: artifact_write
            arguments:
              path: raw/phase.json
              content: '{"done": true}'
              format: json
      - "finished"
""",
        encoding="utf-8",
    )
    workspace = tmp_path / "ws"
    result = runner.invoke(
        app,
        [
            "phase", "run",
            "--config", str(config),
            "--workspace", str(workspace),
            "--phase", "smoke",
            "--json",
        ],
    )
    assert result.exit_code == 0, result.output
    outcome = json.loads(result.output.strip())
    assert outcome["status"] == "complete"
    assert outcome["tier"] == "A"
    assert (workspace / "raw" / "phase.json").exists()
    assert (workspace / "state" / "phase-smoke.json").exists()


def test_phase_run_without_any_backend_exits_nonzero(tmp_path):
    config = tmp_path / "vayavya.yaml"
    config.write_text("backend: api\nproviders: {}\n", encoding="utf-8")
    result = runner.invoke(
        app,
        ["phase", "run", "--config", str(config), "--workspace", str(tmp_path / "ws")],
    )
    assert result.exit_code == 1


def test_backends_json_lists_api_and_manual(tmp_path):
    config = tmp_path / "vayavya.yaml"
    config.write_text("default_profile: test\nproviders:\n  test: { type: mock }\n", encoding="utf-8")
    result = runner.invoke(app, ["backends", "--config", str(config), "--json"])
    assert result.exit_code == 0
    payload = json.loads(result.output.strip())
    assert "api" in payload and "manual" in payload
    assert payload["api"]["available"] is True


@pytest.mark.parametrize("command", [["tools"], ["skills", "list"]])
def test_listing_commands_run(command):
    assert runner.invoke(app, command).exit_code == 0
