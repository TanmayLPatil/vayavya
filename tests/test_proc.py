"""Process runner: file-based stdio, no shell, and a recorded capability gap.

The environment this runs in blocks asyncio's pipe transport (named pipes are
denied), which is why output goes to files. That decision is also the better one
for real scanners: no pipe deadlocks, and the exact bytes a scanner produced are
still on disk afterwards.
"""

from __future__ import annotations

import sys

import pytest

from vayavya.capabilities.proc import ProcRunner
from vayavya.campaign.workspace import Workspace

from helpers import scanner_script, scanner_settings


@pytest.fixture(autouse=True)
def _no_real_binaries(monkeypatch):
    """Never let a test reach a real scanner.

    Written after a test meant to check the "binary missing" path executed the
    installed ProjectDiscovery nuclei against a live URL instead, because
    resolution fell through to PATH. A test suite that can touch the network by
    accident is a test suite that will.
    """
    monkeypatch.setenv("VAYAVYA_DISABLE_DISCOVERY", "1")


def _settings(tmp_path, script, name="subfinder", extra: dict | None = None):
    binaries = {name: [sys.executable, str(script)]}
    if extra:
        binaries.update(extra)
    return scanner_settings(tmp_path, binaries)


async def test_runs_a_binary_and_records_the_invocation(tmp_path):
    script = scanner_script(
        tmp_path,
        "subfinder",
        """
        import sys
        data = sys.stdin.read().strip()
        print("api.example.com")
        print("seen:", data)
        """,
    )
    settings = _settings(tmp_path, script)
    workspace = Workspace(tmp_path / "ws")
    runner = ProcRunner(workspace, settings)

    result = await runner.run("subfinder", ["-d", "example.com"], stdin_text="example.com")

    assert result.ok, result.error
    assert "api.example.com" in result.stdout
    assert "seen: example.com" in result.stdout
    assert result.exit_code == 0
    assert result.stdout_sha256
    assert result.run_dir

    ledger = workspace.read_jsonl("logs/proc.jsonl")
    assert ledger[-1]["binary"] == "subfinder"
    assert ledger[-1]["exit_code"] == 0
    assert ledger[-1]["stdout_sha256"] == result.stdout_sha256


async def test_missing_binary_is_a_recorded_gap_not_an_exception(tmp_path):
    settings = scanner_settings(tmp_path, {"nuclei": None})
    runner = ProcRunner(Workspace(tmp_path / "ws"), settings)

    result = await runner.run("nuclei", ["-u", "https://example.com"])

    assert not result.ok
    assert "disabled" in result.error
    assert result.exit_code == -1


async def test_an_unconfigured_binary_is_reported_as_unavailable(tmp_path):
    settings = scanner_settings(tmp_path, {})
    runner = ProcRunner(Workspace(tmp_path / "ws"), settings)

    result = await runner.run("waymore", [])
    assert not result.ok
    assert "not available" in result.error or "not installed" in result.error


async def test_secrets_in_the_environment_do_not_reach_the_scanner(tmp_path, monkeypatch):
    monkeypatch.setenv("VAYAVYA_TEST_SECRET", "do-not-leak")
    script = scanner_script(
        tmp_path,
        "subfinder",
        """
        import os
        print("secret:", os.environ.get("VAYAVYA_TEST_SECRET", ""))
        print("path-set:", bool(os.environ.get("PATH")))
        """,
    )
    runner = ProcRunner(Workspace(tmp_path / "ws"), _settings(tmp_path, script))
    result = await runner.run("subfinder", [])

    assert result.ok
    assert "do-not-leak" not in result.stdout
    assert "path-set: True" in result.stdout


async def test_timeout_kills_and_reports(tmp_path):
    script = scanner_script(
        tmp_path, "subfinder", """
        import time
        time.sleep(5)
        print("late")
        """
    )
    runner = ProcRunner(Workspace(tmp_path / "ws"), _settings(tmp_path, script), timeout=0.4)
    result = await runner.run("subfinder", [])

    assert not result.ok
    assert result.timed_out
    assert "timed out" in result.error


async def test_output_is_capped_and_the_cap_is_visible(tmp_path):
    script = scanner_script(
        tmp_path, "subfinder", """
        for i in range(200000):
            print("line", i)
        """
    )
    runner = ProcRunner(Workspace(tmp_path / "ws"), _settings(tmp_path, script), max_output=1000)
    result = await runner.run("subfinder", [])

    assert result.ok
    assert len(result.stdout) == 1000


async def test_arguments_are_never_reinterpreted_by_a_shell(tmp_path):
    script = scanner_script(
        tmp_path,
        "subfinder",
        """
        import sys
        print(repr(sys.argv[1:]))
        """,
    )
    runner = ProcRunner(Workspace(tmp_path / "ws"), _settings(tmp_path, script))
    hostile = "example.com; rm -rf /"
    result = await runner.run("subfinder", [hostile])

    assert result.ok
    # One argv element, exactly as supplied: no splitting, no expansion.
    assert f"['{hostile}']" in result.stdout


async def test_nonzero_exit_is_reported_with_stderr(tmp_path):
    script = scanner_script(
        tmp_path, "subfinder", """
        import sys
        sys.stderr.write("rate limited")
        sys.exit(2)
        """
    )
    runner = ProcRunner(Workspace(tmp_path / "ws"), _settings(tmp_path, script))
    result = await runner.run("subfinder", [])

    assert not result.ok
    assert result.exit_code == 2
    assert result.stderr


@pytest.mark.parametrize("name", ["subfinder", "httpx", "nuclei"])
def test_every_catalogued_name_resolves_to_something_or_nothing(tmp_path, name):
    from vayavya.capabilities.binaries import resolve

    binary = resolve(name, scanner_settings(tmp_path, {}))
    assert binary.found is False or binary.prefix
