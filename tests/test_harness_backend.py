"""Harness backend: any external CLI, with the limits stated rather than implied.

The important assertions are the boring ones: the prompt arrives intact, the
process cannot see every secret the operator's shell holds, a timeout produces a
paused outcome rather than a hang, and the result is labelled Tier B because the
harness acted with its own tools.
"""

from __future__ import annotations

import json
import sys
import textwrap


from vayavya.backends.harness import HarnessBackend
from vayavya.backends.base import PhaseRequest
from vayavya.campaign.workspace import Workspace
from vayavya.settings import HarnessSpec

from helpers import fake_harness, harness_config, write_config


def _backend(tmp_path, *, timeout: float = 30) -> tuple[HarnessBackend, Workspace]:
    script = fake_harness(tmp_path)
    settings = write_config(tmp_path, harness_config(script, timeout=timeout))
    workspace = Workspace(tmp_path / "ws")
    spec = settings.harnesses["fake"]
    return HarnessBackend(settings, spec), workspace


async def test_harness_receives_prompt_and_leaves_artifacts(tmp_path, monkeypatch):
    monkeypatch.setenv("VAYAVYA_TEST_SECRET", "do-not-leak")
    backend, workspace = _backend(tmp_path)

    outcome = await backend.run(
        PhaseRequest(
            phase_id="verify",
            title="Verify",
            system_prompt="system instructions",
            task="the actual task",
            workspace=workspace,
        )
    )

    assert outcome.ok, outcome.error
    assert outcome.tier == "B"
    assert outcome.backend == "harness:fake"

    payload = json.loads(outcome.final_text.strip().splitlines()[-1])
    assert payload["ok"] is True
    assert payload["prompt_chars"] > 0
    # The env allowlist means a secret in the parent process is not inherited.
    assert payload["leaked"] == ""

    assert workspace.exists("raw/from-harness.json")
    assert "raw/from-harness.json" in outcome.artifacts

    ledger = workspace.read_jsonl("logs/harness.jsonl")
    assert ledger and ledger[-1]["exit_code"] == 0
    assert ledger[-1]["harness"] == "fake"


async def test_prompt_contains_phase_identity_and_workspace_index(tmp_path):
    backend, workspace = _backend(tmp_path)
    workspace.write_json("raw/prior.json", {"x": 1})

    request = PhaseRequest(
        phase_id="verify",
        title="Verify",
        system_prompt="SYS-MARKER",
        task="TASK-MARKER",
        workspace=workspace,
    )
    text = request.prompt_text()
    assert "SYS-MARKER" in text
    assert "TASK-MARKER" in text
    assert "raw/prior.json" in text
    assert str(workspace.root) in text
    _ = backend


async def test_timeout_pauses_rather_than_hangs(tmp_path):
    script = tmp_path / "slow_harness.py"
    script.write_text(
        "import time\nimport sys\ntime.sleep(5)\nprint('late')\n", encoding="utf-8"
    )
    settings = write_config(tmp_path, harness_config(script, timeout=0.3))
    backend = HarnessBackend(settings, settings.harnesses["fake"])
    workspace = Workspace(tmp_path / "ws")

    outcome = await backend.run(
        PhaseRequest(
            phase_id="slow", title="Slow", system_prompt="", task="x", workspace=workspace
        )
    )
    assert not outcome.ok
    assert outcome.status == "paused"
    assert "timed out" in outcome.summary


async def test_missing_binary_is_blocked_not_crashed(tmp_path):
    spec = HarnessSpec(name="ghost", command="vayavya-not-installed-xyz", args=["{prompt}"])
    settings = write_config(tmp_path, """
        backend: harness
        providers:
          test: { type: mock }
    """)
    backend = HarnessBackend(settings, spec)
    usable, reason = backend.available()
    assert not usable
    assert "not found" in reason

    outcome = await backend.run(
        PhaseRequest(
            phase_id="x",
            title="X",
            system_prompt="",
            task="x",
            workspace=Workspace(tmp_path / "ws"),
        )
    )
    assert not outcome.ok
    assert outcome.status == "blocked"


async def test_nonzero_exit_is_an_error_with_stderr(tmp_path):
    script = tmp_path / "failing.py"
    script.write_text(
        "import sys\nsys.stderr.write('boom: config missing')\nsys.exit(3)\n", encoding="utf-8"
    )
    settings = write_config(tmp_path, harness_config(script))
    backend = HarnessBackend(settings, settings.harnesses["fake"])

    outcome = await backend.run(
        PhaseRequest(
            phase_id="x",
            title="X",
            system_prompt="",
            task="x",
            workspace=Workspace(tmp_path / "ws"),
        )
    )
    assert not outcome.ok
    assert outcome.status == "error"
    assert "boom" in outcome.error


def test_default_harnesses_cover_the_named_ecosystem():
    from vayavya.settings import DEFAULT_HARNESSES

    for name in ("claude-code", "codex", "dsh", "gemini-cli", "hermes", "ohmypi"):
        assert name in DEFAULT_HARNESSES
    # Templates must carry either the prompt placeholder or stdin wiring.
    for spec in DEFAULT_HARNESSES.values():
        assert spec.stdin or any("{prompt}" in arg for arg in spec.args), spec.name


def test_template_substitution_never_injects_a_shell(tmp_path):
    spec = HarnessSpec(
        name="t", command="agent", args=["--prompt", "{prompt}", "--model", "{model}"]
    )
    argv = spec.template(prompt="hello; rm -rf /", cwd=str(tmp_path))
    # The dangerous text stays inside one argv element.
    assert argv[2] == "hello; rm -rf /"
    assert len(argv) == 5
    assert sys.executable
    _ = textwrap
