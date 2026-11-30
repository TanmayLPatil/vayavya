"""Native backend: the model-driven path, with governance intact.

The tests use the vendored mock provider, so they prove the *wiring* — tools,
scope, audit, budgets, artifact capture — without any network or API key. A test
that needed a real key would be a test nobody runs.
"""

from __future__ import annotations

import json

import pytest

from vayavya.backends.base import PhaseRequest, ProviderBlocked
from vayavya.backends.native import NativeBackend
from vayavya.campaign.workspace import Workspace
from vayavya.core.kernel.errors import ProviderAuthError

from helpers import mock_settings


def test_available_reports_mock_profile(tmp_path):
    backend = NativeBackend(mock_settings(tmp_path), Workspace(tmp_path / "ws"))
    usable, reason = backend.available()
    assert usable
    assert "mock" in reason


async def test_phase_writes_artifacts_and_audits_every_call(tmp_path):
    settings = mock_settings(tmp_path)
    workspace = Workspace(tmp_path / "ws")
    backend = NativeBackend(settings, workspace)

    outcome = await backend.run(
        PhaseRequest(
            phase_id="orient",
            title="Orient",
            system_prompt="You are operating an authorised engagement.",
            task="Inspect the workspace and record what you learned.",
            workspace=workspace,
        )
    )

    assert outcome.ok, outcome.error
    assert outcome.status == "complete"
    assert outcome.backend == "api"
    assert outcome.tier == "A"
    assert workspace.exists("raw/summary.json")
    assert json.loads(workspace.read_text("raw/summary.json"))["learned"] is True

    # Tokens are recorded, and the count is real rather than a placeholder.
    assert (outcome.tokens_in or 0) > 0
    assert (outcome.tokens_out or 0) > 0

    # The audit trail exists and contains the tool calls the phase made.
    records = [
        json.loads(line)
        for line in workspace.read_text(_relative(workspace, outcome.audit_log)).splitlines()
        if line
    ]
    kinds = [record["kind"] for record in records]
    assert "run_start" in kinds
    assert "policy_decision" in kinds
    assert "tool_result" in kinds
    tools_called = {
        record["data"].get("tool") for record in records if record["kind"] == "tool_call"
    }
    assert {"workspace_list", "artifact_write"} <= tools_called

    # The phase outcome is itself an artifact, so a resume can see where it got to.
    assert outcome.artifacts


async def test_provider_auth_failure_pauses_instead_of_failing_silently(tmp_path, monkeypatch):
    settings = mock_settings(tmp_path)
    workspace = Workspace(tmp_path / "ws")
    backend = NativeBackend(settings, workspace)

    async def explode(self, task, **kwargs):
        raise ProviderAuthError("402 insufficient balance")

    monkeypatch.setattr("vayavya.backends.native.AgentLoop.run", explode)

    with pytest.raises(ProviderBlocked) as captured:
        await backend.run(
            PhaseRequest(
                phase_id="orient",
                title="Orient",
                system_prompt="",
                task="do the thing",
                workspace=workspace,
            )
        )
    assert "insufficient balance" in str(captured.value)


async def test_wall_clock_budget_is_enforced(tmp_path, monkeypatch):
    settings = mock_settings(tmp_path)
    workspace = Workspace(tmp_path / "ws")
    backend = NativeBackend(settings, workspace)

    async def slow(self, task, **kwargs):
        import asyncio

        await asyncio.sleep(5)

    monkeypatch.setattr("vayavya.backends.native.AgentLoop.run", slow)

    request = PhaseRequest(
        phase_id="slow",
        title="Slow",
        system_prompt="",
        task="take your time",
        workspace=workspace,
    )
    request.budget.wall_clock_s = 0.2
    outcome = await backend.run(request)

    assert not outcome.ok
    assert outcome.status == "paused"
    assert "wall-clock" in outcome.summary


def _relative(workspace: Workspace, path: str) -> str:
    from pathlib import Path

    return workspace.relative(Path(path))
