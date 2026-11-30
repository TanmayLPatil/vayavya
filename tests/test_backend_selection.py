"""Backend selection: deterministic, and honest about why it chose what it chose."""

from __future__ import annotations

import pytest

from vayavya.backends.base import BackendError
from vayavya.backends.registry import build_all, select
from vayavya.campaign.workspace import Workspace
from vayavya.core.config import Config
from vayavya.settings import Settings

from helpers import mock_settings


def _empty_harnesses(settings: Settings) -> Settings:
    settings.harnesses = {}
    return settings


def test_auto_prefers_api_when_it_is_available(tmp_path):
    settings = _empty_harnesses(mock_settings(tmp_path))
    # The mock config pins `backend: api`; this test is about `auto`.
    settings.backend = "auto"
    workspace = Workspace(tmp_path / "ws")
    selection = select(settings, build_all(settings, workspace))
    assert selection.backend.name == "api"
    assert "auto picked api" in selection.reason


def test_auto_falls_back_to_manual_without_provider_or_harness(tmp_path):
    settings = _empty_harnesses(Settings(core=Config()))
    workspace = Workspace(tmp_path / "ws")
    selection = select(settings, build_all(settings, workspace))
    assert selection.backend.name == "manual"
    assert "fell back to manual" in selection.reason


def test_explicit_api_that_is_unusable_is_an_error_not_a_silent_fallback(tmp_path):
    settings = _empty_harnesses(Settings(core=Config()))
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(BackendError):
        select(settings, build_all(settings, workspace), requested="api")


def test_unknown_harness_name_lists_what_is_configured(tmp_path):
    settings = _empty_harnesses(mock_settings(tmp_path))
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(BackendError) as captured:
        select(settings, build_all(settings, workspace), requested="harness:nope")
    assert "unknown harness" in str(captured.value)


def test_unknown_backend_mode_is_rejected(tmp_path):
    settings = _empty_harnesses(mock_settings(tmp_path))
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(BackendError):
        select(settings, build_all(settings, workspace), requested="quantum")


def test_worker_cap_is_enforced_by_config(tmp_path):
    from vayavya.settings import CONFIG_NAME

    path = tmp_path / CONFIG_NAME
    path.write_text("limits:\n  max_workers: 99\n", encoding="utf-8")
    settings = Settings.load(path)
    assert settings.max_workers == 4
