"""Shared test configuration.

Overrides pytest's built-in `tmp_path` fixture with a simpler implementation.

pytest's version creates a numbered directory tree (`pytest-of-<user>`) under the
system temp root and runs dead-symlink cleanup over it at session end. Under the
harness sandbox on Windows, both steps are refused: the temp root is outside the
workspace, and the directory ACLs the sandbox applies make the cleanup scan fail
with `WinError 5`.

Defining `tmp_path` here shadows the plugin fixture, so every test keeps working
unchanged while the implementation stays inside the workspace and does no
ACL-sensitive scanning. This is a test-harness adaptation only; it changes no
production behaviour.
"""

from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
_LOCAL_TMP = _PROJECT_ROOT / ".pytest-tmp"
_LOCAL_TMP.mkdir(parents=True, exist_ok=True)

# Keep pytest's own temp resolution inside the workspace too, in case any plugin
# asks for it directly.
os.environ["PYTEST_DEBUG_TEMPROOT"] = str(_LOCAL_TMP)


def pytest_configure(config) -> None:
    for option in ("basetemp",):
        try:
            setattr(config.option, option, str(_LOCAL_TMP / "basetemp"))
        except Exception:  # noqa: BLE001 - absence is not fatal
            pass


@pytest.fixture
def tmp_path() -> Path:
    """A fresh, writable directory per test, inside the project workspace."""
    path = _LOCAL_TMP / f"t-{uuid.uuid4().hex[:12]}"
    path.mkdir(parents=True, exist_ok=False)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


@pytest.fixture
def tmp_dir(tmp_path: Path) -> Path:
    """Alias kept for readability in tests that create several directories."""
    return tmp_path
