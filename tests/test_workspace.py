"""Workspace containment and durability.

The two properties tested here are the ones whose absence produced real incidents
in the upstream project: a path that escapes the workspace is arbitrary file write,
and a non-atomic write leaves a truncated JSON file that breaks every later phase.
"""

from __future__ import annotations

import json

import pytest

from vayavya.campaign.workspace import Workspace, WorkspaceError


def test_resolve_rejects_absolute_paths(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(WorkspaceError):
        workspace.resolve("C:/Windows/System32/drivers/etc/hosts")
    with pytest.raises(WorkspaceError):
        workspace.resolve("/etc/passwd")


def test_resolve_rejects_parent_traversal(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(WorkspaceError):
        workspace.resolve("../../secrets.txt")
    with pytest.raises(WorkspaceError):
        workspace.resolve("raw/../../outside.json")


def test_resolve_accepts_contained_paths(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    inside = workspace.resolve("raw/assets.jsonl")
    assert inside.parent == workspace.root / "raw"


def test_write_is_atomic_and_leaves_no_temp_file(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    workspace.write_text("raw/a.txt", "first")
    workspace.write_text("raw/a.txt", "second")
    assert workspace.read_text("raw/a.txt") == "second"
    leftovers = [p.name for p in workspace.root.rglob("*.tmp")]
    assert leftovers == []


def test_jsonl_append_roundtrip(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    workspace.append_jsonl("raw/events.jsonl", {"n": 1})
    workspace.append_jsonl("raw/events.jsonl", {"n": 2})
    rows = workspace.read_jsonl("raw/events.jsonl")
    assert [row["n"] for row in rows] == [1, 2]


def test_index_reports_row_counts(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    workspace.write_json("raw/assets.json", {"a": 1})
    workspace.append_jsonl("raw/events.jsonl", {"n": 1})
    workspace.append_jsonl("raw/events.jsonl", {"n": 2})
    index = workspace.index()
    assert "raw/assets.json" in index
    assert "raw/events.jsonl" in index
    assert "2 row(s)" in index


def test_read_json_is_strict_enough_to_catch_corruption(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    workspace.write_text("raw/bad.json", "{not json")
    with pytest.raises(json.JSONDecodeError):
        workspace.read_json("raw/bad.json")


def test_missing_artifact_reports_clearly(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(WorkspaceError):
        workspace.read_text("raw/nope.json")

@pytest.mark.parametrize(
    "candidate",
    ["C:/Windows/System32/drivers/etc/hosts", r"C:\Windows", r"\\server\share\x", "/etc/passwd"],
)
def test_absolute_paths_are_refused_on_every_platform(tmp_path, candidate):
    """Regression: `Path.is_absolute()` is platform-specific.

    `C:/Windows/...` is absolute on Windows but a relative path on Linux, so a
    containment check alone accepted it there; `/etc/passwd` was rejected on Linux
    only because `is_absolute()` happened to be true. A model does not know which
    platform it runs on, so the refusal must not either.
    """
    workspace = Workspace(tmp_path / "ws")
    with pytest.raises(WorkspaceError):
        workspace.resolve(candidate)
