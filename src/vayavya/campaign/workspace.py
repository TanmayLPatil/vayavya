"""Workspace: the campaign's memory on disk.

The model's context window is a cache, not a store. Every phase therefore writes
what it learned to files under a workspace, and the next phase reads a compact
index of those files. That is what lets a campaign outlive any single agent run,
survive a crash, and be resumed by a different backend without replaying a
conversation.

Two rules are enforced here rather than trusted:

* **Containment.** Every path is resolved and must remain inside the workspace.
  A tool that can be talked into writing `../../.ssh/authorized_keys` is a
  remote code execution primitive, so containment is checked on the resolved
  path, not on the string the model supplied.
* **Atomicity.** Writes go to a temporary file in the same directory and are
  renamed into place. A crash mid-write leaves the previous version intact
  instead of a truncated JSON file that breaks the next phase.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

MAX_TEXT_BYTES = 2 * 1024 * 1024

#: Anchored paths that `Path.is_absolute()` misses on the wrong platform.
#:
#: `C:/Windows/...` is absolute on Windows and a relative path on Linux, so a
#: containment check alone let it through there; `/etc/passwd` is the mirror case.
#: A model's output does not know which platform it is running on, so the check
#: must be platform-independent rather than trusting `is_absolute`.
_WINDOWS_ANCHORED = re.compile(r"(?i)^(?:[a-z]:[\\/]|[\\/]{2}[^\\/]|[\\/])")


class WorkspaceError(Exception):
    """A path escaped the workspace, or an artifact could not be written."""


@dataclass(slots=True)
class Artifact:
    path: str
    bytes: int
    modified: float

    def to_dict(self) -> dict[str, Any]:
        return {"path": self.path, "bytes": self.bytes, "modified": self.modified}


class Workspace:
    """A directory tree a campaign owns."""

    SUBDIRS = ("raw", "reports", "evidence", "logs", "prompts", "state")

    def __init__(self, root: str | Path, *, create: bool = True) -> None:
        self.root = Path(root).expanduser().resolve()
        if create:
            for name in self.SUBDIRS:
                (self.root / name).mkdir(parents=True, exist_ok=True)

    # -- paths ------------------------------------------------------------- #

    def resolve(self, relative: str) -> Path:
        """Resolve `relative` inside the workspace, refusing escapes.

        Rejects absolute paths and any result outside `self.root` *after*
        resolution, so symlinks and `..` are both covered by the same check.
        """
        if not relative or not str(relative).strip():
            raise WorkspaceError("empty path")
        candidate = Path(relative)
        if candidate.is_absolute() or _WINDOWS_ANCHORED.match(str(relative)):
            raise WorkspaceError(f"absolute paths are not allowed: {relative}")
        target = (self.root / candidate).resolve()
        if target != self.root and self.root not in target.parents:
            raise WorkspaceError(f"path escapes the workspace: {relative}")
        return target

    def relative(self, path: str | Path) -> str:
        return str(Path(path).resolve().relative_to(self.root)).replace("\\", "/")

    def path(self, *parts: str) -> Path:
        return self.resolve("/".join(parts))

    # -- reads ------------------------------------------------------------- #

    def read_text(self, relative: str, *, limit: int = MAX_TEXT_BYTES) -> str:
        target = self.resolve(relative)
        if not target.exists():
            raise WorkspaceError(f"no such artifact: {relative}")
        if not target.is_file():
            raise WorkspaceError(f"not a file: {relative}")
        data = target.read_bytes()[:limit]
        return data.decode("utf-8", errors="replace")

    def read_json(self, relative: str) -> Any:
        return json.loads(self.read_text(relative))

    def read_jsonl(self, relative: str) -> list[Any]:
        rows = []
        for line in self.read_text(relative).splitlines():
            line = line.strip()
            if line:
                rows.append(json.loads(line))
        return rows

    def exists(self, relative: str) -> bool:
        try:
            return self.resolve(relative).exists()
        except WorkspaceError:
            return False

    def list_artifacts(self, subdir: str = "") -> list[Artifact]:
        base = self.resolve(subdir) if subdir else self.root
        if not base.exists():
            return []
        out: list[Artifact] = []
        for entry in sorted(base.rglob("*")):
            if not entry.is_file() or entry.name.startswith("."):
                continue
            stat = entry.stat()
            out.append(
                Artifact(
                    path=self.relative(entry),
                    bytes=stat.st_size,
                    modified=stat.st_mtime,
                )
            )
        return out

    # -- writes ------------------------------------------------------------ #

    def write_text(self, relative: str, text: str, *, append: bool = False) -> Path:
        target = self.resolve(relative)
        target.parent.mkdir(parents=True, exist_ok=True)
        if append:
            with target.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
            return target
        temporary = target.with_suffix(target.suffix + ".tmp")
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, target)
        return target

    def write_json(self, relative: str, value: Any) -> Path:
        return self.write_text(
            relative, json.dumps(value, indent=2, ensure_ascii=False) + "\n"
        )

    def append_jsonl(self, relative: str, row: dict[str, Any]) -> Path:
        line = json.dumps(row, ensure_ascii=False, sort_keys=True)
        return self.write_text(relative, line + "\n", append=True)

    # -- context for prompts ------------------------------------------------ #

    def index(self, *, max_rows: int = 200) -> str:
        """A compact description of what the workspace currently holds.

        This is what a phase receives instead of conversation history: file names,
        sizes, and row counts. It is cheap in tokens and, unlike a summary of a
        transcript, it cannot drift from what is actually on disk.
        """
        lines = [f"[workspace {self.root.name}]"]
        artifacts = self.list_artifacts()
        if not artifacts:
            lines.append("  (empty)")
            return "\n".join(lines)

        for artifact in artifacts[:max_rows]:
            detail = f"{artifact.bytes} B"
            if artifact.path.endswith(".jsonl"):
                try:
                    rows = sum(
                        1
                        for line in self.read_text(artifact.path).splitlines()
                        if line.strip()
                    )
                    detail += f", {rows} row(s)"
                except WorkspaceError:
                    detail += ", unreadable"
            elif artifact.path.endswith(".json"):
                detail += ", json"
            lines.append(f"  {artifact.path}  ({detail})")
        if len(artifacts) > max_rows:
            lines.append(f"  … {len(artifacts) - max_rows} more artifact(s)")
        return "\n".join(lines)

    def reset(self, subdirs: Iterable[str] | None = None) -> None:
        """Delete the contents of workspace subdirectories (never the root)."""
        for name in subdirs or self.SUBDIRS:
            target = self.resolve(name)
            if not target.exists():
                continue
            for entry in sorted(target.rglob("*"), reverse=True):
                if entry.is_file():
                    entry.unlink()
                elif entry.is_dir():
                    entry.rmdir()

    def __repr__(self) -> str:
        return f"<Workspace {self.root}>"


def new_run_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S")
