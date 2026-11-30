"""Session persistence.

A security engagement can run for hours. Losing it to a crash or a closed laptop
is not acceptable, so state is written as an append-only event log and replayable
state snapshot.

Design decisions worth stating:

- **Append-only JSONL, not a database.** A session is a log. Appending is cheap,
  crash-safe, and greppable; nobody needs SQL to read their own transcript.
- **Resume replays messages; it does not re-execute tools.** Re-running a tool
  against a live target to rebuild state would be a side effect nobody asked for,
  and in offensive work it would be actively harmful.
- **The full history is kept even when the live context is compacted.** Disk is
  cheap; the record of what happened is not.
"""

from __future__ import annotations

import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

from .types import Message, Usage


@dataclass(slots=True)
class SessionMeta:
    id: str
    created: float
    task: str = ""
    provider: str = ""
    persona: str = ""
    engagement: str = ""
    #: The campaign this session's findings belong to.
    #:
    #: Recorded here so a resumed run continues the *same* engagement. Without it,
    #: `--resume` started a fresh campaign, and one engagement's findings ended up
    #: split across two — each report showing half the work.
    campaign_id: str = ""
    turns: int = 0
    tool_calls: int = 0
    denied_calls: int = 0
    stop_reason: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    updated: float = 0.0
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "created": self.created,
            "task": self.task,
            "provider": self.provider,
            "persona": self.persona,
            "engagement": self.engagement,
            "campaign_id": self.campaign_id,
            "turns": self.turns,
            "tool_calls": self.tool_calls,
            "denied_calls": self.denied_calls,
            "stop_reason": self.stop_reason,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "updated": self.updated,
            "tags": self.tags,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> SessionMeta:
        known = {f for f in cls.__slots__}
        return cls(**{k: v for k, v in raw.items() if k in known})

    def describe(self) -> str:
        stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(self.created))
        bits = [f"{self.id}", stamp, self.task[:50] or "(no task)"]
        if self.turns:
            bits.append(f"{self.turns} turns")
        if self.stop_reason:
            bits.append(self.stop_reason)
        return "  ".join(bits)


class SessionStore:
    """Reads and writes session logs under a directory."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    # -- paths ------------------------------------------------------------- #

    def path_for(self, session_id: str) -> Path:
        return self.root / f"{session_id}.jsonl"

    def meta_path_for(self, session_id: str) -> Path:
        return self.root / f"{session_id}.meta.json"

    # -- writing ----------------------------------------------------------- #

    def create(
        self,
        *,
        task: str = "",
        provider: str = "",
        persona: str = "",
        engagement: str = "",
        session_id: str | None = None,
        campaign_id: str = "",
    ) -> Session:
        sid = session_id or time.strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:6]
        meta = SessionMeta(
            id=sid,
            created=time.time(),
            updated=time.time(),
            task=task,
            provider=provider,
            persona=persona,
            engagement=engagement,
            campaign_id=campaign_id,
        )
        session = Session(store=self, meta=meta)
        session._append({"event": "created", "meta": meta.to_dict()})
        # Persist metadata immediately, so the session is discoverable even if
        # the process dies before it is ever finished.
        self.save_meta(meta)
        return session

    def append_event(self, session_id: str, record: dict[str, Any]) -> None:
        path = self.path_for(session_id)
        with path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def save_meta(self, meta: SessionMeta) -> None:
        meta.updated = time.time()
        self.meta_path_for(meta.id).write_text(
            json.dumps(meta.to_dict(), indent=2), encoding="utf-8"
        )

    # -- reading ----------------------------------------------------------- #

    def load(self, session_id: str) -> Session:
        meta_path = self.meta_path_for(session_id)
        if not meta_path.exists():
            raise FileNotFoundError(f"session not found: {session_id}")
        meta = SessionMeta.from_dict(
            json.loads(meta_path.read_text(encoding="utf-8"))
        )
        session = Session(store=self, meta=meta)
        session._replay()
        return session

    def records(self, session_id: str) -> Iterator[dict[str, Any]]:
        path = self.path_for(session_id)
        if not path.exists():
            return
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    yield json.loads(line)
                except json.JSONDecodeError:
                    continue

    def list_sessions(self, limit: int = 50) -> list[SessionMeta]:
        metas: list[SessionMeta] = []
        for path in sorted(self.root.glob("*.meta.json")):
            try:
                metas.append(
                    SessionMeta.from_dict(
                        json.loads(path.read_text(encoding="utf-8"))
                    )
                )
            except (OSError, json.JSONDecodeError):
                continue
        metas.sort(key=lambda m: m.created, reverse=True)
        return metas[:limit]

    def exists(self, session_id: str) -> bool:
        return self.meta_path_for(session_id).exists()


class Session:
    """A live session handle: appends turns, replays history on resume."""

    def __init__(self, *, store: SessionStore, meta: SessionMeta) -> None:
        self.store = store
        self.meta = meta
        self.history: list[Message] = []
        self.usage = Usage()

    @property
    def id(self) -> str:
        return self.meta.id

    # -- appending --------------------------------------------------------- #

    def _append(self, record: dict[str, Any]) -> None:
        record["ts"] = time.time()
        self.store.append_event(self.meta.id, record)

    def add_message(self, message: Message) -> None:
        self.history.append(message)
        self._append({"event": "message", "message": message.to_dict()})

    def add_messages(self, messages: list[Message]) -> None:
        for message in messages:
            self.add_message(message)

    def add_event(self, kind: str, **data: Any) -> None:
        self._append({"event": kind, **data})

    def finish(
        self,
        *,
        stop_reason: str,
        turns: int,
        tool_calls: int,
        denied_calls: int,
        usage: Usage,
    ) -> None:
        self.meta.stop_reason = stop_reason
        self.meta.turns = turns
        self.meta.tool_calls = tool_calls
        self.meta.denied_calls = denied_calls
        self.meta.input_tokens = usage.input_tokens
        self.meta.output_tokens = usage.output_tokens
        self._append(
            {
                "event": "finished",
                "stop_reason": stop_reason,
                "turns": turns,
                "tool_calls": tool_calls,
                "denied_calls": denied_calls,
                "usage": {
                    "input": usage.input_tokens,
                    "output": usage.output_tokens,
                },
            }
        )
        self.store.save_meta(self.meta)

    def save(self) -> None:
        self.store.save_meta(self.meta)

    # -- replay ------------------------------------------------------------ #

    def _replay(self) -> None:
        """Rebuild history from the log. Never re-executes tools."""
        for record in self.store.records(self.meta.id):
            if record.get("event") != "message":
                continue
            try:
                self.history.append(Message.from_dict(record["message"]))
            except (KeyError, ValueError):
                continue
        self.usage = Usage(
            self.meta.input_tokens, self.meta.output_tokens
        )
