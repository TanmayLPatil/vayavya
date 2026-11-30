"""Event system.

Everything the kernel does emits an event. The TUI, the audit log, the web
socket bridge, and the test suite are all just consumers — so adding a surface
never requires touching the loop. This is what keeps the UI layer disposable.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Union


class EventKind(str, Enum):
    RUN_START = "run_start"
    RUN_END = "run_end"
    TURN_START = "turn_start"
    TURN_END = "turn_end"

    TEXT_DELTA = "text_delta"
    REASONING_DELTA = "reasoning_delta"
    MESSAGE_COMPLETE = "message_complete"

    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    TOOL_DENIED = "tool_denied"

    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_RESOLVED = "approval_resolved"

    USAGE = "usage"
    COMPACTION = "compaction"
    ERROR = "error"
    NOTICE = "notice"


@dataclass(slots=True)
class Event:
    kind: EventKind
    ts: float = field(default_factory=time.time)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind.value, "ts": self.ts, "data": self.data}


EventHandler = Callable[[Event], Union[None, Awaitable[None]]]


class EventBus:
    """Synchronous fan-out with optional async handlers.

    Handlers are isolated: a handler that raises does not break the run. A
    broken UI must never take down an engagement.
    """

    def __init__(self) -> None:
        self._handlers: list[EventHandler] = []
        self._history: list[Event] = []
        self._keep_history = True

    def subscribe(self, handler: EventHandler) -> Callable[[], None]:
        self._handlers.append(handler)

        def unsubscribe() -> None:
            if handler in self._handlers:
                self._handlers.remove(handler)

        return unsubscribe

    def set_history(self, enabled: bool) -> None:
        self._keep_history = enabled
        if not enabled:
            self._history.clear()

    @property
    def history(self) -> list[Event]:
        return list(self._history)

    def emit(self, kind: EventKind, **data: Any) -> Event:
        event = Event(kind, time.time(), data)
        if self._keep_history:
            self._history.append(event)
        for handler in list(self._handlers):
            try:
                result = handler(event)
                if result is not None and hasattr(result, "__await__"):
                    # Sync context: an async handler cannot be awaited here.
                    # Dropping is safer than blocking the loop on a UI.
                    pass
            except Exception:  # noqa: BLE001 - handler isolation is intentional
                pass
        return event

    async def emit_async(self, kind: EventKind, **data: Any) -> Event:
        event = Event(kind, time.time(), data)
        if self._keep_history:
            self._history.append(event)
        for handler in list(self._handlers):
            try:
                result = handler(event)
                if result is not None and hasattr(result, "__await__"):
                    await result
            except Exception:  # noqa: BLE001
                pass
        return event


class CollectingHandler:
    """Test helper: records every event it sees."""

    def __init__(self) -> None:
        self.events: list[Event] = []

    def __call__(self, event: Event) -> None:
        self.events.append(event)

    def of_kind(self, kind: EventKind) -> list[Event]:
        return [e for e in self.events if e.kind == kind]

    def kinds(self) -> list[EventKind]:
        return [e.kind for e in self.events]
