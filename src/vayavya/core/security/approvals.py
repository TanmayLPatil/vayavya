"""Approval broker: the human-in-the-loop gate.

Some actions require a person to say yes. The broker is the seam between the
agent loop and whatever is asking — TUI prompt, CLI confirmation, web
notification, or a webhook approval in a ticket. The loop never knows which.

The default implementation is a *safe* one: with no approver configured, requests
are denied rather than auto-approved. In a security tool, "nobody was there to
say no" must never mean yes.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Protocol

from ..kernel.errors import ApprovalDenied, ApprovalTimeout
from ..kernel.types import Risk, ToolCallBlock


@dataclass(slots=True)
class ApprovalRequest:
    call: ToolCallBlock
    risk: Risk
    reason: str
    rule: str = ""
    targets: list[str] = None  # type: ignore[assignment]

    #: Unique per *request*, distinct from `call.id`.
    #:
    #: `call.id` comes from the model and is not guaranteed unique across turns.
    #: Without a per-request identity, a decision made about one prompt can land
    #: on a later, different action that reused the id — the operator approves
    #: what they were shown and something else runs. Proven before this existed:
    #:
    #:     turn 1 timed out (operator never answered)
    #:     stale click resolved: True
    #:     turn-2 action approved by a stale click: True
    token: str = field(default_factory=lambda: uuid.uuid4().hex)

    def __post_init__(self) -> None:
        if self.targets is None:
            self.targets = []

    def describe(self) -> str:
        lines = [
            f"Tool:   {self.call.name}",
            f"Risk:   {self.risk.value}",
            f"Reason: {self.reason} ({self.rule})",
        ]
        if self.targets:
            lines.append(f"Target: {', '.join(self.targets)}")
        if self.call.arguments:
            lines.append("Arguments:")
            for key, value in self.call.arguments.items():
                rendered = str(value)
                if len(rendered) > 300:
                    rendered = rendered[:300] + "…"
                lines.append(f"  {key}: {rendered}")
        return "\n".join(lines)


class Approver(Protocol):
    async def request(self, request: ApprovalRequest) -> bool:
        """Return True to authorise, False to deny."""
        ...


class DenyAllApprover:
    """Default: never approves. Safe when unattended."""

    async def request(self, request: ApprovalRequest) -> bool:
        return False


class AllowAllApprover:
    """Explicitly unsafe. For tests and demos only; never a default."""

    async def request(self, request: ApprovalRequest) -> bool:
        return True


class CallbackApprover:
    """Adapts any callable into an Approver."""

    def __init__(
        self, fn: Callable[[ApprovalRequest], bool | Awaitable[bool]]
    ) -> None:
        self._fn = fn

    async def request(self, request: ApprovalRequest) -> bool:
        result = self._fn(request)
        if asyncio.iscoroutine(result) or hasattr(result, "__await__"):
            return bool(await result)
        return bool(result)


class queue_approver:
    """Approver that parks requests until an external surface answers them.

    The TUI and web UI use this: the loop awaits `request()`, the UI calls
    `resolve()`, and the future completes. This keeps the UI optional — the loop
    works identically with no UI attached, it simply denies.
    """

    def __init__(self) -> None:
        # call_id -> (token, future). The token is what makes a decision apply to
        # the prompt the operator actually saw, not to a later action that reused
        # the same model-supplied call id.
        self._pending: dict[str, tuple[str, asyncio.Future[bool]]] = {}
        self._listeners: list[Callable[[ApprovalRequest], None]] = []

    def on_request(self, listener: Callable[[ApprovalRequest], None]) -> None:
        self._listeners.append(listener)

    async def request(self, request: ApprovalRequest) -> bool:
        key = request.call.id

        # A second request under an id that is already parked must not overwrite
        # the first. Call ids originate from the model, so two distinct actions
        # can share one; replacing the entry would leave the first orphaned and
        # make a single `resolve()` answer whichever happens to be stored.
        #
        # Refusing the duplicate fails closed: the newer action is denied, and the
        # operator's pending decision still applies to what they were shown.
        if key in self._pending:
            return False

        future: asyncio.Future[bool] = asyncio.get_running_loop().create_future()
        self._pending[key] = (request.token, future)
        for listener in self._listeners:
            try:
                listener(request)
            except Exception:  # noqa: BLE001
                pass
        try:
            return await future
        finally:
            self._pending.pop(key, None)

    def resolve(self, call_id: str, approved: bool, token: str | None = None) -> bool:
        """Answer a pending request.

        `token` is the value from the `ApprovalRequest` the operator was shown. A
        decision carrying a stale token is rejected, so a click on a timed-out
        prompt cannot authorise a newer action that reused the call id. Callers
        that omit the token keep the old behaviour and therefore keep the old
        risk — the server and both UIs send it.
        """
        entry = self._pending.get(call_id)
        if entry is None:
            return False
        expected_token, future = entry

        if token is not None and token != expected_token:
            return False
        if future.done():
            return False

        future.set_result(approved)
        return True

    def token_for(self, call_id: str) -> str | None:
        """The token of the pending request for `call_id`, if any."""
        entry = self._pending.get(call_id)
        return entry[0] if entry else None

    @property
    def pending(self) -> list[str]:
        return list(self._pending)


class ApprovalBroker:
    """Applies an approver with a timeout, translating outcomes to exceptions.

    Centralising this means the loop has exactly one approval code path, so a
    new surface cannot accidentally introduce a second, weaker one.
    """

    def __init__(
        self,
        approver: Approver | None = None,
        *,
        timeout: float | None = 300.0,
    ) -> None:
        self.approver = approver or DenyAllApprover()
        self.timeout = timeout

    async def authorize(self, request: ApprovalRequest) -> bool:
        try:
            if self.timeout is None:
                return await self.approver.request(request)
            return await asyncio.wait_for(
                self.approver.request(request), timeout=self.timeout
            )
        except asyncio.TimeoutError as exc:
            raise ApprovalTimeout(
                f"no response to approval request for {request.call.name} "
                f"within {self.timeout}s"
            ) from exc

    async def require(self, request: ApprovalRequest) -> None:
        """Raise unless approved. The loop's normal call site."""
        if not await self.authorize(request):
            raise ApprovalDenied(
                f"operator denied {request.call.name} ({request.reason})"
            )
