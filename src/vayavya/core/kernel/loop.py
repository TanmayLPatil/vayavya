"""The execution loop.

This is the harness. One turn becomes many actions through a single, explicit
state machine:

    assemble → request → (tool calls? → authorise → execute → observe) → repeat

Everything that matters happens here and nowhere else:

- **The policy gate is inside the loop, not in the tools.** A tool cannot
  bypass it because a tool never decides whether it runs.
- **Termination is typed.** The loop returns a `RunResult` with an explicit
  `stop_reason`, never an implicit "it stopped".
- **Budgets are always enforced.** Turns and tokens, both. An unattended agent
  with no token budget is a way to spend a thousand dollars in an hour.
- **Failures are observations, not crashes.** A denied or failed tool becomes a
  message the model can reason about, so one bad call does not end an
  engagement.

The loop holds zero security knowledge. It does not know what a port scan is;
it knows that a tool declared a risk level and targets, and asked the policy
engine what to do.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable

from .errors import (
    Cancelled,
    ScopeViolation,
    ToolError,
    ToolValidationError,
)
from .events import EventBus, EventKind
from .types import (
    Message,
    Role,
    Target,
    ToolCallBlock,
    ToolResult,
    ToolResultBlock,
    Usage,
)
from ..providers.base import Provider, TextDelta, ReasoningDelta, UsageEvent
from ..security.approvals import ApprovalBroker, ApprovalRequest
from ..security.audit import AuditLog
from ..security.policy import Action, PolicyEngine
from ..security.scope import Scope
from ..tools.base import SimpleContext, ToolRegistry

if TYPE_CHECKING:  # pragma: no cover
    from .context import ContextManager
    from .session import Session


# --------------------------------------------------------------------------- #
# Termination
# --------------------------------------------------------------------------- #


class StopReason(str, Enum):
    COMPLETE = "complete"                   # model finished with no more tool calls
    MAX_TURNS = "max_turns"                 # turn budget exhausted
    TOKEN_BUDGET = "token_budget"  # noqa: S105 - a stop-reason tag, not a credential
    CANCELLED = "cancelled"                 # operator cancelled
    POLICY_BLOCKED = "policy_blocked"       # consecutive denials
    ERROR = "error"                         # unrecoverable failure


#: Provider finish reasons that mean the answer is *not* whole.
#:
#: `length` is the common one: the model hit `max_tokens` mid-sentence. The OpenAI
#: and DeepSeek APIs also document `content_filter` (content withheld) and
#: `insufficient_system_resource` (vendor aborted), and Anthropic equivalents map
#: onto the same idea. Treating any of these as "model finished" is how a truncated
#: analysis reaches a report looking complete.
_INCOMPLETE_STOPS = frozenset(
    {
        "length",
        "max_tokens",
        "content_filter",
        "insufficient_system_resource",
        "aborted",
        "refusal",
    }
)


class CallOutcome(str, Enum):
    """What happened to one tool call.

    Distinguished from the *result* because a refusal and an execution failure
    are different events: one means the system correctly declined, the other
    means the system tried and something went wrong. Conflating them would make
    the audit trail and the run counters lie.
    """

    EXECUTED = "executed"           # ran, possibly returning an error result
    DENIED = "denied"               # refused by policy, scope, or approval
    INVALID = "invalid"             # arguments did not satisfy the schema


@dataclass(slots=True)
class RunResult:
    messages: list[Message]
    stop_reason: StopReason
    turns: int
    usage: Usage
    detail: str = ""
    denied_calls: int = 0
    tool_calls: int = 0

    @property
    def final_text(self) -> str:
        for message in reversed(self.messages):
            if message.role is Role.ASSISTANT and message.text.strip():
                return message.text
        return ""

    @property
    def ok(self) -> bool:
        return self.stop_reason in (StopReason.COMPLETE, StopReason.MAX_TURNS)


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class LoopConfig:
    max_turns: int = 40
    max_total_tokens: int = 400_000
    # Stop after this many consecutive policy denials. Prevents a model from
    # burning the whole budget retrying something the policy will never allow.
    max_consecutive_denials: int = 5
    # Hard ceiling on a single tool execution, independent of per-tool timeouts,
    # so a hung tool cannot stall the run forever.
    tool_timeout: float = 120.0


# --------------------------------------------------------------------------- #
# The loop
# --------------------------------------------------------------------------- #


class AgentLoop:
    """Drives one run: model in, actions out, evidence recorded."""

    def __init__(
        self,
        *,
        provider: Provider,
        tools: ToolRegistry,
        policy: PolicyEngine,
        audit: AuditLog,
        events: EventBus | None = None,
        approver: ApprovalBroker | None = None,
        scope: Scope | None = None,
        config: LoopConfig | None = None,
        system_prompt: str = "",
        workdir: Any = None,
        dry_run: bool = False,
        context: "ContextManager | None" = None,
        session: "Session | None" = None,
        #: Called as ``filter(content, tool=name)`` and expected to return
        #: ``(text_for_model, report)``. The seam that lets the Vayavya tier
        #: impose a security policy on the kernel without the kernel knowing any
        #: security domain concepts.
        ingress_filter: "Callable[..., tuple[str, Any]] | None" = None,
    ) -> None:
        self.provider = provider
        self.tools = tools
        self.policy = policy
        self.audit = audit
        self.events = events or EventBus()
        self.approver = approver or ApprovalBroker()
        self.scope = scope if scope is not None else policy.scope
        self.config = config or LoopConfig()
        self.system_prompt = system_prompt
        self.workdir = workdir
        self.dry_run = dry_run
        self.context = context
        self.session = session
        self.ingress_filter = ingress_filter

        self._cancel = asyncio.Event()
        self._usage = Usage()

    # -- control ----------------------------------------------------------- #

    def cancel(self) -> None:
        """Request cancellation. Takes effect before the next tool executes and
        during streaming, so it does not have to wait for a turn boundary."""
        self._cancel.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    # -- main entry point -------------------------------------------------- #

    async def run(self, task: str, *, history: list[Message] | None = None) -> RunResult:
        """Execute `task` to completion, or to an explicit stopping condition."""
        messages: list[Message] = []
        if self.system_prompt:
            messages.append(Message.system(self.system_prompt))
        if history:
            messages.extend(history)
        messages.append(Message.user(task))

        self._usage = Usage()
        turns = 0
        denied = 0
        executed = 0
        stop = StopReason.COMPLETE
        detail = ""

        # Persist the opening of the engagement before any work happens, so a
        # crash leaves a resumable trace rather than nothing.
        if self.session is not None:
            self.session.add_messages(messages)
            self.session.save()

        self.audit.run_start(
            task=task,
            provider=self.provider.name,
            model=getattr(self.provider, "default_model", ""),
            tools=self.tools.names(),
            dry_run=self.dry_run,
            scope=self.scope.describe() if self.scope else "none",
        )
        self.events.emit(
            EventKind.RUN_START,
            task=task,
            provider=self.provider.name,
            tools=self.tools.names(),
        )

        try:
            while True:
                if self.cancelled:
                    stop, detail = StopReason.CANCELLED, "cancelled by operator"
                    break

                if turns >= self.config.max_turns:
                    stop = StopReason.MAX_TURNS
                    detail = f"turn budget exhausted ({self.config.max_turns})"
                    break

                if self._usage.total >= self.config.max_total_tokens:
                    stop = StopReason.TOKEN_BUDGET
                    detail = (
                        f"token budget exhausted "
                        f"({self._usage.total}/{self.config.max_total_tokens})"
                    )
                    break

                turns += 1
                self.events.emit(EventKind.TURN_START, turn=turns)

                # -- request --------------------------------------------- #
                assistant = await self._request(messages, turns)
                if assistant is None:
                    stop, detail = StopReason.ERROR, "provider returned no turn"
                    break

                messages.append(assistant.message)
                if self.session is not None:
                    self.session.add_message(assistant.message)
                self.events.emit(
                    EventKind.MESSAGE_COMPLETE,
                    turn=turns,
                    text=assistant.message.text,
                    tool_calls=[c.name for c in assistant.message.tool_calls],
                )

                calls = assistant.message.tool_calls
                if not calls:
                    # Distinguish a finished answer from a truncated one. A provider
                    # that stopped because it hit max_tokens, withheld content, or
                    # ran out of system resource has not finished the task, and
                    # calling that "complete" puts a half-finished analysis into a
                    # report as though it were whole.
                    truncated = assistant.stop_reason in _INCOMPLETE_STOPS
                    if truncated:
                        self.events.emit(
                            EventKind.NOTICE,
                            level="warning",
                            message=(
                                f"the model stopped early ({assistant.stop_reason}); "
                                f"its answer may be incomplete"
                            ),
                            stop_reason=assistant.stop_reason,
                        )
                        stop = StopReason.COMPLETE
                        detail = f"model stopped early: {assistant.stop_reason}"
                    else:
                        stop, detail = StopReason.COMPLETE, "model finished"
                    break

                # -- act on each tool call ------------------------------- #
                result_blocks: list[ToolResultBlock] = []
                turn_denied = 0

                for call in calls:
                    if self.cancelled:
                        stop, detail = StopReason.CANCELLED, "cancelled by operator"
                        break

                    block, outcome = await self._handle_call(call)
                    if outcome is CallOutcome.DENIED:
                        turn_denied += 1
                    elif outcome is CallOutcome.EXECUTED:
                        executed += 1
                    if block is not None:
                        result_blocks.append(block)

                if stop is StopReason.CANCELLED:
                    break

                denied += turn_denied
                if result_blocks:
                    tool_message = Message.tool_result(*result_blocks)
                    messages.append(tool_message)
                    if self.session is not None:
                        self.session.add_message(tool_message)

                # Consecutive-denial guard: a model that keeps proposing the
                # same forbidden action will otherwise burn the budget.
                if turn_denied and turn_denied == len(calls):
                    if denied >= self.config.max_consecutive_denials:
                        stop = StopReason.POLICY_BLOCKED
                        detail = (
                            f"{denied} consecutive policy denials; stopping to "
                            f"avoid wasting budget on a blocked action"
                        )
                        break

                self.events.emit(EventKind.TURN_END, turn=turns)

        except Cancelled:
            stop, detail = StopReason.CANCELLED, "cancelled by operator"
        except Exception as exc:  # noqa: BLE001 - the loop must always terminate cleanly
            stop, detail = StopReason.ERROR, f"{type(exc).__name__}: {exc}"
            self.events.emit(EventKind.ERROR, error=detail)
            self.audit.notice(detail, level="error")

        result = RunResult(
            messages=messages,
            stop_reason=stop,
            turns=turns,
            usage=self._usage,
            detail=detail,
            denied_calls=denied,
            tool_calls=executed,
        )

        self.audit.run_end(
            stop_reason=stop.value,
            turns=turns,
            tool_calls=executed,
            denied_calls=denied,
            input_tokens=self._usage.input_tokens,
            output_tokens=self._usage.output_tokens,
            detail=detail,
        )
        if self.session is not None:
            self.session.finish(
                stop_reason=stop.value,
                turns=turns,
                tool_calls=executed,
                denied_calls=denied,
                usage=self._usage,
            )
        self.events.emit(
            EventKind.RUN_END,
            stop_reason=stop.value,
            turns=turns,
            usage={"input": self._usage.input_tokens, "output": self._usage.output_tokens},
            detail=detail,
        )

        return result

    # -- provider interaction ---------------------------------------------- #

    async def _request(self, messages: list[Message], turn: int):
        from .types import ChatRequest

        # Compact before requesting, so an over-budget history is reduced rather
        # than rejected by the provider. Compaction never mutates `messages`; the
        # canonical history stays complete in memory, the session log, and audit.
        outgoing = messages
        if self.context is not None:
            outgoing, stats = self.context.compact(messages)
            if stats.messages_after < stats.messages_before:
                self.events.emit(
                    EventKind.COMPACTION,
                    turn=turn,
                    messages_before=stats.messages_before,
                    messages_after=stats.messages_after,
                    saved_tokens=stats.saved_tokens,
                    elided=stats.elided_results,
                )
                self.audit.notice(
                    f"context compacted: {stats.describe()}", turn=turn
                )

        request = ChatRequest(
            messages=list(outgoing),
            tools=self.tools.specs(),
            max_tokens=8192,
        )

        try:
            # Stream so the UI sees tokens as they arrive. Tool-call assembly is
            # handled here rather than in the provider so every provider gets
            # identical event semantics.
            return await self._stream_turn(request, turn)
        except Exception as exc:  # noqa: BLE001
            from ..kernel.errors import ProviderError

            if isinstance(exc, ProviderError):
                self.events.emit(EventKind.ERROR, error=str(exc))
                self.audit.notice(f"provider error: {exc}", level="error")
                raise
            raise

    async def _stream_turn(self, request, turn: int):
        from .types import ReasoningBlock, TextBlock
        from ..providers.base import AssistantTurn, Done, ToolCallsEvent

        text_parts: list[str] = []
        reasoning_parts: list[str] = []
        tool_calls: list[ToolCallBlock] = []
        usage = Usage()
        #: What the provider said ended the turn. Discarding it made a truncated or
        #: filtered response indistinguishable from a finished one.
        provider_stop = ""

        async for event in self.provider.stream(request):
            if self.cancelled:
                raise Cancelled("cancelled during generation")
            if isinstance(event, TextDelta):
                text_parts.append(event.text)
                self.events.emit(EventKind.TEXT_DELTA, turn=turn, text=event.text)
            elif isinstance(event, ReasoningDelta):
                reasoning_parts.append(event.text)
                self.events.emit(
                    EventKind.REASONING_DELTA, turn=turn, text=event.text
                )
            elif isinstance(event, ToolCallsEvent):
                tool_calls.extend(event.calls)
            elif isinstance(event, Done):
                provider_stop = str(getattr(event, "stop_reason", "") or "")
            elif isinstance(event, UsageEvent):
                usage = event.usage
                self._usage = self._usage + usage
                self.events.emit(
                    EventKind.USAGE,
                    input=usage.input_tokens,
                    output=usage.output_tokens,
                    total=self._usage.total,
                )

        blocks: list[Any] = []
        if reasoning_parts:
            blocks.append(ReasoningBlock("".join(reasoning_parts)))
        text = "".join(text_parts)
        if text:
            blocks.append(TextBlock(text))
        blocks.extend(tool_calls)

        # Report what actually ended the turn. The provider's `finish_reason` is
        # more informative than "did it call a tool": `length` means the answer was
        # cut off at max_tokens, `content_filter` means part of it was withheld, and
        # `insufficient_system_resource` means the vendor aborted mid-generation.
        # All three used to arrive as a clean "stop".
        if provider_stop:
            stop = provider_stop
        elif tool_calls:
            stop = "tool_use"
        else:
            stop = "stop"

        return AssistantTurn(Message(Role.ASSISTANT, blocks), usage, stop)

    # -- the policy gate --------------------------------------------------- #

    async def _handle_call(
        self, call: ToolCallBlock
    ) -> tuple[ToolResultBlock | None, CallOutcome]:
        """Authorise, then execute, then record.

        Always returns a result block for the model (so it can react), plus an
        outcome so the loop can count executions and refusals separately.
        """
        tool = self.tools._tools.get(call.name)  # noqa: SLF001 - registry lookup

        if tool is None:
            self.events.emit(EventKind.TOOL_DENIED, call=call.name, reason="unknown tool")
            self.audit.policy_decision(
                call_id=call.id, tool=call.name, decision="deny", rule="unknown_tool",
                reason="tool not registered",
            )
            return (
                ToolResultBlock(
                    call.id, f"error: unknown tool {call.name!r}", is_error=True
                ),
                CallOutcome.DENIED,
            )

        # Validate before authorising: an invalid call cannot be meaningfully
        # scoped, and failing early gives the model a precise correction.
        try:
            args = tool.validate(call.arguments)
        except ToolValidationError as exc:
            self.audit.tool_call(
                call_id=call.id, tool=call.name, arguments=call.arguments,
                result="invalid_arguments", error=str(exc),
            )
            self.events.emit(EventKind.TOOL_RESULT, call=call.name, error=str(exc))
            return (
                ToolResultBlock(call.id, f"error: {exc}", is_error=True),
                CallOutcome.INVALID,
            )

        self.events.emit(
            EventKind.TOOL_CALL,
            call=call.name,
            call_id=call.id,
            arguments=args,
            risk=tool.risk.value,
        )

        # Record the call itself, not only its policy decision.
        #
        # Previously a successful call produced a `policy_decision` and a
        # `tool_result` record but no `tool_call` record, so the arguments existed
        # only inside the policy record. That made evidence citation awkward and
        # meant an auditor reading `tool_call` records saw only invalid attempts —
        # the opposite of what an audit trail should show.
        self.audit.tool_call(
            call_id=call.id,
            tool=call.name,
            risk=tool.risk.value,
            arguments=args,
        )

        # Determine targets. A tool that cannot declare them is refused.
        try:
            targets: list[Target] = tool.targets(args)
        except Exception as exc:  # noqa: BLE001
            self.audit.policy_decision(
                call_id=call.id, tool=call.name, decision="deny",
                rule="target_declaration", reason=str(exc),
            )
            return (
                ToolResultBlock(
                    call.id,
                    f"error: {call.name} could not declare its targets: {exc}",
                    is_error=True,
                ),
                CallOutcome.DENIED,
            )

        # -- THE GATE ------------------------------------------------------ #
        decision = self.policy.evaluate(call, risk=tool.risk, targets=targets)

        self.audit.policy_decision(
            call_id=call.id,
            tool=call.name,
            risk=tool.risk.value,
            arguments=args,
            targets=[t.describe() for t in targets],
            decision=decision.action.value,
            rule=decision.rule,
            reason=decision.reason,
        )

        if decision.action is Action.DENY:
            self.events.emit(
                EventKind.TOOL_DENIED,
                call=call.name,
                call_id=call.id,
                reason=decision.reason,
                rule=decision.rule,
            )
            return (
                ToolResultBlock(
                    call.id,
                    f"DENIED by policy ({decision.rule}): {decision.reason}\n"
                    f"This action is not permitted and must not be retried.",
                    is_error=True,
                ),
                CallOutcome.DENIED,
            )

        if decision.action is Action.REQUIRE_APPROVAL:
            request = ApprovalRequest(
                call=call,
                risk=tool.risk,
                reason=decision.reason,
                rule=decision.rule,
                targets=[t.describe() for t in targets],
            )
            self.events.emit(
                EventKind.APPROVAL_REQUESTED,
                call_id=call.id,
                tool=call.name,
                risk=tool.risk.value,
                reason=decision.reason,
                # The token identifies *this* prompt. A decision echoing a stale
                # token is refused, so a late click cannot approve a different
                # action that reused the call id.
                token=request.token,
            )
            try:
                await self.approver.require(request)
            except Exception as exc:  # ApprovalDenied / ApprovalTimeout
                self.audit.approval(
                    call_id=call.id, tool=call.name, granted=False, reason=str(exc)
                )
                self.events.emit(
                    EventKind.APPROVAL_RESOLVED,
                    call_id=call.id,
                    approved=False,
                    reason=str(exc),
                )
                return (
                    ToolResultBlock(
                        call.id,
                        f"DENIED: operator did not authorise this action ({exc}).",
                        is_error=True,
                    ),
                    CallOutcome.DENIED,
                )
            self.audit.approval(call_id=call.id, tool=call.name, granted=True)
            self.events.emit(
                EventKind.APPROVAL_RESOLVED, call_id=call.id, approved=True
            )

        # -- execute ------------------------------------------------------- #
        ctx = SimpleContext(
            workdir=self.workdir,
            dry_run=self.dry_run,
            timeout=self.config.tool_timeout,
            scope=self.scope,
        )

        try:
            result: ToolResult = await asyncio.wait_for(
                tool.run(args, ctx), timeout=self.config.tool_timeout
            )
        except asyncio.TimeoutError:
            result = ToolResult.error(
                f"{call.name} timed out after {self.config.tool_timeout}s"
            )
        except ScopeViolation as exc:
            # A scope refusal is a successful policy outcome, not a tool bug.
            self.audit.scope_decision(
                call_id=call.id, tool=call.name, decision="deny",
                reason=str(exc), rule=exc.rule,
            )
            self.events.emit(
                EventKind.TOOL_DENIED, call=call.name, call_id=call.id,
                reason=str(exc), rule=exc.rule,
            )
            return (
                ToolResultBlock(
                    call.id, f"DENIED by scope ({exc.rule}): {exc}", is_error=True
                ),
                CallOutcome.DENIED,
            )
        except ToolError as exc:
            result = ToolResult.error(str(exc))
        except Exception as exc:  # noqa: BLE001
            result = ToolResult.error(f"{type(exc).__name__}: {exc}")

        # The audit records the ORIGINAL bytes. Sanitising the record would
        # destroy evidence — and evidence is the deliverable. What changes is only
        # what the model is shown.
        import hashlib

        self.audit.tool_result(
            call_id=call.id,
            tool=call.name,
            is_error=result.is_error,
            content_sha256=hashlib.sha256(result.content.encode()).hexdigest(),
            content_preview=result.content[:500],
        )

        # Everything a tool returns is data from outside our control: a fetched
        # page, a document, a command's output. Passing it through unmarked gives
        # any hostile target an instruction channel straight into this loop.
        #
        # The transformation itself is supplied by the caller: this kernel must
        # stay free of security domain knowledge, and a generic loop has no
        # business knowing what a Unicode tag character is. The seam is here; the
        # policy that fills it lives in `security/ingress.py`.
        model_text, ingress = self._apply_ingress(result.content, tool=call.name)
        if ingress is not None and getattr(ingress, "suspect", False):
            self.audit.append(
                "ingress_signal",
                {
                    "call_id": call.id,
                    "tool": call.name,
                    "stripped_codepoints": getattr(ingress, "stripped_codepoints", 0),
                    "signals": list(getattr(ingress, "signals", [])),
                    "notes": list(getattr(ingress, "notes", [])),
                },
            )
            self.events.emit(
                EventKind.NOTICE,
                level="warning",
                tool=call.name,
                call_id=call.id,
                message=f"untrusted tool output flagged: {ingress.summary()}",
                signals=list(getattr(ingress, "signals", [])),
                stripped_codepoints=getattr(ingress, "stripped_codepoints", 0),
            )

        self.events.emit(
            EventKind.TOOL_RESULT,
            call=call.name,
            call_id=call.id,
            is_error=result.is_error,
            content=result.content[:2000],
        )

        return (
            ToolResultBlock(
                call.id, model_text, is_error=result.is_error, data=result.data
            ),
            CallOutcome.EXECUTED,
        )

    def _apply_ingress(self, content: str, *, tool: str) -> tuple[str, Any]:
        """Pass tool output through the configured ingress filter, if any.

        Returns the text the model should see and whatever report the filter
        produced (None when no filter is configured). A filter that raises must
        not take the engagement down: failing closed here would make a hostile
        document able to stop the run, which is its own denial of service. The
        content is passed through and the failure is surfaced instead.
        """
        if self.ingress_filter is None:
            return content, None
        try:
            return self.ingress_filter(content, tool=tool)
        except Exception as exc:  # noqa: BLE001
            self.events.emit(
                EventKind.NOTICE,
                level="error",
                tool=tool,
                message=(
                    f"ingress filter failed ({type(exc).__name__}: {exc}); "
                    "tool output passed through unsanitised"
                ),
            )
            return content, None
