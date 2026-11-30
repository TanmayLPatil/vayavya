"""Tests for context compaction and session persistence.

These cover the two failure modes that quietly destroy long engagements:
running out of context window, and losing state across a restart.
"""

from __future__ import annotations

import asyncio

import pytest

from vayavya.core.kernel.context import ContextManager, EngagementState
from vayavya.core.kernel.types import (
    Message,
    Role,
    TextBlock,
    ToolCallBlock,
    ToolResultBlock,
    Usage,
)
from vayavya.core.kernel.session import SessionStore


# --------------------------------------------------------------------------- #
# context compaction
# --------------------------------------------------------------------------- #


def big_history(count: int, size: int = 4000) -> list[Message]:
    messages = [Message.system("You are an operator. Scope: 10.0.0.0/24.")]
    messages.append(Message.user("map the network"))
    for i in range(count):
        messages.append(Message.assistant(TextBlock(f"step {i}")))
        messages.append(
            Message.assistant(ToolCallBlock(f"c{i}", "fs_read", {"path": f"/f{i}"}))
        )
        messages.append(
            Message.tool_result(
                ToolResultBlock(f"c{i}", "x" * size, is_error=False)
            )
        )
    return messages


def test_under_budget_unchanged() -> None:
    manager = ContextManager(max_tokens=1_000_000)
    messages = [Message.system("sys"), Message.user("task"), Message.assistant(TextBlock("ok"))]
    result, stats = manager.compact(messages)
    assert len(result) == len(messages)
    assert stats.elided_results == 0
    assert not stats.truncated


def test_tool_results_elided_when_over_budget() -> None:
    manager = ContextManager(max_tokens=5_000, keep_recent=4, elide_after=2)
    messages = big_history(6)

    result, stats = manager.compact(messages)

    assert stats.elided_results > 0
    joined = "\n".join(m.text for m in result)
    assert "elided" in joined
    assert stats.tokens_after < stats.tokens_before


def test_system_prompt_never_elided() -> None:
    """The rules of engagement must survive compaction, always."""
    manager = ContextManager(max_tokens=2_000, keep_recent=2)
    messages = big_history(10)

    result, _ = manager.compact(messages)

    assert result[0].role is Role.SYSTEM
    assert "10.0.0.0/24" in result[0].text


def test_original_history_not_mutated() -> None:
    """Compaction returns a copy; the caller's record stays complete."""
    manager = ContextManager(max_tokens=1_000, keep_recent=2)
    messages = big_history(8)
    before = len(messages)
    before_text = messages[4].text

    manager.compact(messages)

    assert len(messages) == before
    assert messages[4].text == before_text


def test_hard_truncation_when_still_over_budget() -> None:
    """Pure text history has nothing to elide, so truncation must kick in."""
    manager = ContextManager(max_tokens=200, keep_recent=2)
    messages = [
        Message.system("sys"),
        Message.user("task"),
    ] + [Message.assistant(TextBlock("word " * 500)) for _ in range(10)]

    result, stats = manager.compact(messages)
    assert stats.truncated
    assert len(result) < len(messages)
    assert any("truncated" in m.text.lower() for m in result)


def test_state_extracts_targets_from_tool_calls() -> None:
    manager = ContextManager(max_tokens=500, keep_recent=1)
    messages = [
        Message.system("sys"),
        Message.user("go"),
        Message.assistant(
            ToolCallBlock("c1", "http_request", {"url": "http://lab.test/"})
        ),
        Message.tool_result(ToolResultBlock("c1", "200 OK")),
        Message.assistant(
            ToolCallBlock("c2", "dns_lookup", {"host": "lab.test"})
        ),
        Message.tool_result(ToolResultBlock("c2", "1.2.3.4")),
    ] + [Message.assistant(TextBlock("filler " * 300)) for _ in range(4)]

    manager.compact(messages)
    assert any("lab.test" in t for t in manager.state.targets)
    assert "http_request" in manager.state.tools_used


def test_state_roundtrip() -> None:
    state = EngagementState()
    state.add_target("lab.test")
    state.add_finding("open 443")
    state.add_tool("dns_lookup")
    restored = EngagementState.from_dict(state.to_dict())
    assert restored.targets == state.targets
    assert restored.findings == state.findings
    assert restored.tools_used == state.tools_used


def test_summary_message_inserted_when_summarising() -> None:
    """When many text turns must go, a structured summary replaces them.

    Text-only history cannot be elided, so this exercises the summarisation
    path rather than the elision path.
    """
    manager = ContextManager(max_tokens=1_500, keep_recent=4)
    messages = [Message.system("sys"), Message.user("task")]
    for i in range(20):
        messages.append(Message.assistant(TextBlock(f"long analysis {i} " * 100)))

    result, stats = manager.compact(messages)
    assert stats.summarised_spans >= 1
    assert any("compacted" in m.text.lower() for m in result)
    # System prompt still first and intact.
    assert result[0].role is Role.SYSTEM


def test_elision_prefers_over_summarisation() -> None:
    """Elision is cheaper, so it should run before summarisation is needed."""
    manager = ContextManager(max_tokens=5_000, keep_recent=4)
    messages = big_history(6)
    result, stats = manager.compact(messages)

    assert stats.elided_results > 0
    assert stats.summarised_spans == 0


# --------------------------------------------------------------------------- #
# session persistence
# --------------------------------------------------------------------------- #


def test_session_create_and_append(tmp_path) -> None:
    store = SessionStore(tmp_path / "sessions")
    session = store.create(task="scan the lab", provider="mock")
    session.add_message(Message.user("scan the lab"))
    session.add_message(Message.assistant(TextBlock("starting")))
    session.finish(
        stop_reason="complete", turns=1, tool_calls=0, denied_calls=0,
        usage=Usage(10, 5),
    )

    assert store.exists(session.id)
    metas = store.list_sessions()
    assert len(metas) == 1
    assert metas[0].task == "scan the lab"
    assert metas[0].stop_reason == "complete"


def test_session_resume_replays_history(tmp_path) -> None:
    store = SessionStore(tmp_path / "sessions")
    session = store.create(task="t")
    session.add_message(Message.user("t"))
    session.add_message(Message.assistant(TextBlock("working")))
    session.finish(
        stop_reason="complete", turns=1, tool_calls=0, denied_calls=0,
        usage=Usage(1, 1),
    )

    resumed = store.load(session.id)
    assert len(resumed.history) == 2
    assert resumed.history[1].text == "working"
    assert resumed.meta.task == "t"


def test_session_survives_interruption_without_finish(tmp_path) -> None:
    """A crash mid-run must leave a resumable session, not an empty one."""
    store = SessionStore(tmp_path / "sessions")
    session = store.create(task="long run")
    session.add_message(Message.user("long run"))
    session.add_message(Message.assistant(TextBlock("partway through")))
    session.save()  # interrupted here: no finish()

    resumed = store.load(session.id)
    assert len(resumed.history) == 2
    assert resumed.history[1].text == "partway through"


def test_session_tool_events_not_replayed_as_messages(tmp_path) -> None:
    store = SessionStore(tmp_path / "sessions")
    session = store.create(task="t")
    session.add_event("tool_call", name="fs_read")
    session.add_message(Message.user("t"))
    session.save()

    resumed = store.load(session.id)
    assert len(resumed.history) == 1


def test_load_missing_session_raises(tmp_path) -> None:
    store = SessionStore(tmp_path / "sessions")
    with pytest.raises(FileNotFoundError):
        store.load("nonexistent-session")


def test_list_sessions_sorted_newest_first(tmp_path) -> None:
    import time

    store = SessionStore(tmp_path / "sessions")
    first = store.create(task="first")
    time.sleep(0.01)
    second = store.create(task="second")

    metas = store.list_sessions()
    assert [m.id for m in metas] == [second.id, first.id]


# --------------------------------------------------------------------------- #
# loop integration
# --------------------------------------------------------------------------- #


def test_loop_persists_session(tmp_path) -> None:
    from vayavya.core.kernel.events import EventBus
    from vayavya.core.kernel.loop import AgentLoop, LoopConfig
    from vayavya.core.providers.mock import MockProvider, text, tool_call
    from vayavya.core.kernel.types import Risk, ToolResult
    from vayavya.core.security.audit import AuditLog
    from vayavya.core.security.policy import PolicyEngine
    from vayavya.core.security.scope import Scope
    from vayavya.core.tools.base import Tool, ToolRegistry

    class Echo(Tool):
        name = "echo"
        description = "echo"
        input_schema = {
            "type": "object",
            "properties": {"value": {"type": "string"}},
            "required": ["value"],
        }
        risk = Risk.PASSIVE

        async def run(self, args, ctx):
            return ToolResult.ok(args["value"])

    store = SessionStore(tmp_path / "sessions")
    session = store.create(task="go")
    scope = Scope(allow_shell=True)

    loop = AgentLoop(
        provider=MockProvider([tool_call("echo", value="hi"), text("done")]),
        tools=ToolRegistry([Echo()]),
        policy=PolicyEngine.default(scope=scope),
        audit=AuditLog(tmp_path / "audit.jsonl"),
        events=EventBus(),
        scope=scope,
        config=LoopConfig(),
        context=ContextManager(max_tokens=100_000),
        session=session,
    )

    asyncio.run(loop.run("go"))

    resumed = store.load(session.id)
    assert len(resumed.history) >= 4
    assert resumed.meta.stop_reason == "complete"
    assert resumed.meta.tool_calls == 1
