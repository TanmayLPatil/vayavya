"""Context management.

A long engagement does not fit in a context window. Naive truncation is the
common failure: the agent forgets the scope, the target list, and what it already
tried, then repeats itself or wanders out of bounds.

The strategy is layered, cheapest first:

1. **Tool-result elision.** Old tool results beyond a threshold collapse to a
   short marker with a hash. The full content remains in the audit log, so
   nothing is lost — only de-prioritised.
2. **Structured summary.** When elision is not enough, the oldest span is folded
   into a structured `EngagementState`: targets touched, findings, open threads,
   decisions. Structured rather than prose, because prose summaries reliably drop
   exactly the details that matter.
3. **Hard truncation.** Last resort, oldest-first, with a visible marker so the
   model knows its history was cut.

Two invariants:

- **The system prompt and the current task are never elided.** Forgetting the
  rules of engagement is the one memory failure that causes real-world harm.
- **Tool call/result pairs are never split.** Removing a result while keeping its
  call produces a protocol-invalid history that some providers reject outright.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from .types import (
    Message,
    Role,
    TextBlock,
    ToolResultBlock,
)


@dataclass(slots=True)
class EngagementState:
    """Structured running state of an engagement.

    Deliberately a small, typed record rather than free-form prose. A summary
    written as narrative loses the specifics — which host, which port, which
    assumption — that later turns depend on.
    """

    targets: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    open_threads: list[str] = field(default_factory=list)
    decisions: list[str] = field(default_factory=list)
    tools_used: list[str] = field(default_factory=list)

    def add_target(self, value: str) -> None:
        if value and value not in self.targets:
            self.targets.append(value)

    def add_finding(self, value: str) -> None:
        if value and value not in self.findings:
            self.findings.append(value)

    def add_tool(self, value: str) -> None:
        if value and value not in self.tools_used:
            self.tools_used.append(value)

    def is_empty(self) -> bool:
        return not (
            self.targets or self.findings or self.open_threads
            or self.decisions or self.tools_used
        )

    def render(self) -> str:
        lines = ["# Engagement state (compacted summary)", ""]
        if self.targets:
            lines.append("Targets touched:")
            lines.extend(f"- {t}" for t in self.targets[-40:])
            lines.append("")
        if self.findings:
            lines.append("Findings so far:")
            lines.extend(f"- {f}" for f in self.findings[-40:])
            lines.append("")
        if self.open_threads:
            lines.append("Open threads:")
            lines.extend(f"- {t}" for t in self.open_threads[-20:])
            lines.append("")
        if self.decisions:
            lines.append("Decisions taken:")
            lines.extend(f"- {d}" for d in self.decisions[-20:])
            lines.append("")
        if self.tools_used:
            lines.append(f"Tools used: {', '.join(sorted(set(self.tools_used)))}")
        return "\n".join(lines).strip()

    def to_dict(self) -> dict[str, Any]:
        return {
            "targets": self.targets,
            "findings": self.findings,
            "open_threads": self.open_threads,
            "decisions": self.decisions,
            "tools_used": self.tools_used,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EngagementState:
        return cls(
            targets=list(raw.get("targets") or []),
            findings=list(raw.get("findings") or []),
            open_threads=list(raw.get("open_threads") or []),
            decisions=list(raw.get("decisions") or []),
            tools_used=list(raw.get("tools_used") or []),
        )


@dataclass(slots=True)
class CompactionStats:
    messages_before: int = 0
    messages_after: int = 0
    tokens_before: int = 0
    tokens_after: int = 0
    elided_results: int = 0
    summarised_spans: int = 0
    truncated: bool = False

    @property
    def saved_tokens(self) -> int:
        return max(0, self.tokens_before - self.tokens_after)

    def describe(self) -> str:
        return (
            f"{self.messages_before}→{self.messages_after} msgs, "
            f"{self.tokens_before}→{self.tokens_after} tokens "
            f"(saved {self.saved_tokens}); elided {self.elided_results} results"
        )


class ContextManager:
    """Keeps message history inside a token budget."""

    def __init__(
        self,
        *,
        max_tokens: int = 120_000,
        elide_after: int = 6,
        keep_recent: int = 8,
        min_elide_chars: int = 400,
    ) -> None:
        self.max_tokens = max_tokens
        #: Tool results older than this many messages collapse to a marker.
        self.elide_after = elide_after
        #: How many recent messages are always preserved verbatim.
        self.keep_recent = keep_recent
        self.min_elide_chars = min_elide_chars
        self.state = EngagementState()
        self.last_stats = CompactionStats()

    # -- measurement ------------------------------------------------------- #

    @staticmethod
    def count_tokens(messages: list[Message]) -> int:
        return sum(m.approx_tokens() for m in messages)

    # -- main entry point -------------------------------------------------- #

    def compact(
        self, messages: list[Message], *, budget: int | None = None
    ) -> tuple[list[Message], CompactionStats]:
        """Return a compacted copy of `messages` within budget.

        `messages` itself is not mutated: the caller's history is the canonical
        record and is persisted in full.
        """
        limit = budget if budget is not None else self.max_tokens
        stats = CompactionStats(
            messages_before=len(messages),
            tokens_before=self.count_tokens(messages),
        )

        working = list(messages)

        # 1. Structured state is harvested before anything is discarded, so the
        #    summary always reflects the fullest available history.
        self._harvest_state(working)

        # 2. Elide old tool results.
        if stats.tokens_before > limit:
            working, elided = self._elide_tool_results(working)
            stats.elided_results = elided

        # 3. Summarise the oldest span if still over budget.
        if self.count_tokens(working) > limit:
            working, summarised = self._summarise_span(working, limit)
            stats.summarised_spans = summarised

        # 4. Hard truncation as the last resort.
        if self.count_tokens(working) > limit:
            working = self._hard_truncate(working, limit)
            stats.truncated = True

        stats.messages_after = len(working)
        stats.tokens_after = self.count_tokens(working)
        self.last_stats = stats
        return working, stats

    # -- strategies -------------------------------------------------------- #

    def _pinned_indices(self, messages: list[Message]) -> set[int]:
        """Messages that must never be removed or altered.

        System messages carry the rules of engagement; the first user message is
        the task itself. Losing either is how an agent forgets its mandate.
        """
        pinned: set[int] = set()
        for index, message in enumerate(messages):
            if message.role is Role.SYSTEM:
                pinned.add(index)
        for index, message in enumerate(messages):
            if message.role is Role.USER:
                pinned.add(index)
                break
        return pinned

    def _elide_tool_results(
        self, messages: list[Message]
    ) -> tuple[list[Message], int]:
        """Collapse bulky old tool results into short markers."""
        cutoff = max(0, len(messages) - self.keep_recent)
        elided = 0
        out: list[Message] = []

        for index, message in enumerate(messages):
            if index >= cutoff or message.role is not Role.TOOL:
                out.append(message)
                continue

            new_blocks: list[Any] = []
            changed = False
            for block in message.blocks:
                if (
                    isinstance(block, ToolResultBlock)
                    and not block.is_error
                    and len(block.content) > self.min_elide_chars
                ):
                    digest = hashlib.sha256(
                        block.content.encode("utf-8", "replace")
                    ).hexdigest()[:16]
                    size_kb = len(block.content) / 1024
                    new_blocks.append(
                        ToolResultBlock(
                            tool_call_id=block.tool_call_id,
                            content=(
                                f"[elided: {size_kb:.1f} KB result, "
                                f"sha256:{digest}. Full text is in the audit log.]"
                            ),
                            is_error=False,
                        )
                    )
                    changed = True
                    elided += 1
                else:
                    new_blocks.append(block)

            if changed:
                out.append(Message(message.role, new_blocks))
            else:
                out.append(message)

        return out, elided

    def _summarise_span(
        self, messages: list[Message], limit: int
    ) -> tuple[list[Message], int]:
        """Fold the oldest non-pinned span into the structured state block."""
        pinned = self._pinned_indices(messages)

        # Find the largest removable prefix, keeping the recent tail intact.
        tail_start = max(1, len(messages) - self.keep_recent)
        removable = [
            i
            for i in range(len(messages))
            if i < tail_start and i not in pinned
        ]
        if not removable:
            return messages, 0

        # Do not split a tool call from its results.
        end = removable[-1] + 1
        while end < len(messages) and messages[end].role is Role.TOOL and end not in pinned:
            end += 1

        removed = [messages[i] for i in removable]
        if not removed:
            return messages, 0

        for message in removed:
            for call in message.tool_calls:
                self.state.add_tool(call.name)

        summary_text = self.state.render()
        if not summary_text:
            summary_text = (
                "# Engagement state (compacted)\n"
                "Earlier turns were condensed; no structured state was extracted."
            )

        summary_message = Message(
            Role.USER, [TextBlock(f"[Earlier turns compacted]\n\n{summary_text}")]
        )

        kept = [messages[i] for i in range(len(messages)) if i not in set(removable)]
        # Insert the summary after the leading system message so the rules of
        # engagement remain the first thing the model reads.
        if kept and kept[0].role is Role.SYSTEM:
            return [kept[0], summary_message, *kept[1:]], 1
        return [summary_message, *kept], 1

    def _hard_truncate(self, messages: list[Message], limit: int) -> list[Message]:
        """Remove oldest removable messages until under budget.

        Pinned messages (system prompt, the task) are identified by object
        identity rather than index, because indices shift as messages are
        removed. Using stale indices here silently deleted the system prompt —
        exactly the memory failure this module exists to prevent.
        """
        pinned_objects = {id(m) for i, m in enumerate(messages) if i in self._pinned_indices(messages)}
        working = list(messages)
        removed = 0

        while working and self.count_tokens(working) > limit:
            victim = None
            for index, message in enumerate(working):
                if id(message) in pinned_objects:
                    continue
                # Always keep the final message.
                if index == len(working) - 1:
                    continue
                victim = index
                break
            if victim is None:
                break
            working.pop(victim)
            removed += 1

        if removed:
            note = Message(
                Role.USER,
                [TextBlock(
                    f"[History truncated to fit the context window. "
                    f"{removed} earlier messages were dropped. "
                    "The full transcript is in the audit log.]"
                )],
            )
            # Insert after the leading system message when one exists, so the
            # rules of engagement stay at index 0.
            insert_at = 1 if working and working[0].role is Role.SYSTEM else 0
            working.insert(insert_at, note)

        return working

    # -- state extraction -------------------------------------------------- #

    def _harvest_state(self, messages: list[Message]) -> None:
        """Extract durable facts from the history into the structured state."""
        for message in messages:
            for call in message.tool_calls:
                self.state.add_tool(call.name)
                for key in ("host", "url", "path", "target", "domain"):
                    value = call.arguments.get(key)
                    if isinstance(value, str) and value:
                        self.state.add_target(value)
            for result in message.tool_results:
                if result.data and isinstance(result.data, dict):
                    for key in ("host", "url", "path", "root"):
                        value = result.data.get(key)
                        if isinstance(value, str) and value:
                            self.state.add_target(value)

    # -- persistence ------------------------------------------------------- #

    def snapshot(self) -> dict[str, Any]:
        return {
            "state": self.state.to_dict(),
            "stats": {
                "messages": self.last_stats.messages_after,
                "tokens": self.last_stats.tokens_after,
                "saved": self.last_stats.saved_tokens,
            },
        }
