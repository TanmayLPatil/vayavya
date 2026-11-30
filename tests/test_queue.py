"""Work queue and progress watchdog.

The queue tests assert the structural guarantee: an agent can only get work the
engine chose, cannot be handed the same cell twice concurrently, and cannot make a
cell disappear by getting bored — every pending cell is either closed with a
verdict or escalated to `partial` by the attempt cap.
"""

from __future__ import annotations

import sqlite3
import time

import pytest

from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.queue import WorkQueue
from vayavya.coverage.watchdog import ProgressWatch


@pytest.fixture()
def ledger(tmp_path) -> Ledger:
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-queue")
    # An authenticated write endpoint produces agent-tier cells (idor, authz,
    # massassign, csrf) and one deterministic cell (headers) to prove the split.
    ledger.add_endpoint(
        method="PATCH", url="https://api.lab.test/users/42?email=x", params=["email"], auth=True
    )
    return ledger


def test_queue_skips_cells_the_sweep_owns(ledger):
    queue = WorkQueue(ledger)
    items = []
    while (item := queue.next("w1")) is not None:
        items.append(item)
    classes = {item.vuln_class for item in items}
    assert "idor" in classes
    assert "authz" in classes
    assert "headers" not in classes, "deterministic cells belong to the sweep"


def test_leased_items_are_not_handed_to_a_second_worker(ledger):
    queue = WorkQueue(ledger)
    first = queue.next("w1")
    second = queue.next("w2")
    assert first is not None and second is not None
    assert first.id != second.id
    assert queue.stats()["leased"] == 2


def test_release_records_the_verdict_and_frees_the_lease(ledger):
    queue = WorkQueue(ledger)
    before = queue.pending()
    item = queue.next("w1")
    assert item is not None

    queue.release(item, "dead", reason="checked as both accounts", evidence=item.url, worker="w1")

    cell = ledger.test_for(item.endpoint_id, item.vuln_class)
    assert cell["status"] == "dead"
    assert cell["worker"] == "w1"
    assert queue.pending() == before - 1


def test_expired_lease_returns_to_the_queue(ledger):
    queue = WorkQueue(ledger, lease_seconds=0.01)
    item = queue.next("w1")
    assert item is not None
    time.sleep(0.05)

    # An expired lease returns to the pool; fresher cells sort first, so drain and
    # look for the item rather than assuming it is handed back immediately.
    seen: dict[str, int] = {}
    while (again := queue.next("w2")) is not None:
        seen[again.id] = again.attempts
        queue.release(again, "dead", reason="drained")
    assert seen[item.id] == 2


def test_attempt_cap_turns_a_lost_cell_into_partial_not_silence(tmp_path):
    ledger = Ledger(Workspace(tmp_path / "ws2"), "cmp-cap")
    ledger.add_endpoint(
        method="GET", url="https://api.lab.test/logic?step=1", params=["step"], auth=True
    )
    queue = WorkQueue(ledger, max_attempts=1, lease_seconds=0.01)
    first = queue.next("w1")
    assert first is not None
    time.sleep(0.05)  # lease expires without a verdict

    nxt = queue.next("w2")  # triggers the cap for that item, returns something else or None
    _ = nxt
    cell = ledger.test_for(first.endpoint_id, first.vuln_class)
    assert cell is not None
    assert cell["status"] == "partial"
    assert "attempt cap" in cell["reason"]


def test_queue_reports_expired_leases(ledger):
    queue = WorkQueue(ledger, lease_seconds=0.01)
    queue.next("w1")
    time.sleep(0.05)
    stats = queue.stats()
    assert stats["expired"] >= 1
    assert stats["leased"] == 0


def test_item_brief_is_specific_enough_to_act_on(ledger):
    queue = WorkQueue(ledger)
    item = queue.next("w1")
    assert item is not None
    brief = item.brief()
    assert item.url in brief
    assert item.vuln_class in brief
    assert "email" in brief
    assert "Return a verdict" in brief


def test_every_pending_agent_cell_is_eventually_accounted_for(ledger):
    """Drain the queue the way a runner would and prove nothing vanishes."""
    queue = WorkQueue(ledger)
    handled = 0
    while (item := queue.next("w")) is not None:
        queue.release(item, "dead", reason="drained in test")
        handled += 1
        assert handled < 100, "queue is not making progress"
    assert queue.pending() == 0
    remaining = [cell for cell in ledger.matrix() if cell.status == "pending"]
    assert remaining, "deterministic cells are not the queue's business"
    assert all(ledger.is_deterministic(cell.vuln_class) for cell in remaining)


def test_lease_table_lives_in_the_ledger_database(ledger):
    WorkQueue(ledger).next("w1")
    connection = sqlite3.connect(ledger.path)
    try:
        rows = connection.execute("SELECT COUNT(*) FROM leases").fetchone()
    finally:
        connection.close()
    assert rows[0] == 1


# --------------------------------------------------------------------------- #
# Watchdog
# --------------------------------------------------------------------------- #


def test_watchdog_escalates_after_a_window_without_progress():
    watch = ProgressWatch(window=3)
    assert watch.observe(ledger_rows_added=0)["stuck"] is False
    assert watch.observe(ledger_rows_added=0)["stuck"] is False
    result = watch.observe(ledger_rows_added=0, tool_calls=9)
    assert result["stuck"] is True
    assert result["suggestion"]
    assert result["tool_calls_without_progress"] == 9


def test_progress_resets_the_streak():
    watch = ProgressWatch(window=3)
    watch.observe(ledger_rows_added=0)
    watch.observe(ledger_rows_added=0)
    watch.observe(ledger_rows_added=2)
    result = watch.observe(ledger_rows_added=0)
    assert result["stuck"] is False
    assert result["streak"] == 1


def test_escalation_cycles_through_strategies():
    watch = ProgressWatch(window=1)
    first = watch.observe(ledger_rows_added=0)["suggestion"]
    second = watch.observe(ledger_rows_added=0)["suggestion"]
    assert first != second
    assert watch.report()["escalations"] == 2
