"""The work queue: what an agent may work on, and nothing else.

The failure this exists to prevent is the one the user named directly: an agent
tests a tenth of the surface and declares the phase done. The fix is structural,
not motivational — **the agent never chooses its work.** The engine derives every
remaining cell from the ledger, leases one to a worker at a time, and a phase can
only complete when the ledger has no pending cells left. An agent that wants to
stop early has to explain that to a data structure.

Leases make the queue safe when two workers run in parallel: a cell is leased to
one worker for a bounded time, and an expired lease returns to the queue rather
than being lost. Attempts are counted, so a cell that keeps failing becomes a
recorded `partial` with a reason instead of an infinite loop.
"""

from __future__ import annotations

import sqlite3
import time
from dataclasses import dataclass
from typing import Any

from .ledger import Ledger

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(slots=True)
class WorkItem:
    id: str
    endpoint_id: int
    vuln_class: str
    method: str
    url: str
    path_shape: str
    params: list[str]
    auth: bool
    severity_hint: str
    attempts: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "endpoint_id": self.endpoint_id,
            "class": self.vuln_class,
            "method": self.method,
            "url": self.url,
            "path_shape": self.path_shape,
            "params": self.params,
            "auth": self.auth,
            "severity_hint": self.severity_hint,
            "attempts": self.attempts,
        }

    def brief(self) -> str:
        """The task text handed to a worker: specific, bounded, checkable."""
        params = ", ".join(self.params) if self.params else "none"
        return (
            f"Test {self.method} {self.path_shape} for {self.vuln_class}.\n"
            f"URL: {self.url}\n"
            f"Parameters: {params}\n"
            f"Authenticated: {'yes' if self.auth else 'no'}\n"
            f"Expected impact if real: {self.severity_hint}\n\n"
            "Return a verdict of confirmed | dead | partial | skipped. A skip needs a "
            "reason. Every claim needs a request or a file you can cite."
        )


class WorkQueue:
    """Derives agent-tier work items from the ledger and leases them."""

    def __init__(
        self,
        ledger: Ledger,
        *,
        max_attempts: int = 3,
        lease_seconds: float = 900.0,
    ) -> None:
        self.ledger = ledger
        self.max_attempts = max_attempts
        self.lease_seconds = lease_seconds

    # -- plumbing ---------------------------------------------------------- #

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.ledger.path, timeout=30)
        connection.row_factory = sqlite3.Row
        return connection

    def _leases(self) -> dict[str, dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM leases").fetchall()
        return {row["item_id"]: dict(row) for row in rows}

    @staticmethod
    def item_id(endpoint_id: int, vuln_class: str) -> str:
        return f"wi_{endpoint_id}_{vuln_class}"

    # -- queue ------------------------------------------------------------- #

    def pending(self) -> int:
        """Cells the agent tier still owns."""
        return len(self._candidates(self._leases()))

    def _candidates(self, leases: dict[str, dict[str, Any]]) -> list[WorkItem]:
        endpoints = {endpoint["id"]: endpoint for endpoint in self.ledger.endpoints()}
        now = time.time()
        items: list[WorkItem] = []
        for cell in self.ledger.matrix():
            if cell.status != "pending":
                continue
            if self.ledger.is_deterministic(cell.vuln_class):
                continue  # the sweep owns these
            item_id = self.item_id(cell.endpoint_id, cell.vuln_class)
            lease = leases.get(item_id)
            if lease and lease["leased_until"] > now:
                continue  # someone is working on it
            endpoint = endpoints.get(cell.endpoint_id)
            if endpoint is None:
                continue
            items.append(
                WorkItem(
                    id=item_id,
                    endpoint_id=cell.endpoint_id,
                    vuln_class=cell.vuln_class,
                    method=cell.method,
                    url=endpoint["url"],
                    path_shape=cell.path_shape,
                    params=list(endpoint.get("params") or []),
                    auth=bool(endpoint.get("auth")),
                    severity_hint=cell.severity_hint,
                    attempts=int(lease["attempts"]) if lease else 0,
                )
            )
        items.sort(
            key=lambda item: (
                SEVERITY_RANK.get(item.severity_hint, 9),
                item.attempts,
                item.path_shape,
                item.vuln_class,
            )
        )
        return items

    def next(self, worker: str) -> WorkItem | None:
        """Lease the highest-value pending item to `worker`, or None."""
        leases = self._leases()
        candidates = self._candidates(leases)

        # Retire capped items in a pass of their own *before* leasing anything.
        # Doing it inside the lease loop meant a capped item (attempts == cap) sorted
        # behind every fresh item and was never reached — a cell that silently
        # vanished from the queue instead of becoming a recorded `partial`.
        remaining: list[WorkItem] = []
        for item in candidates:
            if item.attempts >= self.max_attempts:
                self.ledger.record_test(
                    item.endpoint_id,
                    item.vuln_class,
                    "partial",
                    reason=(
                        f"attempt cap reached ({self.max_attempts}); the engine could "
                        "not close this cell, so it is reported as partial rather than "
                        "assumed clean"
                    ),
                    worker=worker,
                )
                self._drop(item.id)
            else:
                remaining.append(item)

        if not remaining:
            return None
        item = remaining[0]

        with self._connect() as connection:
            connection.execute(
                "INSERT INTO leases (item_id, campaign_id, worker, leased_until, attempts) "
                "VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(item_id) DO UPDATE SET worker = excluded.worker, "
                " leased_until = excluded.leased_until, attempts = excluded.attempts",
                (
                    item.id,
                    self.ledger.campaign_id,
                    worker,
                    time.time() + self.lease_seconds,
                    item.attempts + 1,
                ),
            )
        item.attempts += 1
        return item

    def release(
        self,
        item: WorkItem,
        status: str,
        *,
        reason: str = "",
        evidence: str = "",
        worker: str = "",
    ) -> None:
        """Record a worker's verdict and free the lease."""
        self.ledger.record_test(
            item.endpoint_id,
            item.vuln_class,
            status,
            reason=reason,
            evidence=evidence,
            worker=worker or "worker",
        )
        self._drop(item.id)

    def _drop(self, item_id: str) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM leases WHERE item_id = ?", (item_id,))

    def stats(self) -> dict[str, Any]:
        leases = self._leases()
        now = time.time()
        return {
            "pending": self.pending(),
            "leased": sum(1 for lease in leases.values() if lease["leased_until"] > now),
            "expired": sum(1 for lease in leases.values() if lease["leased_until"] <= now),
            "max_attempts": self.max_attempts,
        }
