"""The coverage ledger: assets, endpoints, and every test cell, in SQLite.

This database is what makes the "100 % coverage" claim checkable instead of
rhetorical. Three properties are enforced by the schema rather than by discipline:

* **Discoveries are not authorisations.** Every asset carries a `scope_status`;
  an out-of-scope discovery is stored with `out_of_scope` and never becomes a scan
  target.
* **A test cell is unique per (endpoint, class).** Re-testing updates a row instead
  of appending a duplicate, which is the mechanical answer to "agents re-test the
  same endpoint and report the same finding twice".
* **Cells exist only where a class applies.** The matrix is derived from each
  endpoint's method, parameters and authentication state, so "not applicable" and
  "not tested" can never be confused — and inapplicable cells cannot be used to
  inflate or deflate the completion percentage.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from ..campaign.workspace import Workspace
from ..coverage.classes import all_classes, applicable_classes

TERMINAL_STATUSES = frozenset({"confirmed", "dead", "partial", "skipped", "blocked"})
TEST_STATUSES = TERMINAL_STATUSES | {"pending"}

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX = re.compile(r"\b[0-9a-f]{16,}\b", re.I)
_NUMBER = re.compile(r"(?<=/)\d+(?=/|$)")
_LONG_SEGMENT = re.compile(r"(?<=/)[A-Za-z0-9_\-]{24,}(?=/|$)")

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT DEFAULT '',
    scope_status TEXT DEFAULT 'in_scope',
    tech TEXT DEFAULT '',
    first_seen TEXT DEFAULT '',
    UNIQUE(campaign_id, kind, value)
);

CREATE TABLE IF NOT EXISTS endpoints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id TEXT NOT NULL,
    method TEXT NOT NULL,
    url TEXT DEFAULT '',
    host TEXT DEFAULT '',
    path_shape TEXT NOT NULL,
    params TEXT DEFAULT '[]',
    auth INTEGER DEFAULT 0,
    source TEXT DEFAULT '',
    status INTEGER DEFAULT 0,
    content_type TEXT DEFAULT '',
    body_hash TEXT DEFAULT '',
    first_seen TEXT DEFAULT '',
    UNIQUE(campaign_id, method, path_shape)
);

CREATE TABLE IF NOT EXISTS tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id TEXT NOT NULL,
    endpoint_id INTEGER NOT NULL,
    vuln_class TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    reason TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    worker TEXT DEFAULT '',
    updated_at TEXT DEFAULT '',
    UNIQUE(endpoint_id, vuln_class)
);

CREATE INDEX IF NOT EXISTS idx_tests_status ON tests(campaign_id, status);

CREATE TABLE IF NOT EXISTS leases (
    item_id TEXT PRIMARY KEY,
    campaign_id TEXT NOT NULL,
    worker TEXT NOT NULL,
    leased_until REAL NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0
);
"""


@dataclass(slots=True)
class MatrixCell:
    endpoint_id: int
    method: str
    path_shape: str
    vuln_class: str
    severity_hint: str
    status: str
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "method": self.method,
            "path_shape": self.path_shape,
            "class": self.vuln_class,
            "severity_hint": self.severity_hint,
            "status": self.status,
            "reason": self.reason,
        }


class Ledger:
    """Campaign coverage state."""

    def __init__(self, workspace: Workspace, campaign_id: str) -> None:
        self.workspace = workspace
        self.campaign_id = campaign_id
        self.path: Path = workspace.path("state", "ledger.db")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._ensure()

    # -- plumbing ---------------------------------------------------------- #

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def _ensure(self) -> None:
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    # -- assets ------------------------------------------------------------ #

    def add_asset(
        self,
        kind: str,
        value: str,
        *,
        source: str = "",
        scope_status: str = "in_scope",
        tech: str = "",
    ) -> bool:
        """Insert an asset. Returns True when it was new."""
        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT OR IGNORE INTO assets "
                "(campaign_id, kind, value, source, scope_status, tech, first_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (self.campaign_id, kind, value, source, scope_status, tech, _now()),
            )
            return cursor.rowcount > 0

    def record_out_of_scope(self, value: str, *, kind: str, reason: str, source: str) -> bool:
        """Record a discovery that the brief does not authorise.

        Stored, not discarded: "we saw it and did not touch it" is a coverage fact
        and, for a programme that worries about researchers drifting, a useful one.

        The artifact line is written only when the asset is new. One IP addresses
        several hosts, and logging it once per host turns a five-line refusal list
        into noise that hides the interesting entries.
        """
        is_new = self.add_asset(kind, value, source=source, scope_status="out_of_scope")
        if is_new:
            self.workspace.append_jsonl(
                "raw/out-of-scope.jsonl",
                {
                    "value": value,
                    "kind": kind,
                    "reason": reason,
                    "source": source,
                    "at": _now(),
                },
            )
        return is_new

    def assets(self, *, scope_status: str = "") -> list[dict[str, Any]]:
        query = "SELECT * FROM assets WHERE campaign_id = ?"
        params: list[Any] = [self.campaign_id]
        if scope_status:
            query += " AND scope_status = ?"
            params.append(scope_status)
        with self._connect() as connection:
            rows = connection.execute(query + " ORDER BY kind, value", params).fetchall()
        return [dict(row) for row in rows]

    # -- endpoints --------------------------------------------------------- #

    def add_endpoint(
        self,
        *,
        method: str,
        url: str,
        source: str = "",
        params: Iterable[str] = (),
        auth: bool = False,
        status: int = 0,
        content_type: str = "",
        body_hash: str = "",
    ) -> int:
        from urllib.parse import urlparse

        parsed = urlparse(url)
        host = parsed.hostname or ""
        shape = path_shape(url)
        parameter_list = sorted({str(item) for item in params})
        with self._connect() as connection:
            connection.execute(
                "INSERT OR IGNORE INTO endpoints "
                "(campaign_id, method, url, host, path_shape, params, auth, source, status, "
                " content_type, body_hash, first_seen) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.campaign_id,
                    method.upper(),
                    url,
                    host,
                    shape,
                    json.dumps(parameter_list),
                    1 if auth else 0,
                    source,
                    status,
                    content_type,
                    body_hash,
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT id FROM endpoints WHERE campaign_id = ? AND method = ? AND path_shape = ?",
                (self.campaign_id, method.upper(), shape),
            ).fetchone()
        return int(row["id"])

    def endpoints(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM endpoints WHERE campaign_id = ? ORDER BY path_shape, method",
                (self.campaign_id,),
            ).fetchall()
        out = []
        for row in rows:
            record = dict(row)
            record["params"] = json.loads(record.get("params") or "[]")
            out.append(record)
        return out

    # -- tests ------------------------------------------------------------- #

    def record_test(
        self,
        endpoint_id: int,
        vuln_class: str,
        status: str,
        *,
        reason: str = "",
        evidence: str = "",
        worker: str = "",
    ) -> None:
        if status not in TEST_STATUSES:
            raise ValueError(
                f"unknown test status {status!r}; use one of {sorted(TEST_STATUSES)}"
            )
        if status == "skipped" and not reason:
            # A skip without a reason is indistinguishable from laziness; the
            # matrix refuses it so the phase cannot "complete" by skipping.
            raise ValueError("a skipped cell must record a reason")
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO tests "
                "(campaign_id, endpoint_id, vuln_class, status, reason, evidence, worker, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(endpoint_id, vuln_class) DO UPDATE SET "
                " status = excluded.status, reason = excluded.reason, "
                " evidence = excluded.evidence, worker = excluded.worker, "
                " updated_at = excluded.updated_at",
                (
                    self.campaign_id,
                    endpoint_id,
                    vuln_class,
                    status,
                    reason,
                    evidence,
                    worker,
                    _now(),
                ),
            )

    def test_for(self, endpoint_id: int, vuln_class: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM tests WHERE endpoint_id = ? AND vuln_class = ?",
                (endpoint_id, vuln_class),
            ).fetchone()
        return dict(row) if row else None

    # -- matrix ------------------------------------------------------------ #

    def matrix(self) -> list[MatrixCell]:
        endpoints = self.endpoints()
        with self._connect() as connection:
            records = connection.execute(
                "SELECT endpoint_id, vuln_class, status, reason FROM tests WHERE campaign_id = ?",
                (self.campaign_id,),
            ).fetchall()
        recorded = {(row["endpoint_id"], row["vuln_class"]): (row["status"], row["reason"])
                    for row in records}

        cells: list[MatrixCell] = []
        for endpoint in endpoints:
            classes = applicable_classes(
                method=endpoint["method"],
                param_count=len(endpoint["params"]),
                auth=bool(endpoint["auth"]),
            )
            for vuln_class in classes:
                status, reason = recorded.get(
                    (endpoint["id"], vuln_class.id), ("pending", "")
                )
                cells.append(
                    MatrixCell(
                        endpoint_id=endpoint["id"],
                        method=endpoint["method"],
                        path_shape=endpoint["path_shape"],
                        vuln_class=vuln_class.id,
                        severity_hint=vuln_class.severity_hint,
                        status=status,
                        reason=reason,
                    )
                )
        return cells

    def coverage(self, *, deterministic_only: bool = False) -> dict[str, Any]:
        cells = self.matrix()
        if deterministic_only:
            cells = [cell for cell in cells if _is_deterministic(cell.vuln_class)]
        counts: dict[str, int] = {}
        for cell in cells:
            counts[cell.status] = counts.get(cell.status, 0) + 1
        terminal = sum(count for status, count in counts.items() if status in TERMINAL_STATUSES)
        pending = counts.get("pending", 0)
        return {
            "cells": len(cells),
            "terminal": terminal,
            "pending": pending,
            "by_status": counts,
            "complete": pending == 0 and bool(cells),
        }

    def pending_cells(
        self, limit: int = 500, *, deterministic_only: bool = False
    ) -> list[MatrixCell]:
        cells = [cell for cell in self.matrix() if cell.status == "pending"]
        if deterministic_only:
            cells = [cell for cell in cells if _is_deterministic(cell.vuln_class)]
        return cells[:limit]

    def write_matrix(self) -> Path:
        """Persist the matrix as an artifact the report and UI both read."""
        cells = self.matrix()
        path = self.workspace.path("raw/coverage.json")
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "campaign_id": self.campaign_id,
            "generated_at": _now(),
            "coverage": self.coverage(),
            "cells": [cell.to_dict() for cell in cells],
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    # -- summaries --------------------------------------------------------- #

    def is_deterministic(self, vuln_class: str) -> bool:
        """Public view of the coverage split, for queue construction."""
        return _is_deterministic(vuln_class)

    def summary(self) -> dict[str, Any]:
        coverage = self.coverage()
        return {
            "campaign_id": self.campaign_id,
            "assets": len(self.assets()),
            "endpoints": len(self.endpoints()),
            "coverage": coverage,
        }


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def path_shape(url: str) -> str:
    """Normalise a path so `/events/123` and `/events/456` are one shape.

    Without this, a list endpoint with an ID in the path creates one row per
    object and the matrix becomes unmanageable — which is precisely how coverage
    tools end up sampling 10 % and calling it a day.
    """
    from urllib.parse import urlparse

    path = urlparse(url).path or "/"
    path = _UUID.sub("{uuid}", path)
    path = _HEX.sub("{hex}", path)
    path = _LONG_SEGMENT.sub("{token}", path)
    path = _NUMBER.sub("{id}", path)
    return path or "/"


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _is_deterministic(vuln_class: str) -> bool:
    """Can the deterministic tier close this class *in this build*?

    Both conditions matter. The catalogue says a class is analytically decidable;
    the checker table says a checker actually exists. Trusting the catalogue alone
    left cells pending forever for classes (secrets, JS sinks) that need bundle
    context the sweep does not have — and a permanent pending cell silently blocks
    every completion gate downstream.
    """
    from .checks import CHECKS
    from .classes import get as get_class

    klass = get_class(vuln_class)
    return bool(klass and klass.deterministic and vuln_class in CHECKS)


def class_count() -> int:
    return len(all_classes())
