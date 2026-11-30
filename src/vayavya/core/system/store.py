"""System tier persistence: SQLite campaigns, findings, and evidence.

SQLite is the right default for a local security tool: no server to install, one
file per engagement, trivially shareable and archivable, and it survives being
copied to a client machine. Postgres is a config option for team deployments, but
requiring it for a single operator would violate the "lightweight" constraint.

The schema is deliberately denormalised in one place: evidence is stored as JSON
on the finding rather than in its own table. Evidence is always read with its
parent finding and never queried independently, so a join would buy nothing and
cost clarity.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .models import (
    Campaign,
    CampaignStatus,
    Evidence,
    Finding,
    FindingStatus,
    severity_counts,
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS campaigns (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    engagement   TEXT NOT NULL DEFAULT '',
    client       TEXT NOT NULL DEFAULT '',
    operator     TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'active',
    objective    TEXT NOT NULL DEFAULT '',
    persona      TEXT NOT NULL DEFAULT '',
    scope_summary TEXT NOT NULL DEFAULT '',
    audit_log    TEXT NOT NULL DEFAULT '',
    created_at   REAL NOT NULL,
    updated_at   REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id           TEXT PRIMARY KEY,
    campaign_id  TEXT NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    severity     TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'open',
    confidence   TEXT NOT NULL DEFAULT 'medium',
    target       TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    impact       TEXT NOT NULL DEFAULT '',
    remediation  TEXT NOT NULL DEFAULT '',
    cwe          TEXT NOT NULL DEFAULT '',
    cve          TEXT NOT NULL DEFAULT '',
    "references" TEXT NOT NULL DEFAULT '[]',
    evidence     TEXT NOT NULL DEFAULT '[]',
    tags         TEXT NOT NULL DEFAULT '[]',
    created_at   REAL NOT NULL,
    updated_at   REAL NOT NULL,
    created_by   TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_findings_campaign ON findings(campaign_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
"""


class FindingsStore:
    """Thread-safe SQLite store for campaigns and findings."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._init_schema()

    # -- plumbing ---------------------------------------------------------- #

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(SCHEMA)
            self._migrate(conn)

    @staticmethod
    def _migrate(conn: sqlite3.Connection) -> None:
        """Add columns introduced after a database was first created.

        `CREATE TABLE IF NOT EXISTS` silently does nothing on an existing table,
        so a new column never appears in a database created by an older version.
        The failure is not a clean error: reads use `SELECT *` and `from_dict`
        falls back to defaults, so the field looks blank forever. Adding it here
        is what makes the campaign→audit-log binding apply to existing installs.
        """
        wanted = {
            "campaigns": {"audit_log": "TEXT NOT NULL DEFAULT ''"},
        }
        for table, columns in wanted.items():
            existing = {
                row["name"]
                for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
            }
            if not existing:
                continue  # table absent; the schema script just created it
            for name, definition in columns.items():
                if name not in existing:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {definition}")

    # -- campaigns --------------------------------------------------------- #

    def create_campaign(self, campaign: Campaign) -> Campaign:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO campaigns
                    (id, name, engagement, client, operator, status, objective,
                     persona, scope_summary, audit_log, created_at, updated_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    campaign.id, campaign.name, campaign.engagement,
                    campaign.client, campaign.operator, campaign.status.value,
                    campaign.objective, campaign.persona, campaign.scope_summary,
                    campaign.audit_log, campaign.created_at, campaign.updated_at,
                ),
            )
        return campaign

    def set_campaign_audit_log(self, campaign_id: str, audit_log: str) -> bool:
        """Bind a campaign to the audit log its runs write.

        Report generation resolves the log through this binding. Without it the
        only option is to guess — taking the newest `run-*.jsonl` in the audit
        directory — which attaches whichever engagement ran most recently to a
        report about a different one.
        """
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "UPDATE campaigns SET audit_log = ?, updated_at = ? WHERE id = ?",
                (str(audit_log), time.time(), campaign_id),
            )
        return cursor.rowcount > 0

    def get_campaign(self, campaign_id: str) -> Campaign | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM campaigns WHERE id = ?", (campaign_id,)
            ).fetchone()
        return Campaign.from_dict(dict(row)) if row else None

    def get_or_create_campaign(
        self,
        *,
        name: str,
        engagement: str = "",
        client: str = "",
        operator: str = "",
        objective: str = "",
        persona: str = "",
        scope_summary: str = "",
    ) -> Campaign:
        """Find a campaign by engagement id, else create one.

        Agents record findings without knowing the campaign id, so the store
        resolves it from the engagement. This keeps the agent's tool interface
        simple while still grouping findings correctly.
        """
        with self._lock:
            if engagement:
                with self._connect() as conn:
                    row = conn.execute(
                        "SELECT * FROM campaigns WHERE engagement = ? "
                        "ORDER BY created_at DESC LIMIT 1",
                        (engagement,),
                    ).fetchone()
                if row:
                    return Campaign.from_dict(dict(row))
            campaign = Campaign.create(
                name=name,
                engagement=engagement,
                client=client,
                operator=operator,
                objective=objective,
                persona=persona,
                scope_summary=scope_summary,
            )
            return self.create_campaign(campaign)

    def list_campaigns(self, limit: int = 100) -> list[Campaign]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM campaigns ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [Campaign.from_dict(dict(r)) for r in rows]

    def update_campaign_status(
        self, campaign_id: str, status: CampaignStatus
    ) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "UPDATE campaigns SET status = ?, updated_at = ? WHERE id = ?",
                (status.value, time.time(), campaign_id),
            )
        return cursor.rowcount > 0

    # -- findings ---------------------------------------------------------- #

    def add_finding(self, finding: Finding) -> Finding:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO findings
                    (id, campaign_id, title, severity, status, confidence,
                     target, description, impact, remediation, cwe, cve,
                     "references", evidence, tags, created_at, updated_at,
                     created_by)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    finding.id, finding.campaign_id, finding.title,
                    finding.severity.value, finding.status.value,
                    finding.confidence.value, finding.target,
                    finding.description, finding.impact, finding.remediation,
                    finding.cwe, finding.cve,
                    json.dumps(finding.references, ensure_ascii=False),
                    json.dumps(
                        [e.to_dict() for e in finding.evidence], ensure_ascii=False
                    ),
                    json.dumps(finding.tags, ensure_ascii=False),
                    finding.created_at, finding.updated_at, finding.created_by,
                ),
            )
        return finding

    def get_finding(self, finding_id: str) -> Finding | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM findings WHERE id = ?", (finding_id,)
            ).fetchone()
        return _row_to_finding(row) if row else None

    def list_findings(
        self,
        *,
        campaign_id: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        limit: int = 500,
    ) -> list[Finding]:
        query = "SELECT * FROM findings WHERE 1=1"
        params: list[Any] = []
        if campaign_id:
            query += " AND campaign_id = ?"
            params.append(campaign_id)
        if severity:
            query += " AND severity = ?"
            params.append(severity.strip().lower())
        if status:
            query += " AND status = ?"
            params.append(status.strip().lower())
        # Sort by severity rank then recency, so the most important surface first.
        query += (
            " ORDER BY CASE severity"
            " WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2"
            " WHEN 'low' THEN 3 ELSE 4 END, created_at DESC LIMIT ?"
        )
        params.append(limit)

        with self._lock, self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [_row_to_finding(r) for r in rows]

    def update_finding_status(
        self, finding_id: str, status: FindingStatus
    ) -> Finding | None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE findings SET status = ?, updated_at = ? WHERE id = ?",
                (status.value, time.time(), finding_id),
            )
        return self.get_finding(finding_id)

    def attach_evidence(self, finding_id: str, evidence: Evidence) -> Finding | None:
        with self._lock:
            finding = self.get_finding(finding_id)
            if finding is None:
                return None
            if any(e.id == evidence.id for e in finding.evidence):
                return finding
            finding.evidence.append(evidence)
            finding.updated_at = time.time()
            with self._connect() as conn:
                conn.execute(
                    "UPDATE findings SET evidence = ?, updated_at = ? WHERE id = ?",
                    (
                        json.dumps(
                            [e.to_dict() for e in finding.evidence], ensure_ascii=False
                        ),
                        finding.updated_at,
                        finding_id,
                    ),
                )
        return finding

    def delete_finding(self, finding_id: str) -> bool:
        with self._lock, self._connect() as conn:
            cursor = conn.execute("DELETE FROM findings WHERE id = ?", (finding_id,))
        return cursor.rowcount > 0

    # -- aggregation ------------------------------------------------------- #

    def summary(self, campaign_id: str | None = None) -> dict[str, Any]:
        findings = self.list_findings(campaign_id=campaign_id)
        by_status: dict[str, int] = {}
        for finding in findings:
            by_status[finding.status.value] = by_status.get(finding.status.value, 0) + 1

        return {
            "total": len(findings),
            "by_severity": severity_counts(findings),
            "by_status": by_status,
            "campaigns": len(self.list_campaigns()),
        }


def _row_to_finding(row: sqlite3.Row) -> Finding:
    raw = dict(row)
    for key in ("references", "evidence", "tags"):
        try:
            raw[key] = json.loads(raw.get(key) or "[]")
        except json.JSONDecodeError:
            raw[key] = []
    return Finding.from_dict(raw)
