"""CVE intelligence: match observed versions to known vulnerabilities.

The field complaint was "agents don't report recent CVEs on vulnerable targets".
The fix is not a model that remembers CVEs — it is a local, updatable index and a
deterministic version comparison, because memory is exactly what a model gets
wrong (stale ids, invented ranges, hallucinated severity).

Everything here is offline and testable: an importer for NVD-shaped JSON, a normal
form for the index, a version comparator, and a matcher that ranks by exploit
likelihood (CISA KEV first, then EPSS, then recency).

The honesty rule the rest of the system depends on: a version match is a
**hypothesis**, not a finding. It says "this product version falls inside a
published affected range". Whether the flaw is reachable and exploitable is what
validation decides, and the engine reports it that way.
"""

from __future__ import annotations

import json
import re
import sqlite3
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

VERSION_TOKEN = re.compile(r"\d+|[A-Za-z]+")
CPE_PATTERN = re.compile(r"^cpe:2\.3:[aho]:([^:]*):([^:]*):([^:]*):")


@dataclass(slots=True)
class VersionRange:
    start: str = ""
    start_inclusive: bool = True
    end: str = ""
    end_inclusive: bool = False

    def contains(self, version: str) -> bool:
        if self.start:
            comparison = compare_versions(version, self.start)
            if comparison < 0 or (comparison == 0 and not self.start_inclusive):
                return False
        if self.end:
            comparison = compare_versions(version, self.end)
            if comparison > 0 or (comparison == 0 and not self.end_inclusive):
                return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "start": self.start,
            "start_inclusive": self.start_inclusive,
            "end": self.end,
            "end_inclusive": self.end_inclusive,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> VersionRange:
        return cls(
            start=str(raw.get("start", "")),
            start_inclusive=bool(raw.get("start_inclusive", True)),
            end=str(raw.get("end", "")),
            end_inclusive=bool(raw.get("end_inclusive", False)),
        )


@dataclass(slots=True)
class Cve:
    cve_id: str
    product: str
    summary: str = ""
    severity: str = "unknown"
    cvss: float = 0.0
    published: str = ""
    kev: bool = False
    epss: float = 0.0
    ranges: list[VersionRange] = field(default_factory=list)

    def affects(self, version: str) -> bool:
        if not self.ranges:
            return False
        return any(item.contains(version) for item in self.ranges)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "product": self.product,
            "summary": self.summary,
            "severity": self.severity,
            "cvss": self.cvss,
            "published": self.published,
            "kev": self.kev,
            "epss": self.epss,
            "ranges": [item.to_dict() for item in self.ranges],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Cve:
        return cls(
            cve_id=str(raw.get("cve_id", "")),
            product=str(raw.get("product", "")).lower(),
            summary=str(raw.get("summary", "")),
            severity=str(raw.get("severity", "unknown")).lower(),
            cvss=float(raw.get("cvss", 0) or 0),
            published=str(raw.get("published", "")),
            kev=bool(raw.get("kev", False)),
            epss=float(raw.get("epss", 0) or 0),
            ranges=[VersionRange.from_dict(item) for item in raw.get("ranges") or []],
        )


@dataclass(slots=True)
class Match:
    cve: Cve
    product: str
    version: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve.cve_id,
            "product": self.product,
            "version": self.version,
            "severity": self.cve.severity,
            "cvss": self.cve.cvss,
            "kev": self.cve.kev,
            "epss": self.cve.epss,
            "published": self.cve.published,
            "summary": self.cve.summary,
        }

    @property
    def rank(self) -> tuple[int, float, str]:
        return (0 if self.cve.kev else 1, -self.cve.epss, _invert(self.cve.published))


# --------------------------------------------------------------------------- #
# Version comparison
# --------------------------------------------------------------------------- #


def version_tokens(version: str) -> list[tuple[int, Any]]:
    """Turn a version string into comparable tokens.

    Numeric segments compare numerically (so 1.18.10 > 1.18.9), alphabetic segments
    compare case-insensitively and sort after numbers at the same position. This is
    not semver: vendor versions are messier than semver pretends.
    """
    tokens: list[tuple[int, Any]] = []
    for token in VERSION_TOKEN.findall(version.lower()):
        if token.isdigit():
            tokens.append((0, int(token)))
        else:
            tokens.append((1, token))
    return tokens


def compare_versions(left: str, right: str) -> int:
    """-1, 0 or 1. Missing trailing segments count as zero."""
    a = version_tokens(left)
    b = version_tokens(right)
    for index in range(max(len(a), len(b))):
        one = a[index] if index < len(a) else (0, 0)
        two = b[index] if index < len(b) else (0, 0)
        if one == two:
            continue
        return -1 if one < two else 1
    return 0


def _invert(published: str) -> str:
    """Sort newest first when used ascending."""
    return "".join(chr(255 - ord(char)) if ord(char) < 255 else char for char in published)


# --------------------------------------------------------------------------- #
# Store
# --------------------------------------------------------------------------- #


SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY,
    product TEXT NOT NULL,
    summary TEXT DEFAULT '',
    severity TEXT DEFAULT 'unknown',
    cvss REAL DEFAULT 0,
    published TEXT DEFAULT '',
    kev INTEGER DEFAULT 0,
    epss REAL DEFAULT 0,
    ranges TEXT DEFAULT '[]',
    updated_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_cves_product ON cves(product);
"""


class IntelStore:
    """A local CVE index. Small enough to ship, big enough to be useful."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        return connection

    # -- writes ------------------------------------------------------------ #

    def upsert(self, entries: Iterable[Cve]) -> int:
        written = 0
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self._connect() as connection:
            for entry in entries:
                if not entry.cve_id or not entry.product:
                    continue
                connection.execute(
                    "INSERT INTO cves (cve_id, product, summary, severity, cvss, published, "
                    "kev, epss, ranges, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) "
                    "ON CONFLICT(cve_id) DO UPDATE SET product = excluded.product, "
                    " summary = excluded.summary, severity = excluded.severity, "
                    " cvss = excluded.cvss, published = excluded.published, "
                    " kev = excluded.kev, epss = excluded.epss, ranges = excluded.ranges, "
                    " updated_at = excluded.updated_at",
                    (
                        entry.cve_id,
                        entry.product,
                        entry.summary,
                        entry.severity,
                        entry.cvss,
                        entry.published,
                        1 if entry.kev else 0,
                        entry.epss,
                        json.dumps([item.to_dict() for item in entry.ranges]),
                        stamp,
                    ),
                )
                written += 1
        return written

    # -- reads ------------------------------------------------------------- #

    def count(self) -> int:
        with self._connect() as connection:
            row = connection.execute("SELECT COUNT(*) AS n FROM cves").fetchone()
        return int(row["n"])

    def for_product(self, product: str) -> list[Cve]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM cves WHERE product = ?", (product.strip().lower(),)
            ).fetchall()
        return [_row_to_cve(row) for row in rows]

    def match(self, fingerprints: Iterable[dict[str, str]]) -> list[Match]:
        """Match `[{product, version}]` against the index, best first."""
        matches: list[Match] = []
        for fingerprint in fingerprints:
            product = str(fingerprint.get("product", "")).strip().lower()
            version = str(fingerprint.get("version", "")).strip()
            if not product or not version:
                continue
            for entry in self.for_product(product):
                if entry.affects(version):
                    matches.append(Match(cve=entry, product=product, version=version))
        matches.sort(key=lambda item: item.rank)
        return matches

    def recent(self, *, limit: int = 20) -> list[Cve]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM cves ORDER BY published DESC LIMIT ?", (limit,)
            ).fetchall()
        return [_row_to_cve(row) for row in rows]

    # -- import ------------------------------------------------------------ #

    def import_normalised(self, payload: Any) -> int:
        """Import the normal form (`[{cve_id, product, ranges, ...}]`)."""
        entries = payload if isinstance(payload, list) else payload.get("cves", [])
        return self.upsert(Cve.from_dict(item) for item in entries if isinstance(item, dict))

    def import_nvd(self, payload: Any, *, product_hint: str = "") -> int:
        """Import an NVD-shaped document (the `vulnerabilities` array)."""
        entries = payload.get("vulnerabilities", []) if isinstance(payload, dict) else payload
        parsed: list[Cve] = []
        for item in entries or []:
            cve = _parse_nvd_entry(item, product_hint=product_hint)
            if cve is not None:
                parsed.append(cve)
        return self.upsert(parsed)


# --------------------------------------------------------------------------- #
# NVD parsing
# --------------------------------------------------------------------------- #


def _parse_nvd_entry(item: Any, *, product_hint: str = "") -> Cve | None:
    if not isinstance(item, dict):
        return None
    body = item.get("cve") or item
    cve_id = str(body.get("id", ""))
    if not cve_id:
        return None

    summary = ""
    for description in body.get("descriptions") or []:
        if str(description.get("lang", "en")) == "en":
            summary = str(description.get("value", ""))
            break

    severity, cvss = _nvd_severity(body)
    product, ranges = _nvd_cpe_ranges(body)
    product = product or product_hint.lower()
    if not product:
        return None

    return Cve(
        cve_id=cve_id,
        product=product,
        summary=summary[:1000],
        severity=severity,
        cvss=cvss,
        published=str(body.get("published", ""))[:10],
        ranges=ranges,
    )


def _nvd_severity(body: dict[str, Any]) -> tuple[str, float]:
    metrics = body.get("metrics") or {}
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for entry in metrics.get(key) or []:
            data = entry.get("cvssData") or {}
            if "baseScore" in data:
                return (
                    str(data.get("baseSeverity", entry.get("baseSeverity", "unknown"))).lower(),
                    float(data.get("baseScore", 0) or 0),
                )
    return "unknown", 0.0


def _nvd_cpe_ranges(body: dict[str, Any]) -> tuple[str, list[VersionRange]]:
    product = ""
    ranges: list[VersionRange] = []
    for configuration in body.get("configurations") or []:
        for node in configuration.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                criteria = str(match.get("criteria", ""))
                parsed = CPE_PATTERN.match(criteria)
                if not parsed:
                    continue
                if not product:
                    product = parsed.group(2).lower()
                start = str(match.get("versionStartIncluding", "") or "")
                start_exclusive = str(match.get("versionStartExcluding", "") or "")
                end = str(match.get("versionEndIncluding", "") or "")
                end_exclusive = str(match.get("versionEndExcluding", "") or "")
                if start or start_exclusive or end or end_exclusive:
                    ranges.append(
                        VersionRange(
                            start=start or start_exclusive,
                            start_inclusive=bool(start),
                            end=end or end_exclusive,
                            end_inclusive=bool(end),
                        )
                    )
                elif parsed.group(3) and parsed.group(3) != "*":
                    # An exact-version CPE: represent it as a one-version range.
                    version = parsed.group(3)
                    ranges.append(
                        VersionRange(start=version, start_inclusive=True,
                                     end=version, end_inclusive=True)
                    )
    return product, ranges


def _row_to_cve(row: sqlite3.Row) -> Cve:
    return Cve(
        cve_id=row["cve_id"],
        product=row["product"],
        summary=row["summary"],
        severity=row["severity"],
        cvss=float(row["cvss"]),
        published=row["published"],
        kev=bool(row["kev"]),
        epss=float(row["epss"]),
        ranges=[VersionRange.from_dict(item) for item in json.loads(row["ranges"] or "[]")],
    )
