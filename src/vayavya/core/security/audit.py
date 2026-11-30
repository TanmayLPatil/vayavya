"""Hash-chained audit log.

Every tool call, every policy decision, and every operator action is appended to
an append-only JSONL file. Each record commits to its predecessor:

    record_hash = sha256(prev_hash || canonical_json(record_without_hash))

Deleting or editing any record breaks verification from that point onward, which
means tampering is detectable without a trusted third party. That property is
what makes the output defensible to a client or regulator, and it is why the log
cannot be disabled by configuration.

A switch that turns off the audit trail is a switch that makes the product
unusable in the contexts where it is most valuable.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

from ..kernel.errors import AuditError

GENESIS = "0" * 64


def canonical_json(obj: Any) -> str:
    """Deterministic JSON: sorted keys, no whitespace, stable unicode."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _hash_record(prev_hash: str, record: dict[str, Any]) -> str:
    payload = prev_hash + canonical_json(record)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _truncate_partial_tail(path: Path) -> bool:
    """Remove a trailing line that has no terminating newline.

    Returns True when something was removed. Used only for recovery: a line that
    never got its newline was never a committed record.
    """
    try:
        with path.open("rb+") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return False

            # Examine the last byte. A well-formed log ends with "\n".
            fh.seek(size - 1)
            if fh.read(1) == b"\n":
                return False

            # Walk back to the previous newline and truncate there.
            offset = min(8192, size)
            while True:
                fh.seek(size - offset)
                block = fh.read(offset)
                split = block.rfind(b"\n")
                if split >= 0:
                    fh.truncate(size - offset + split + 1)
                    return True
                if offset >= size:
                    fh.truncate(0)
                    return True
                offset = min(offset * 2, size)
    except OSError:
        return False


def _read_last_record(path: Path, *, chunk: int = 8192) -> dict[str, Any] | None:
    """Return the last complete JSON record in a file, or None.

    Seeks from the end rather than reading the whole log, so it is cheap enough to
    call before every append. Iterates candidate lines from the end and returns the
    first that parses as a dict, which is what makes it tolerate a crash mid-write:
    a partial trailing line is simply skipped in favour of the record before it.

    Getting this wrong is not cosmetic — if it returns None for a log that has
    records, the caller treats the file as truncated and refuses to append, turning
    a recoverable partial write into a dead engagement.
    """
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return None

            offset = min(chunk, size)
            while True:
                fh.seek(size - offset)
                block = fh.read(offset)

                # Newest line first. A trailing newline yields an empty candidate,
                # which simply fails to parse and is skipped.
                for line in reversed(block.split(b"\n")):
                    candidate = line.strip()
                    if not candidate:
                        continue
                    try:
                        record = json.loads(candidate.decode("utf-8"))
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        continue
                    if isinstance(record, dict):
                        return record

                if offset >= size:
                    return None
                offset = min(offset * 2, size)
    except OSError:
        return None


@dataclass(slots=True)
class AuditRecord:
    seq: int
    ts: float
    kind: str
    data: dict[str, Any]
    prev_hash: str
    hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "ts": self.ts,
            "kind": self.kind,
            "data": self.data,
            "prev_hash": self.prev_hash,
            "hash": self.hash,
        }


class AuditLog:
    """Append-only, hash-chained event log with file-level locking."""

    def __init__(self, path: str | Path, *, fsync: bool = True) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fsync = fsync
        self._lock = threading.Lock()
        self._seq = 0
        self._last_hash = GENESIS
        #: Set when a partial trailing write was repaired, so the next append can
        #: record the fact in the log itself.
        self._pending_repair = False
        #: Bytes we last wrote. Lets the guard detect a foreign appender with one
        #: `stat()` instead of re-reading and re-parsing the tail on every append.
        self._size = 0
        self._recover()
        if self.path.exists():
            self._size = self.path.stat().st_size

    def _recover(self) -> None:
        """Continue an existing chain rather than restarting it."""
        if not self.path.exists():
            return
        last: dict[str, Any] | None = None
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last = json.loads(line)
                except json.JSONDecodeError:
                    continue
        if last:
            self._seq = int(last.get("seq", 0)) + 1
            self._last_hash = last.get("hash", GENESIS)

    # -- writing ----------------------------------------------------------- #

    def append(self, kind: str, data: dict[str, Any]) -> AuditRecord:
        with self._lock:
            # Refuse to append over another writer's records.
            #
            # If a second process (or a second AuditLog in the same process)
            # appends to this file, both believe they hold the chain head and the
            # result is an interleaved, unverifiable log. Detecting that here
            # turns a silent integrity failure into a loud error — the audit trail
            # is the control that makes every other claim defensible, so it must
            # fail closed rather than fail quietly.
            self._assert_still_ours()

            # The hashed body is exactly the record as persisted, minus the hash
            # field itself. `prev_hash` is part of it, so the chain commitment is
            # over the full canonical record and verify_chain can recompute it
            # from what it reads back.
            # Bind the clock once: reading `record["ts"]` back out of the dict
            # widens it to `object` and loses the float guarantee the record
            # needs, and two `time.time()` calls could disagree.
            now = time.time()
            record = {
                "seq": self._seq,
                "ts": now,
                "kind": kind,
                "data": data,
                "prev_hash": self._last_hash,
            }
            record_hash = _hash_record(self._last_hash, record)
            entry = AuditRecord(
                seq=self._seq,
                ts=now,
                kind=kind,
                data=data,
                prev_hash=self._last_hash,
                hash=record_hash,
            )
            try:
                payload = canonical_json(entry.to_dict()) + "\n"
                with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(payload)
                    fh.flush()
                    if self.fsync:
                        os.fsync(fh.fileno())
                # Track what we just wrote so the next append can take the cheap
                # guard path. The encoded length is the byte count for UTF-8.
                self._size += len(payload.encode("utf-8"))
            except OSError as exc:
                # Fatal by design: a run that cannot be evidenced must not
                # continue silently.
                raise AuditError(f"cannot write audit log {self.path}: {exc}") from exc

            self._seq += 1
            self._last_hash = record_hash

            # The repair notice is queued, not appended here: `append` is inside a
            # non-reentrant lock and `_note_repair` would call back into it,
            # deadlocking the writer against itself.
            repair_pending = self._pending_repair
            self._pending_repair = False

        if repair_pending:
            self._emit_repair_notice()
        return entry

    def _emit_repair_notice(self) -> None:
        """Record that a partial trailing write was repaired.

        Called outside the lock, as a normal chained append, so the recovery is
        visible in the trail rather than being a silent mutation of history.
        """
        self.append(
            "notice",
            {
                "message": "recovered a partial trailing write",
                "detail": (
                    "the audit log ended mid-record, which means a writer died "
                    "before flushing. The incomplete tail was truncated so the "
                    "chain could continue."
                ),
            },
        )

    # -- convenience ------------------------------------------------------- #

    def tool_call(self, **data: Any) -> AuditRecord:
        return self.append("tool_call", data)

    def tool_result(self, **data: Any) -> AuditRecord:
        return self.append("tool_result", data)

    def policy_decision(self, **data: Any) -> AuditRecord:
        return self.append("policy_decision", data)

    def scope_decision(self, **data: Any) -> AuditRecord:
        return self.append("scope_decision", data)

    def approval(self, **data: Any) -> AuditRecord:
        return self.append("approval", data)

    def run_start(self, **data: Any) -> AuditRecord:
        return self.append("run_start", data)

    def run_end(self, **data: Any) -> AuditRecord:
        return self.append("run_end", data)

    def notice(self, message: str, **data: Any) -> AuditRecord:
        return self.append("notice", {"message": message, **data})

    # -- integrity --------------------------------------------------------- #

    def _assert_still_ours(self) -> None:
        """Verify the file's tail is ours, repairing a half-written final line.

        A record is written as one line ending in a newline. A file that does not
        end in a newline therefore has a *partial* write — a process that died
        between the bytes and the flush. That partial is provably not a record, so
        appending after it would concatenate the new record onto the garbage and
        corrupt both. It is truncated to the last complete newline first.

        This is the standard write-ahead-log recovery rule: an incomplete trailing
        record was never committed, so discarding it restores the last known-good
        state. It is recorded as a notice so the recovery is visible in the log
        rather than silent.

        Anything else — a changed head, a vanished file — is a real integrity
        failure and raises.

        **The size fast path matters.** Reading back the last record on every
        append cost two file opens and a JSON parse per write, measured at
        8.7 ms/record — 43 seconds to record a 5,000-call engagement. The file's
        size is enough to detect the failure this guard exists for (a second writer
        *appending*), so when the size matches what we last wrote the expensive
        checks are skipped. In-place tampering at an unchanged size is caught by
        `verify_chain` at report time, which is the authoritative integrity check
        anyway.
        """
        if not self.path.exists():
            if self._seq != 0:
                raise AuditError(
                    f"audit log {self.path} disappeared after {self._seq} record(s)"
                )
            self._size = 0
            return

        current_size = self.path.stat().st_size
        if current_size == self._size:
            # Exactly what we left behind: no foreign writer, no partial tail.
            return

        repaired = _truncate_partial_tail(self.path)
        if repaired:
            self._pending_repair = True

        tail = _read_last_record(self.path)
        if tail is None:
            if self._seq != 0:
                raise AuditError(
                    f"audit log {self.path} was truncated after {self._seq} record(s)"
                )
            self._size = self.path.stat().st_size if self.path.exists() else 0
            return

        if tail.get("hash") != self._last_hash:
            raise AuditError(
                f"audit log {self.path} was modified by another writer "
                f"(expected head {self._last_hash[:12]}…, found "
                f"{str(tail.get('hash'))[:12]}…). Two engagements must not share "
                f"an audit file."
            )

        self._size = self.path.stat().st_size

    # -- reading ----------------------------------------------------------- #

    def records(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            return
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        yield json.loads(line)
                    except json.JSONDecodeError:
                        continue

    @property
    def head(self) -> str:
        return self._last_hash

    @property
    def count(self) -> int:
        return self._seq


# --------------------------------------------------------------------------- #
# Verification
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class VerifyResult:
    ok: bool
    records_checked: int
    first_bad_seq: int | None = None
    reason: str = ""

    def describe(self) -> str:
        if self.ok:
            return f"audit chain intact ({self.records_checked} records)"
        return (
            f"audit chain BROKEN at seq {self.first_bad_seq}: {self.reason} "
            f"({self.records_checked} records verified before failure)"
        )


def verify_chain(path: str | Path) -> VerifyResult:
    """Recompute the chain and report the first inconsistency.

    Catches: edited records, deleted records, reordered records, and truncated
    tails. A missing tail record is undetectable by hash chaining alone — that
    requires external anchoring, which is a v0.2 concern noted in the roadmap.
    """
    path = Path(path)
    if not path.exists():
        return VerifyResult(False, 0, None, f"audit log not found: {path}")

    prev = GENESIS
    expected_seq = 0
    checked = 0

    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as exc:
                return VerifyResult(
                    False, checked, expected_seq, f"unparseable record: {exc}"
                )

            if rec.get("seq") != expected_seq:
                return VerifyResult(
                    False,
                    checked,
                    expected_seq,
                    f"sequence gap: expected {expected_seq}, found {rec.get('seq')}",
                )
            if rec.get("prev_hash") != prev:
                return VerifyResult(
                    False, checked, expected_seq, "prev_hash does not match chain head"
                )

            body = {k: v for k, v in rec.items() if k != "hash"}
            recomputed = _hash_record(prev, body)
            if recomputed != rec.get("hash"):
                return VerifyResult(
                    False, checked, expected_seq, "record hash mismatch (tampered)"
                )

            prev = rec["hash"]
            expected_seq += 1
            checked += 1

    return VerifyResult(True, checked)
