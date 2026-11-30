"""Tests for the audit log: append-only integrity and tamper detection.

The value of a hash chain is entirely in whether tampering is *detected*, so
these tests actively corrupt the log and assert on the failure.
"""

from __future__ import annotations

import json


from vayavya.core.security.audit import AuditLog, GENESIS, verify_chain


def test_append_creates_chain(tmp_path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.run_start(task="test")
    log.tool_call(tool="fs_read", call_id="c1")
    log.run_end(stop_reason="complete")

    result = verify_chain(log.path)
    assert result.ok
    assert result.records_checked == 3


def test_chain_links_records(tmp_path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    first = log.append("notice", {"message": "one"})
    second = log.append("notice", {"message": "two"})

    assert first.prev_hash == GENESIS
    assert second.prev_hash == first.hash


def test_resume_continues_existing_chain(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("notice", {"message": "one"})

    reopened = AuditLog(path)
    reopened.append("notice", {"message": "two"})

    result = verify_chain(path)
    assert result.ok
    assert result.records_checked == 2


def test_modified_record_detected(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append("notice", {"message": "original"})
    log.append("notice", {"message": "second"})

    # Tamper: change a record's payload without fixing the hash.
    lines = path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[0])
    record["data"]["message"] = "tampered"
    lines[0] = json.dumps(record)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_chain(path)
    assert not result.ok
    assert result.first_bad_seq == 0
    assert "tampered" in result.reason or "hash mismatch" in result.reason


def test_deleted_record_detected(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(4):
        log.append("notice", {"message": f"record-{i}"})

    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]  # remove a middle record
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_chain(path)
    assert not result.ok
    assert "sequence gap" in result.reason or "prev_hash" in result.reason


def test_reordered_records_detected(tmp_path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(3):
        log.append("notice", {"message": f"record-{i}"})

    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0], lines[1] = lines[1], lines[0]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = verify_chain(path)
    assert not result.ok


def test_missing_log_reported(tmp_path) -> None:
    result = verify_chain(tmp_path / "does-not-exist.jsonl")
    assert not result.ok
    assert "not found" in result.reason


def test_head_tracks_last_hash(tmp_path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    assert log.head == GENESIS
    record = log.append("notice", {"message": "one"})
    assert log.head == record.hash
    assert log.count == 1


def test_canonical_json_is_stable() -> None:
    from vayavya.core.security.audit import canonical_json

    a = canonical_json({"b": 1, "a": 2})
    b = canonical_json({"a": 2, "b": 1})
    assert a == b
