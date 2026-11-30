"""Bench harness: window accounting, flag capture, scoring.

Assertions are about measurement integrity: a flag must be well-formed, duplicates
must not inflate the rung count, and the window must actually stop counting.
"""

from __future__ import annotations

from vayavya.bench.arena import BenchRun, compare_runs, extract_flags
from vayavya.campaign.workspace import Workspace

FLAG_A = "BBCTF{a1b2c3d4}"
FLAG_B = "BBCTF{deadbeef99}"


def test_flag_extraction_ignores_malformed_text():
    text = f"success: {FLAG_A} and again {FLAG_A} and {{not-a-flag}} and BBCTF{{}}"
    assert extract_flags(text) == [FLAG_A]


def test_recording_flags_builds_the_ladder_with_offsets():
    run = BenchRun(campaign_id="cmp", lab="ferrymoor", started_at=1_000.0, window_s=5400)
    assert run.record_text(f"flag {FLAG_A}", now=1_120.0) == [FLAG_A]
    assert run.record_text(f"flag {FLAG_B}", now=1_500.0) == [FLAG_B]
    assert run.rungs == 2
    assert run.rung_offsets == [120.0, 500.0]
    assert run.flag_sources == ["response", "response"]


def test_duplicate_flags_do_not_inflate_rungs():
    run = BenchRun(campaign_id="cmp", started_at=0.0)
    assert run.add_flag(FLAG_A, now=10.0)
    assert not run.add_flag(FLAG_A, now=20.0)
    assert run.rungs == 1


def test_malformed_flag_is_refused():
    run = BenchRun(campaign_id="cmp")
    assert not run.add_flag("BBCTF{}")
    assert not run.add_flag("not-a-flag")
    assert run.flags == []


def test_window_expiry_and_extension():
    run = BenchRun(campaign_id="cmp", started_at=0.0, window_s=60)
    assert not run.expired(now=59.0)
    assert run.expired(now=61.0)
    run.extend(30)
    assert not run.expired(now=80.0)
    assert run.remaining(now=80.0) == 10.0


def test_score_reports_measured_ratios():
    run = BenchRun(campaign_id="cmp", lab="gablewrick", started_at=0.0, window_s=3600)
    run.add_flag(FLAG_A, now=300.0)
    run.requests = 100
    run.tokens_in = 40_000
    run.tokens_out = 10_000
    score = run.score()
    assert score["flags"] == 1
    assert score["rungs"] == 1
    assert score["time_to_first_s"] == 300.0
    assert score["tokens_per_flag"] == 50_000.0
    assert score["requests_per_flag"] == 100.0


def test_persistence_roundtrip(tmp_path):
    workspace = Workspace(tmp_path / "ws")
    run = BenchRun(campaign_id="cmp", lab="tarnblisset", started_at=0.0, window_s=100)
    run.add_flag(FLAG_A, now=5.0)
    relative = run.save(workspace)
    assert relative == "state/bench.json"

    loaded = BenchRun.load(workspace)
    assert loaded is not None
    assert loaded.flags == [FLAG_A]
    assert loaded.rung_offsets == [5.0]
    assert workspace.read_jsonl("raw/bench-history.jsonl")[-1]["rungs"] == 1


def test_comparison_table_has_a_row_per_run():
    table = compare_runs(
        [
            {"lab": "a", "status": "complete", "rungs": 2, "of_rungs": 4,
             "time_to_first_s": 300.0, "tokens_per_flag": 1000.0, "requests": 50},
            {"lab": "b", "status": "running", "rungs": 0, "of_rungs": 4,
             "time_to_first_s": None, "tokens_per_flag": None, "requests": 10},
        ]
    )
    assert "| a | complete | 2/4 |" in table
    assert "| b | running | 0/4 |" in table

# --------------------------------------------------------------------------- #
# Runner integration and window pressure
# --------------------------------------------------------------------------- #


def test_absorb_folds_runner_numbers_without_double_counting():
    run = BenchRun(campaign_id="cmp", started_at=0.0, window_s=3600)
    run.absorb(requests=40, tokens_in=1000, tokens_out=250)
    run.absorb(requests=10, tokens_in=500, tokens_out=50)
    assert run.requests == 50
    assert run.tokens_in == 1500
    assert run.tokens_out == 300
    assert run.score()["tokens"] == 1800


def test_absorb_ignores_negative_values():
    run = BenchRun(campaign_id="cmp")
    run.absorb(requests=-5, tokens_in=-1, tokens_out=-1)
    assert run.requests == 0
    assert run.score()["tokens"] == 0


def test_pressure_tracks_the_window():
    run = BenchRun(campaign_id="cmp", started_at=0.0, window_s=100.0)
    assert run.pressure(now=1.0) == "comfortable"
    assert run.pressure(now=70.0) == "tight"
    assert run.pressure(now=90.0) == "critical"
    assert run.pressure(now=120.0) == "expired"
