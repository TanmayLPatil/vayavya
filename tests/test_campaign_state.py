"""Campaign state: durable, resumable, and unable to escape its directory."""

from __future__ import annotations

import pytest

from vayavya.campaign.state import CampaignStore, CampaignState, PhaseRecord
from vayavya.core.kernel.errors import ConfigError

PHASES = ["P0-scope", "P1-recon", "P2-probe"]


def test_create_seeds_phases_and_persists(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    state, workspace = store.create(
        name="Example", program_handle="acme", brief_sha256="abc", phases=PHASES
    )
    assert state.id.startswith("cmp-acme-")
    assert [record.id for record in state.phases] == PHASES
    assert all(record.status == "pending" for record in state.phases)
    assert workspace.exists("state.json")

    reloaded = store.load(state.id)
    assert reloaded.brief_sha256 == "abc"
    assert len(reloaded.phases) == 3


def test_progress_is_recorded_and_resumable(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    state, workspace = store.create(name="x", slug="x", phases=PHASES)

    assert state.next_pending(PHASES) == "P0-scope"
    record = state.phase("P0-scope")
    assert record is not None
    record.status = "complete"
    record.backend = "harness:claude-code"
    record.tier = "B"
    store.save(state, workspace)

    resumed = store.load(state.id)
    assert resumed.completed() == ["P0-scope"]
    assert resumed.next_pending(PHASES) == "P1-recon"
    assert resumed.phase("P0-scope").backend == "harness:claude-code"


def test_blocked_phase_keeps_its_reason(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    state, workspace = store.create(name="x", slug="x", phases=PHASES)
    record = state.phase("P1-recon")
    record.status = "blocked"
    record.reason = "surface floor not met: 2 endpoints across 1 host"
    store.save(state, workspace)

    assert "surface floor" in store.load(state.id).phase("P1-recon").reason


def test_list_and_latest_are_order_independent(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    first, _ = store.create(name="first", slug="first", phases=PHASES)
    second, _ = store.create(name="second", slug="second", phases=PHASES)
    ids = {state.id for state in store.list()}
    assert ids == {first.id, second.id}
    assert store.latest() is not None


def test_missing_campaign_is_a_clear_error(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    with pytest.raises(ConfigError):
        store.load("cmp-nope")


def test_campaign_id_cannot_escape_the_root(tmp_path):
    store = CampaignStore(tmp_path / "campaigns")
    with pytest.raises(ConfigError):
        store.workspace("../../etc")


def test_empty_store_lists_nothing(tmp_path):
    store = CampaignStore(tmp_path / "does-not-exist")
    assert store.list() == []
    assert store.latest() is None


def test_summary_shape_is_stable():
    state = CampaignState(id="cmp-x", name="x")
    state.phases = [PhaseRecord(id="P0", status="complete")]
    summary = state.summary()
    assert summary["id"] == "cmp-x"
    assert summary["completed"] == ["P0"]
    assert summary["phases"][0]["status"] == "complete"
