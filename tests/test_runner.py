"""Campaign runner: queue draining, verdict parsing, pause-on-block, audit gate.

Backends are stubbed so the tests exercise the runner's own decisions — who gets
which item, what counts as a verdict, what happens when the provider refuses.
"""

from __future__ import annotations

import json


from vayavya.backends.base import Backend, PhaseOutcome, PhaseRequest, ProviderBlocked
from vayavya.backends.registry import Selection
from vayavya.campaign.runner import CampaignRunner, parse_verdict
from vayavya.campaign.state import CampaignStore
from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger
from vayavya.core.system.store import FindingsStore
from vayavya.program.models import ProgramScope, RateLimits

from helpers import write_config

CONFIG = """
backend: manual
default_profile: test
providers:
  test: { type: mock }
limits:
  max_workers: 2
"""


class StubBackend(Backend):
    name = "stub"
    tier = "B"

    def __init__(self, behaviour: str, *, verdict: dict | None = None) -> None:
        self.behaviour = behaviour
        self.verdict = verdict or {"status": "dead", "reason": "checked", "evidence": "https://api.lab.test/users/42?email=x"}
        self.calls = 0

    def available(self) -> tuple[bool, str]:
        return True, "stub"

    async def run(self, request: PhaseRequest) -> PhaseOutcome:
        self.calls += 1
        if self.behaviour == "blocked":
            raise ProviderBlocked("402 insufficient balance", provider="stub", status=402)
        if self.behaviour == "prose":
            return PhaseOutcome(
                backend=self.name, ok=True, status="complete",
                final_text="I had a look and it seems fine to me.",
            )
        return PhaseOutcome(
            backend=self.name,
            ok=True,
            status="complete",
            final_text="looked at it\n" + json.dumps(self.verdict) + "\ndone",
        )


def _env(tmp_path, behaviour: str = "verdict", verdict: dict | None = None):
    settings = write_config(tmp_path, CONFIG)
    store = CampaignStore(tmp_path / "campaigns")
    state, workspace = store.create(
        name="lab", slug="lab", phases=["P6-review"]
    )
    scope = ProgramScope(
        engagement="lab",
        hosts=["api.lab.test"],
        paths=["."],
        max_risk="active-safe",
        rate_limits=RateLimits(rps_per_host=100, concurrent=2, source="test"),
    )
    ledger = Ledger(workspace, state.id)
    ledger.add_endpoint(
        method="PATCH", url="https://api.lab.test/users/42?email=x", params=["email"], auth=True
    )
    findings = FindingsStore(tmp_path / "findings.db")
    stub = StubBackend(behaviour, verdict=verdict)
    return settings, store, state, workspace, scope, ledger, findings, stub


def _patch_backend(monkeypatch, stub):
    monkeypatch.setattr(
        "vayavya.campaign.runner.build_all",
        lambda *args, **kwargs: {"stub": stub, "manual": stub},
    )
    monkeypatch.setattr(
        "vayavya.campaign.runner.select",
        lambda *args, **kwargs: Selection(stub, "stub"),
    )


async def test_runner_drains_the_queue_and_records_verdicts(tmp_path, monkeypatch):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(tmp_path)
    _patch_backend(monkeypatch, stub)

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub",
    )
    report = await runner.run()

    assert report.items_attempted > 0
    assert report.dead == report.items_attempted
    assert report.pending_after == 0
    assert report.invalid == 0
    assert not report.paused

    # Every agent-tier cell now has a verdict recorded with the worker's name.
    cells = [
        cell
        for cell in ledger.matrix()
        if cell.status == "pending" and not ledger.is_deterministic(cell.vuln_class)
    ]
    assert cells == []

    reloaded = store.load(state.id)
    phase = reloaded.phase("P6-review")
    assert phase.status == "complete"
    assert any(gate["gate"] == "queue_drained" and gate["passed"] for gate in phase.gates)


async def test_unparseable_verdict_becomes_partial_not_a_pass(tmp_path, monkeypatch):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(
        tmp_path, behaviour="prose"
    )
    _patch_backend(monkeypatch, stub)

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub",
    )
    report = await runner.run()

    assert report.invalid == report.items_attempted
    assert report.partial == report.items_attempted
    assert report.dead == 0
    partials = [cell for cell in ledger.matrix() if cell.status == "partial"]
    assert partials and "no parseable verdict" in partials[0].reason


async def test_provider_block_pauses_the_campaign_and_keeps_the_item(tmp_path, monkeypatch):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(
        tmp_path, behaviour="blocked"
    )
    _patch_backend(monkeypatch, stub)

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub",
    )
    report = await runner.run()

    assert report.paused
    assert "insufficient balance" in report.paused_reason
    reloaded = store.load(state.id)
    assert reloaded.status == "paused"
    assert reloaded.phase("P6-review").status == "paused"


async def test_audit_veto_blocks_the_phase_even_when_the_queue_is_drained(
    tmp_path, monkeypatch
):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(tmp_path)
    _patch_backend(monkeypatch, stub)
    # Traffic to a host the scope forbids: the auditor must catch it and veto.
    workspace.append_jsonl(
        "raw/http.jsonl", {"url": "https://not-in-scope.test/admin", "status": 200}
    )

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub",
    )
    report = await runner.run()

    assert report.pending_after == 0
    assert report.audit_failed
    reloaded = store.load(state.id)
    assert reloaded.status == "blocked"
    assert reloaded.phase("P6-review").status == "blocked"


async def test_worker_cap_is_enforced(tmp_path, monkeypatch):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(tmp_path)
    _patch_backend(monkeypatch, stub)
    settings.max_workers = 99

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub",
    )
    assert runner.max_workers == 4


def test_parse_verdict_accepts_prose_wrapped_json():
    text = 'Here is my result:\n```json\n{"status": "confirmed", "reason": "x", "evidence": "y"}\n```\nThanks'
    verdict = parse_verdict(text)
    assert verdict is not None
    assert verdict["status"] == "confirmed"


def test_parse_verdict_rejects_invalid_status():
    assert parse_verdict('{"status": "probably-fine"}') is None
    assert parse_verdict("no json here") is None


def test_parse_verdict_picks_the_first_valid_object():
    text = '{"note": "no status"} then {"status": "skipped", "reason": "needs auth"}'
    verdict = parse_verdict(text)
    assert verdict is not None
    assert verdict["status"] == "skipped"


def test_workspace_is_still_the_campaign_memory(tmp_path):
    _settings, store, state, workspace, _scope, ledger, _f, _stub = _env(tmp_path)
    assert isinstance(workspace, Workspace)
    assert workspace.exists("state.json")
    assert ledger.summary()["endpoints"] == 1
    assert json.dumps(ledger.summary())

# --------------------------------------------------------------------------- #
# Bench window pressure
# --------------------------------------------------------------------------- #


class _CriticalBench:
    """A bench run whose window is nearly gone."""

    def pressure(self) -> str:
        return "critical"


async def test_runner_refuses_to_start_work_without_window(tmp_path, monkeypatch):
    settings, store, state, workspace, scope, ledger, findings, stub = _env(tmp_path)
    _patch_backend(monkeypatch, stub)

    runner = CampaignRunner(
        settings, store, state, workspace, scope=scope, findings=findings,
        backend_name="stub", bench=_CriticalBench(),
    )
    report = await runner.run()

    assert report.paused
    assert "window pressure" in report.paused_reason
    assert report.items_attempted == 0
    assert stub.calls == 0, "no item should have been dispatched"
    reloaded = store.load(state.id)
    assert reloaded.status == "paused"
