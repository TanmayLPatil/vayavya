"""Tests for building a report context from a completed run.

The bug this closes: `ReportContext` was assembled by hand at every call site, so
the methodology section routinely said "not recorded" for provider, model and
tools even though the run knew all three. A report whose methodology is blank
looks unaudited.

The subtler bug the tests below pin down: "tools exercised" was populated from
the tools *loaded*, and later from every `tool_call` record including denied
ones. Both overstate coverage in the section that describes it.
"""

from __future__ import annotations

import pytest

from vayavya.core.security.audit import AuditLog
from vayavya.core.system.models import Campaign
from vayavya.core.system.report import ReportContext, render_markdown


@pytest.fixture
def campaign() -> Campaign:
    return Campaign.create(
        name="Context test",
        engagement="ctx-1",
        client="Acme",
        operator="tester",
        persona="hhub-01",
        scope_summary="networks=10.0.0.0/24",
    )


class FakeProvider:
    name = "mock"
    default_model = "mock-model"


class FakePersona:
    id = "hhub-09"


class FakeTools:
    def names(self) -> list[str]:
        return ["llm_probe", "record_finding", "shell_exec", "tcp_scan"]


class FakeAgent:
    def __init__(self) -> None:
        self.provider = FakeProvider()
        self.persona = FakePersona()
        self.tools = FakeTools()


def write_audit(path, records: list[tuple[str, dict]]) -> AuditLog:
    log = AuditLog(path)
    for kind, data in records:
        log.append(kind, data)
    return log


# --------------------------------------------------------------------------- #
# values are resolved, not left blank
# --------------------------------------------------------------------------- #


def test_provider_and_model_resolved(campaign) -> None:
    context = ReportContext.from_run(campaign=campaign, agent=FakeAgent())
    assert context.provider == "mock"
    assert context.model == "mock-model"


def test_persona_resolved_from_agent(campaign) -> None:
    """The agent's persona wins: it is what actually ran."""
    context = ReportContext.from_run(campaign=campaign, agent=FakeAgent())
    assert context.persona == "hhub-09"


def test_persona_falls_back_to_campaign(campaign) -> None:
    class NoPersona:
        provider = FakeProvider()
        tools = FakeTools()

    context = ReportContext.from_run(campaign=campaign, agent=NoPersona())
    assert context.persona == "hhub-01"


def test_operator_taken_from_campaign(campaign) -> None:
    context = ReportContext.from_run(campaign=campaign, agent=FakeAgent())
    assert context.operator == "tester"


def test_works_without_an_agent(campaign) -> None:
    """A report can still be produced for a campaign with no live agent."""
    context = ReportContext.from_run(campaign=campaign)
    assert context.provider == ""
    assert context.persona == "hhub-01"
    assert context.tools_used == []


# --------------------------------------------------------------------------- #
# tools: exercised vs refused vs unused
# --------------------------------------------------------------------------- #


def test_exercised_derived_from_results_not_from_availability(campaign, tmp_path) -> None:
    """Loading 34 tools does not mean using 34 tools."""
    path = tmp_path / "run-a.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "llm_probe", "arguments": {}}),
        ("tool_result", {"call_id": "c1", "tool": "llm_probe", "is_error": False}),
    ])

    context = ReportContext.from_run(
        campaign=campaign, agent=FakeAgent(), audit_logs=[path]
    )

    assert context.tools_used == ["llm_probe"]
    # Everything else that was loaded shows as available, not exercised.
    assert "record_finding" in context.tools_available
    assert "llm_probe" not in context.tools_available


def test_denied_tool_is_not_counted_as_exercised(campaign, tmp_path) -> None:
    """A refused attempt did not exercise the tool."""
    path = tmp_path / "run-b.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "shell_exec", "arguments": {}}),
        ("policy_decision", {"call_id": "c1", "tool": "shell_exec",
                             "decision": "deny", "rule": "allow_shell"}),
    ])

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])

    assert context.tools_used == []
    assert context.tools_denied == ["shell_exec"]


def test_tool_both_run_and_denied_counts_as_exercised(campaign, tmp_path) -> None:
    path = tmp_path / "run-c.jsonl"
    write_audit(path, [
        ("policy_decision", {"call_id": "c1", "tool": "llm_probe",
                             "decision": "deny", "rule": "scope"}),
        ("tool_call", {"call_id": "c2", "tool": "llm_probe", "arguments": {}}),
        ("tool_result", {"call_id": "c2", "tool": "llm_probe", "is_error": False}),
    ])

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])

    assert context.tools_used == ["llm_probe"]
    assert context.tools_denied == []


def test_audit_verification_recorded(campaign, tmp_path) -> None:
    path = tmp_path / "run-d.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "llm_probe", "arguments": {}}),
        ("tool_result", {"call_id": "c1", "tool": "llm_probe"}),
    ])

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])

    assert context.audit_verified is True
    assert context.audit_records == 2
    assert context.audit_log.endswith("run-d.jsonl")


def test_missing_audit_logs_are_skipped(campaign, tmp_path) -> None:
    context = ReportContext.from_run(
        campaign=campaign, audit_logs=[tmp_path / "nope.jsonl"]
    )
    assert context.audit_log == ""
    assert context.audit_verified is None


def test_malformed_audit_lines_do_not_prevent_context(campaign, tmp_path) -> None:
    """One corrupt line must not cost the whole report."""
    path = tmp_path / "run-e.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "llm_probe", "arguments": {}}),
    ])
    path.write_text(
        path.read_text(encoding="utf-8") + "{ this is not json\n",
        encoding="utf-8",
    )

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])
    # The valid record still informed the tool list — as an incomplete attempt,
    # because it never produced a result.
    assert context.tools_incomplete == ["llm_probe"]


def test_attempt_without_result_is_surfaced(campaign, tmp_path) -> None:
    """A tool that started and produced nothing is a coverage gap, not a success."""
    path = tmp_path / "run-h.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "tcp_scan", "arguments": {}}),
    ])

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])
    assert context.tools_incomplete == ["tcp_scan"]
    assert context.tools_used == []

    md = render_markdown([], context)
    assert "attempted without result" in md
    assert "crashed or timed out" in md


# --------------------------------------------------------------------------- #
# the rendered report
# --------------------------------------------------------------------------- #


def test_report_distinguishes_exercised_refused_and_unused(campaign, tmp_path) -> None:
    path = tmp_path / "run-f.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "llm_probe", "arguments": {}}),
        ("tool_result", {"call_id": "c1", "tool": "llm_probe", "is_error": False}),
        ("policy_decision", {"call_id": "c2", "tool": "shell_exec",
                             "decision": "deny", "rule": "allow_shell"}),
    ])

    context = ReportContext.from_run(
        campaign=campaign, agent=FakeAgent(), audit_logs=[path]
    )
    md = render_markdown([], context)

    assert "| Tools exercised | llm_probe |" in md
    assert "| Tools refused by policy | shell_exec |" in md
    assert "Tools available but unused" in md
    assert "mock-model" in md


def test_report_omits_refused_row_when_nothing_denied(campaign, tmp_path) -> None:
    path = tmp_path / "run-g.jsonl"
    write_audit(path, [
        ("tool_call", {"call_id": "c1", "tool": "llm_probe", "arguments": {}}),
        ("tool_result", {"call_id": "c1", "tool": "llm_probe"}),
    ])

    context = ReportContext.from_run(campaign=campaign, audit_logs=[path])
    md = render_markdown([], context)
    assert "Tools refused by policy" not in md
