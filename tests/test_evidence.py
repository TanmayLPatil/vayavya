"""Tests for evidence bundling.

The property that matters: a finding's citation either resolves to a verifiable
audit record or the report says it does not. A bundle that silently accepts
unresolvable references, or that copies a hash without checking it, would produce
a report that *looks* evidenced and is not — which is worse than no appendix.
"""

from __future__ import annotations

import json

import pytest

from vayavya.core.security.audit import AuditLog
from vayavya.core.system.evidence import (
    Resolution,
    build_bundle,
    bundle_to_dict,
    render_appendix,
)
from vayavya.core.system.models import Campaign, Evidence, Finding


@pytest.fixture
def audit(tmp_path):
    """An audit log containing one real tool call and its result."""
    log = AuditLog(tmp_path / "run-test.jsonl")
    log.append("run_start", {"task": "assess"})
    log.append(
        "tool_call",
        {
            "call_id": "call_abc123",
            "tool": "tls_inspect",
            "arguments": {"host": "lab.test", "port": 443},
        },
    )
    log.append(
        "policy_decision",
        {
            "call_id": "call_abc123",
            "tool": "tls_inspect",
            "decision": "allow",
            "rule": "allow-safe-reads",
        },
    )
    log.append(
        "tool_result",
        {
            "call_id": "call_abc123",
            "tool": "tls_inspect",
            "is_error": False,
            "content_sha256": "a" * 64,
            "content_preview": "protocol: TLSv1 (WEAK PROTOCOL)",
        },
    )
    return log


def finding_with(call_id: str = "call_abc123", sha: str = "") -> Finding:
    finding = Finding.create(
        campaign_id="cmp_1",
        title="TLS 1.0 accepted",
        severity="high",
        target="lab.test:443",
    )
    finding.evidence.append(
        Evidence.create(
            kind="tool_result",
            ref=call_id,
            summary="tls_inspect output",
            content="protocol: TLSv1",
        )
    )
    if sha:
        finding.evidence[0].sha256 = sha
    return finding


# --------------------------------------------------------------------------- #
# resolution
# --------------------------------------------------------------------------- #


def test_resolves_call_id_to_audit_record(audit, tmp_path) -> None:
    bundle = build_bundle([finding_with()], [audit.path])

    assert bundle.total_items == 1
    assert bundle.verified_items == 1
    item = bundle.findings[0].items[0]
    assert item.resolution is Resolution.RESOLVED
    assert item.tool == "tls_inspect"
    assert item.arguments == {"host": "lab.test", "port": 443}
    assert item.policy_decision == "allow"
    assert item.policy_rule == "allow-safe-reads"
    assert "TLSv1" in item.content_preview


def test_unknown_reference_is_reported_not_dropped(audit) -> None:
    """A citation to a call that does not exist is a defect in the finding."""
    bundle = build_bundle([finding_with("call_does_not_exist")], [audit.path])

    item = bundle.findings[0].items[0]
    assert item.resolution is Resolution.NOT_FOUND
    assert not item.verified
    assert item.needs_attention
    assert bundle.unresolved_references == 1


def test_evidence_without_reference_is_flagged(audit) -> None:
    finding = Finding.create(campaign_id="c", title="t", severity="low")
    finding.evidence.append(Evidence.create(kind="note", ref="", summary="asserted"))
    bundle = build_bundle([finding], [audit.path])

    assert bundle.findings[0].items[0].resolution is Resolution.NO_REFERENCE


def test_missing_audit_log_does_not_crash(tmp_path) -> None:
    """A missing log means evidence cannot resolve; it must not raise."""
    bundle = build_bundle([finding_with()], [tmp_path / "nope.jsonl"])
    assert bundle.findings[0].items[0].resolution is Resolution.NOT_FOUND
    # verify_chain reports a missing file as a failure, which is correct: a
    # report cannot claim its chain is intact when there is no chain to check.
    assert bundle.audit_chain_ok is False


def test_finding_with_no_evidence_is_listed(audit) -> None:
    bare = Finding.create(campaign_id="c", title="Unsubstantiated", severity="high")
    bundle = build_bundle([bare], [audit.path])

    assert not bundle.findings[0].has_evidence
    assert bare.id in [f.finding_id for f in bundle.findings_without_evidence]


# --------------------------------------------------------------------------- #
# hash verification
# --------------------------------------------------------------------------- #


def test_matching_hash_verifies(audit) -> None:
    """An evidence item claiming the full output must match the audit hash."""
    finding = finding_with()
    finding.evidence[0].kind = "tool_result_full"
    finding.evidence[0].sha256 = "a" * 64
    bundle = build_bundle([finding], [audit.path])
    assert bundle.findings[0].items[0].resolution is Resolution.RESOLVED


def test_mismatched_full_output_hash_is_flagged(audit) -> None:
    """When evidence claims the whole output, disagreement means tampering."""
    finding = finding_with()
    finding.evidence[0].kind = "tool_result_full"
    finding.evidence[0].sha256 = "b" * 64
    bundle = build_bundle([finding], [audit.path])

    item = bundle.findings[0].items[0]
    assert item.resolution is Resolution.HASH_MISMATCH
    assert not item.verified
    assert item.needs_attention


def test_excerpt_hash_is_not_compared_to_full_output_hash(audit) -> None:
    """An excerpt hash covers different bytes than the audit's full-output hash.

    Comparing them would flag every honest evidence item as tampered, which
    would make the whole appendix noise.
    """
    finding = finding_with()  # kind "tool_result", content-derived hash
    assert finding.evidence[0].sha256  # it does carry a hash
    bundle = build_bundle([finding], [audit.path])

    item = bundle.findings[0].items[0]
    assert item.resolution is Resolution.RESOLVED
    # Both hashes are retained so a reader can see what each covers.
    assert item.recorded_sha256
    assert item.observed_sha256 == "a" * 64


def test_tampered_audit_content_detected(tmp_path) -> None:
    """Editing the captured content invalidates the chain and the evidence."""
    log = AuditLog(tmp_path / "run-tamper.jsonl")
    log.append("tool_call", {"call_id": "c1", "tool": "fs_read", "arguments": {}})
    log.append(
        "tool_result",
        {"call_id": "c1", "tool": "fs_read", "content_sha256": "a" * 64,
         "content_preview": "original output"},
    )

    # Tamper with the preview without fixing the hash chain.
    lines = log.path.read_text(encoding="utf-8").splitlines()
    record = json.loads(lines[1])
    record["data"]["content_preview"] = "tampered output"
    lines[1] = json.dumps(record)
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    bundle = build_bundle([finding_with("c1")], [log.path])
    assert bundle.audit_chain_ok is False
    assert "FAILED verification" in bundle.headline()


def test_policy_only_reference_resolves(audit) -> None:
    """A denied call has no result content but is still real evidence."""
    log = AuditLog(audit.path.parent / "run-denied.jsonl")
    log.append(
        "policy_decision",
        {"call_id": "c_denied", "tool": "shell_exec", "decision": "deny",
         "rule": "deny-secret-paths"},
    )
    bundle = build_bundle([finding_with("c_denied")], [log.path])

    item = bundle.findings[0].items[0]
    assert item.resolution is Resolution.RESOLVED
    assert item.policy_decision == "deny"


# --------------------------------------------------------------------------- #
# rendering
# --------------------------------------------------------------------------- #


def test_appendix_marks_verified_items(audit) -> None:
    bundle = build_bundle([finding_with()], [audit.path])
    text = render_appendix(bundle)

    assert "Appendix: evidence" in text
    assert "1/1 evidence items verified" in text
    assert "[OK]" in text
    assert "tls_inspect" in text
    assert "allow-safe-reads" in text


def test_appendix_marks_unresolved_visibly(audit) -> None:
    bundle = build_bundle([finding_with("call_missing")], [audit.path])
    text = render_appendix(bundle)

    assert "NOT-FOUND" in text or "not found" in text.lower()
    assert "Caution" in text


def test_appendix_warns_on_hash_mismatch(audit) -> None:
    finding = finding_with()
    finding.evidence[0].kind = "tool_result_full"
    finding.evidence[0].sha256 = "b" * 64
    bundle = build_bundle([finding], [audit.path])
    text = render_appendix(bundle)

    assert "HASH-MISMATCH" in text or "HASH MISMATCH" in text
    assert "investigate" in text


def test_appendix_states_when_no_evidence_exists(audit) -> None:
    bare = Finding.create(campaign_id="c", title="Bare claim", severity="medium")
    bundle = build_bundle([bare], [audit.path])
    text = render_appendix(bundle)

    assert "assertion" in text
    assert "no evidence" in text.lower()


def test_previews_can_be_suppressed(audit) -> None:
    """Reports that must not reproduce captured content still get hashes."""
    bundle = build_bundle([finding_with()], [audit.path])
    with_preview = render_appendix(bundle, include_previews=True)
    without = render_appendix(bundle, include_previews=False)

    assert "TLSv1" in with_preview
    assert "TLSv1" not in without
    assert "sha256" in without


def test_bundle_dict_is_serialisable(audit) -> None:
    bundle = build_bundle([finding_with()], [audit.path])
    payload = bundle_to_dict(bundle)
    json.dumps(payload)

    assert payload["verified_items"] == 1
    assert payload["findings"][0]["verified"] is True


# --------------------------------------------------------------------------- #
# report integration
# --------------------------------------------------------------------------- #


def test_report_includes_evidence_appendix(audit) -> None:
    from vayavya.core.system.report import ReportContext, render_markdown

    finding = finding_with()
    campaign = Campaign.create(name="Evidence test", engagement="e1")
    bundle = build_bundle([finding], [audit.path])

    context = ReportContext(campaign=campaign, evidence=bundle)
    md = render_markdown([finding], context)

    assert "## Appendix: evidence" in md
    assert "**Evidence:**" in md
    assert "1/1 evidence items verified" in md


def test_report_without_bundle_omits_appendix() -> None:
    from vayavya.core.system.report import ReportContext, render_markdown

    finding = Finding.create(campaign_id="c", title="x", severity="low")
    campaign = Campaign.create(name="No evidence", engagement="e2")
    context = ReportContext(campaign=campaign)

    md = render_markdown([finding], context)
    assert "Appendix: evidence" not in md


def test_report_json_includes_evidence(audit) -> None:
    from vayavya.core.system.report import ReportContext, render_json

    finding = finding_with()
    campaign = Campaign.create(name="JSON evidence", engagement="e3")
    bundle = build_bundle([finding], [audit.path])
    context = ReportContext(campaign=campaign, evidence=bundle)

    payload = json.loads(render_json([finding], context))
    assert payload["evidence"]["verified_items"] == 1


def test_report_headline_warns_when_nothing_verified(audit) -> None:
    from vayavya.core.system.report import ReportContext, render_markdown

    finding = finding_with("call_missing")
    campaign = Campaign.create(name="Unverified", engagement="e4")
    bundle = build_bundle([finding], [audit.path])
    context = ReportContext(campaign=campaign, evidence=bundle)

    md = render_markdown([finding], context)
    assert "0/1 evidence items verified" in md
