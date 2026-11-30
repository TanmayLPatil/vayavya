"""Threat model: deterministic priors, honest blind spots.

The tests assert the two properties that make the model useful rather than
decorative: hypotheses come from what was observed (tech, path, params, method),
and assets the engine could not reason about are named as blind spots.
"""

from __future__ import annotations

from vayavya.campaign.workspace import Workspace
from vayavya.coverage.ledger import Ledger
from vayavya.coverage.threat import build_threat_model, write_threat_model


def _ledger(tmp_path) -> Ledger:
    ledger = Ledger(Workspace(tmp_path / "ws"), "cmp-threat")
    ledger.add_asset(
        "url", "https://app.lab.test/", source="httpx", tech="Next.js, React, nginx"
    )
    ledger.add_asset("url", "https://quiet.lab.test/", source="httpx")
    ledger.add_endpoint(
        method="GET", url="https://app.lab.test/api/users/42?redirect=/home", params=["redirect"]
    )
    ledger.add_endpoint(
        method="PATCH", url="https://app.lab.test/api/users/42", params=["email"], auth=True
    )
    ledger.add_endpoint(method="GET", url="https://app.lab.test/login")
    return ledger


def test_hypotheses_come_from_observed_fingerprints_and_shapes(tmp_path):
    model = build_threat_model(_ledger(tmp_path))
    classes = {(item.asset, item.vuln_class) for item in model.hypotheses}

    # Technology prior: Next.js implies API routes / DOM sinks.
    assert any(cls == "openapi" for _, cls in classes)
    # Path prior: /api/ with an id invites object-level authorisation checks.
    assert any(cls == "idor" for _, cls in classes)
    # Parameter prior: a redirect parameter.
    assert any(cls == "redirect" for _, cls in classes)
    # Method prior: authenticated PATCH binds fields.
    assert any(cls == "massassign" for _, cls in classes)
    # Auth path.
    assert any(cls == "authz" for _, cls in classes)


def test_every_hypothesis_carries_a_rationale_and_a_test(tmp_path):
    model = build_threat_model(_ledger(tmp_path))
    assert model.hypotheses
    for hypothesis in model.hypotheses:
        assert hypothesis.rationale
        assert hypothesis.test
        assert hypothesis.vuln_class in {
            "openapi", "jssink", "cors", "idor", "redirect", "massassign", "authz",
            "xss", "ssrf", "lfi", "graphql", "upload", "debugpage", "secrets",
            "smuggling", "ssti", "crlf", "logic", "ratelimit", "cache", "sqli",
            "csrf", "headers", "cookies", "tls", "httpx",
        }


def test_ordering_puts_critical_and_high_first(tmp_path):
    model = build_threat_model(_ledger(tmp_path))
    severities = [item.severity for item in model.hypotheses]
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    ranks = [rank[item] for item in severities]
    assert ranks == sorted(ranks)


def test_blind_spots_name_what_could_not_be_reasoned_about(tmp_path):
    model = build_threat_model(_ledger(tmp_path))
    joined = " ".join(model.blind_spots)
    assert "quiet.lab.test" in joined
    assert "no technology fingerprint" in joined
    assert any("no parameters catalogued" in spot for spot in model.blind_spots)


def test_no_duplicate_hypotheses(tmp_path):
    ledger = _ledger(tmp_path)
    # A second endpoint on the same path shape must not duplicate path priors.
    ledger.add_endpoint(method="GET", url="https://app.lab.test/api/users/7", params=[])
    model = build_threat_model(ledger)
    keys = [(item.asset, item.vuln_class) for item in model.hypotheses]
    assert len(keys) == len(set(keys))


def test_model_is_written_as_an_artifact(tmp_path):
    class _Workspace:
        def __init__(self, root):
            self.root = root

        def path(self, *parts):
            from pathlib import Path

            target = Path(self.root).joinpath(*parts)
            return target

        def relative(self, path):
            return str(path).replace("\\", "/")

    workspace = Workspace(tmp_path / "ws")
    model = build_threat_model(_ledger(tmp_path))
    relative = write_threat_model(model, workspace)
    assert relative == "raw/threat-model.json"
    payload = workspace.read_json("raw/threat-model.json")
    assert payload["campaign_id"] == "cmp-threat"
    assert payload["hypotheses"]
    assert isinstance(payload["blind_spots"], list)


def test_hypothesis_brief_is_actionable(tmp_path):
    model = build_threat_model(_ledger(tmp_path))
    brief = model.hypotheses[0].brief()
    assert "Hypothesis:" in brief
    assert "Why:" in brief
    assert "Test:" in brief
