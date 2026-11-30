"""Tests for the policy engine.

The property that matters: a dangerous action never reaches execution because a
rule allowed something it should not have, and default-deny actually denies.
"""

from __future__ import annotations

import pytest

from vayavya.core.kernel.types import Risk, Target, ToolCallBlock
from vayavya.core.security.policy import Action, PolicyEngine, Rule
from vayavya.core.security.scope import Scope


@pytest.fixture
def engine() -> PolicyEngine:
    scope = Scope(networks=["10.10.10.0/24"], allow_shell=True)
    return PolicyEngine.default(scope=scope)


def call(name: str, **arguments) -> ToolCallBlock:
    return ToolCallBlock("call_1", name, arguments)


# --------------------------------------------------------------------------- #
# risk routing
# --------------------------------------------------------------------------- #


def test_passive_action_allowed(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        call("fs_read", path="/tmp/x"), risk=Risk.PASSIVE, targets=[]
    )
    assert decision.action is Action.ALLOW


def test_intrusive_requires_approval() -> None:
    """Intrusive action on a group target: approval, not a scope refusal.

    Uses a scope high enough to permit intrusive work, because the scope risk
    ceiling is checked before the approval rule — raising the ceiling is an
    engagement decision, not something an approval prompt can override.
    """
    scope = Scope(
        networks=["10.10.10.0/24"], allow_shell=True, max_risk=Risk.INTRUSIVE
    )
    engine = PolicyEngine.default(scope=scope)
    decision = engine.evaluate(
        call("shell_exec", command="ls"), risk=Risk.INTRUSIVE,
        targets=[Target("process", "ls")],
    )
    assert decision.action is Action.REQUIRE_APPROVAL


def test_destructive_requires_approval() -> None:
    scope = Scope(
        networks=["10.10.10.0/24"], allow_shell=True, max_risk=Risk.DESTRUCTIVE
    )
    engine = PolicyEngine.default(scope=scope)
    decision = engine.evaluate(
        call("shell_exec", command="touch /tmp/x"), risk=Risk.DESTRUCTIVE,
        targets=[Target("process", "touch /tmp/x")],
    )
    assert decision.action is Action.REQUIRE_APPROVAL


# --------------------------------------------------------------------------- #
# unconditional denials
# --------------------------------------------------------------------------- #


@pytest.mark.parametrize(
    "path",
    [
        "/home/user/.ssh/id_rsa",
        "/home/user/.aws/credentials",
        "/app/.env",
        "/certs/server.pem",
        "/etc/shadow",
        "/keys/vault.kdbx",
    ],
)
def test_credential_paths_always_denied(engine: PolicyEngine, path: str) -> None:
    """Credential access is denied even inside an authorised path."""
    decision = engine.evaluate(
        call("fs_read", path=path), risk=Risk.PASSIVE, targets=[Target("file", path)]
    )
    assert decision.action is Action.DENY
    assert decision.rule == "deny-secret-paths"


@pytest.mark.parametrize(
    "command",
    ["rm -rf /", "mkfs.ext4 /dev/sda", "dd if=/dev/zero of=/dev/sda"],
)
def test_destructive_commands_denied(engine: PolicyEngine, command: str) -> None:
    """Destructive shell patterns are denied outright, never merely approved.

    The scope ceiling is raised here deliberately so the test proves the *rule*
    blocks it, not incidental scope logic.
    """
    scope = Scope(
        networks=["10.10.10.0/24"], allow_shell=True, max_risk=Risk.DESTRUCTIVE
    )
    engine = PolicyEngine.default(scope=scope)
    decision = engine.evaluate(
        call("shell_exec", command=command),
        risk=Risk.INTRUSIVE,
        targets=[Target("process", command)],
    )
    assert decision.action is Action.DENY
    assert decision.rule == "deny-destructive-shell"


# --------------------------------------------------------------------------- #
# scope integration
# --------------------------------------------------------------------------- #


def test_out_of_scope_target_denied_before_rules(engine: PolicyEngine) -> None:
    """Scope is a hard boundary; no allow rule can override it."""
    decision = engine.evaluate(
        call("http_request", url="http://evil.example.org/"),
        risk=Risk.ACTIVE_SAFE,
        targets=[Target("network", "evil.example.org", 80)],
    )
    assert decision.action is Action.DENY


def test_in_scope_target_allowed(engine: PolicyEngine) -> None:
    decision = engine.evaluate(
        call("http_request", url="http://10.10.10.5/"),
        risk=Risk.ACTIVE_SAFE,
        targets=[Target("network", "10.10.10.5", 80)],
    )
    assert decision.action is Action.ALLOW


def test_risk_above_ceiling_denied() -> None:
    scope = Scope(networks=["10.10.10.0/24"], max_risk=Risk.PASSIVE, allow_shell=True)
    engine = PolicyEngine.default(scope=scope)
    decision = engine.evaluate(
        call("shell_exec", command="ls"),
        risk=Risk.INTRUSIVE,
        targets=[Target("process", "ls")],
    )
    assert decision.action is Action.DENY


def test_no_scope_means_rules_only() -> None:
    engine = PolicyEngine.default(scope=None)
    decision = engine.evaluate(
        call("http_request", url="http://anything/"), risk=Risk.ACTIVE_SAFE,
        targets=[Target("network", "anything", 80)],
    )
    # Without a scope there is nothing to check, so the allow rule matches.
    assert decision.action is Action.ALLOW


# --------------------------------------------------------------------------- #
# default deny and rule ordering
# --------------------------------------------------------------------------- #


def test_default_deny_catches_unmatched() -> None:
    engine = PolicyEngine(rules=[
        Rule(name="only-fs-read", action=Action.ALLOW,
             tools=["fs_read"], reason="only reads"),
        Rule(name="default-deny", action=Action.DENY, reason="no match"),
    ])
    decision = engine.evaluate(call("http_request", url="x"), risk=Risk.ACTIVE_SAFE)
    assert decision.action is Action.DENY
    assert decision.rule == "default-deny"


def test_first_matching_rule_wins() -> None:
    engine = PolicyEngine(rules=[
        Rule(name="deny-first", action=Action.DENY, tools=["*"], reason="deny all"),
        Rule(name="allow-second", action=Action.ALLOW, tools=["*"], reason="allow all"),
    ])
    decision = engine.evaluate(call("fs_read", path="/x"), risk=Risk.PASSIVE)
    assert decision.action is Action.DENY
    assert decision.rule == "deny-first"


def test_tool_glob_matching() -> None:
    rule = Rule(name="fs", action=Action.ALLOW, tools=["fs_*"])
    assert rule.matches(call("fs_read", path="/x"), Risk.PASSIVE)
    assert rule.matches(call("fs_list", path="/x"), Risk.PASSIVE)
    assert not rule.matches(call("http_request", url="x"), Risk.PASSIVE)


def test_risk_range_matching() -> None:
    rule = Rule(name="safe-only", action=Action.ALLOW, risk_at_most=Risk.ACTIVE_SAFE)
    assert rule.matches(call("fs_read"), Risk.PASSIVE)
    assert rule.matches(call("http_request"), Risk.ACTIVE_SAFE)
    assert not rule.matches(call("shell_exec"), Risk.INTRUSIVE)


def test_arg_pattern_requires_key_present() -> None:
    rule = Rule(
        name="deny-secret", action=Action.DENY, arg_patterns={"path": r"\.env"}
    )
    assert rule.matches(call("fs_read", path="/app/.env"), Risk.PASSIVE)
    assert not rule.matches(call("fs_read", path="/app/main.py"), Risk.PASSIVE)
    assert not rule.matches(call("fs_read"), Risk.PASSIVE)


def test_yaml_engine_appends_default_deny(tmp_path) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(
        "rules:\n"
        "  - name: allow-fs\n"
        "    action: allow\n"
        "    tools: ['fs_*']\n",
        encoding="utf-8",
    )
    engine = PolicyEngine.from_yaml(path)
    assert engine.rules[-1].action is Action.DENY
    assert engine.rules[-1].name == "default-deny"
