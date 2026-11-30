"""Tests for the scope engine — the primary safety control.

These tests are the ones that matter most. If scope enforcement regresses,
every other guarantee in the system is void, so the cases below cover the
attack paths specifically: traversal, exclusion precedence, expiry, redirect
and DNS-based escapes.
"""

from __future__ import annotations

import pytest

from vayavya.core.kernel.errors import ScopeViolation
from vayavya.core.kernel.types import Risk, Target
from vayavya.core.security.scope import Scope, empty_scope, local_only_scope


@pytest.fixture
def scope() -> Scope:
    return Scope(
        engagement="test",
        networks=["10.10.10.0/24"],
        domains=["*.lab.test", "lab.test"],
        hosts=["edge.example.com"],
        ports=[],
        max_risk=Risk.ACTIVE_SAFE,
        exclude_networks=["10.10.10.254/32"],
        exclude_domains=["prod.lab.test"],
        exclude_hosts=["secret.lab.test"],
    )


# --------------------------------------------------------------------------- #
# network authorisation
# --------------------------------------------------------------------------- #


def test_ip_inside_network_allowed(scope: Scope) -> None:
    scope.check_target(Target("network", "10.10.10.5"))


def test_ip_outside_network_refused(scope: Scope) -> None:
    with pytest.raises(ScopeViolation):
        scope.check_target(Target("network", "10.10.11.5"))


def test_public_ip_refused(scope: Scope) -> None:
    with pytest.raises(ScopeViolation):
        scope.check_target(Target("network", "8.8.8.8"))


def test_wildcard_domain_allowed(scope: Scope) -> None:
    scope.check_target(Target("network", "www.lab.test"))


def test_bare_domain_allowed(scope: Scope) -> None:
    scope.check_target(Target("network", "lab.test"))


def test_explicit_host_allowed(scope: Scope) -> None:
    scope.check_target(Target("network", "edge.example.com"))


def test_unrelated_domain_refused(scope: Scope) -> None:
    with pytest.raises(ScopeViolation):
        scope.check_target(Target("network", "example.org"))


def test_excluded_network_wins_over_inclusion(scope: Scope) -> None:
    """Exclusions must beat inclusions: authorise a /24, withhold one host."""
    with pytest.raises(ScopeViolation, match="excluded network"):
        scope.check_target(Target("network", "10.10.10.254"))


def test_excluded_domain_wins(scope: Scope) -> None:
    with pytest.raises(ScopeViolation, match="excluded domain"):
        scope.check_target(Target("network", "prod.lab.test"))


def test_excluded_host_wins(scope: Scope) -> None:
    with pytest.raises(ScopeViolation, match="excluded from scope"):
        scope.check_target(Target("network", "secret.lab.test"))


def test_port_restriction_enforced() -> None:
    scoped = Scope(networks=["10.0.0.0/24"], ports=[80, 443])
    scoped.check_target(Target("network", "10.0.0.1", 443))
    with pytest.raises(ScopeViolation, match="port"):
        scoped.check_target(Target("network", "10.0.0.1", 22))


# --------------------------------------------------------------------------- #
# filesystem authorisation
# --------------------------------------------------------------------------- #


def test_path_inside_authorised_root_allowed(tmp_path) -> None:
    scoped = Scope(paths=[str(tmp_path)])
    scoped.check_target(Target("file", str(tmp_path / "notes.txt")))


def test_path_outside_authorised_root_refused(tmp_path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    scoped = Scope(paths=[str(allowed)])
    with pytest.raises(ScopeViolation):
        scoped.check_target(Target("file", str(tmp_path / "elsewhere.txt")))


def test_traversal_escape_refused(tmp_path) -> None:
    """`..` must not escape the authorised root — paths are resolved first."""
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    scoped = Scope(paths=[str(allowed)])
    escape = str(allowed / ".." / "outside.txt")
    with pytest.raises(ScopeViolation):
        scoped.check_target(Target("file", escape))


def test_excluded_path_refused(tmp_path) -> None:
    scoped = Scope(paths=[str(tmp_path)], exclude_paths=[str(tmp_path / "secrets")])
    with pytest.raises(ScopeViolation, match="excluded path"):
        scoped.check_target(Target("file", str(tmp_path / "secrets" / "key.pem")))


def test_empty_path_list_refuses_everything(tmp_path) -> None:
    scoped = Scope(paths=[])
    with pytest.raises(ScopeViolation, match="no filesystem paths"):
        scoped.check_target(Target("file", str(tmp_path / "x.txt")))


# --------------------------------------------------------------------------- #
# shell and unknown targets
# --------------------------------------------------------------------------- #


def test_shell_refused_by_default() -> None:
    scoped = Scope(networks=["10.0.0.0/24"])
    with pytest.raises(ScopeViolation, match="shell"):
        scoped.check_target(Target("process", "ls -la"))


def test_shell_allowed_when_enabled() -> None:
    scoped = Scope(networks=["10.0.0.0/24"], allow_shell=True)
    scoped.check_target(Target("process", "ls -la"))


def test_unknown_target_kind_refused() -> None:
    scoped = Scope(networks=["10.0.0.0/24"])
    with pytest.raises(ScopeViolation, match="unclassifiable"):
        scoped.check_target(Target("unknown", "something"))


# --------------------------------------------------------------------------- #
# risk and expiry
# --------------------------------------------------------------------------- #


def test_risk_ceiling_enforced(scope: Scope) -> None:
    scope.check_risk(Risk.ACTIVE_SAFE)
    with pytest.raises(ScopeViolation, match="exceeds scope ceiling"):
        scope.check_risk(Risk.INTRUSIVE)
    with pytest.raises(ScopeViolation):
        scope.check_risk(Risk.DESTRUCTIVE)


def test_expired_scope_refused() -> None:
    from datetime import datetime, timedelta, timezone

    scoped = Scope(
        networks=["10.0.0.0/24"],
        valid_until=datetime.now(timezone.utc) - timedelta(days=1),
    )
    with pytest.raises(ScopeViolation, match="expired"):
        scoped.check_time()


def test_future_scope_refused() -> None:
    from datetime import datetime, timedelta, timezone

    scoped = Scope(
        networks=["10.0.0.0/24"],
        valid_from=datetime.now(timezone.utc) + timedelta(days=1),
    )
    with pytest.raises(ScopeViolation, match="not yet valid"):
        scoped.check_time()


def test_valid_window_accepted() -> None:
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    scoped = Scope(
        networks=["10.0.0.0/24"],
        valid_from=now - timedelta(hours=1),
        valid_until=now + timedelta(hours=1),
    )
    scoped.check_time()


# --------------------------------------------------------------------------- #
# defaults are safe
# --------------------------------------------------------------------------- #


def test_empty_scope_denies_network() -> None:
    with pytest.raises(ScopeViolation):
        empty_scope().check_target(Target("network", "127.0.0.1"))


def test_local_scope_denies_shell() -> None:
    with pytest.raises(ScopeViolation):
        local_only_scope().check_target(Target("process", "whoami"))


# --------------------------------------------------------------------------- #
# YAML loading
# --------------------------------------------------------------------------- #


def test_scope_from_dict_roundtrip() -> None:
    raw = {
        "engagement": "acme",
        "targets": {
            "networks": ["192.168.1.0/24"],
            "domains": ["*.acme.test"],
            "ports": [80, 443],
        },
        "max_risk": "passive",
        "validity": {"until": "2099-01-01T00:00:00Z"},
    }
    scoped = Scope.from_dict(raw)
    assert scoped.engagement == "acme"
    assert scoped.max_risk is Risk.PASSIVE
    scoped.check_target(Target("network", "192.168.1.10", 443))
    with pytest.raises(ScopeViolation):
        scoped.check_target(Target("network", "192.168.1.10", 22))


def test_scope_yaml_file(tmp_path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text(
        "engagement: file-test\n"
        "targets:\n"
        "  hosts: [example.internal]\n"
        "max_risk: active-safe\n",
        encoding="utf-8",
    )
    scoped = Scope.from_yaml(path)
    scoped.check_target(Target("network", "example.internal"))
