"""Programme scope: URL paths, vulnerability classes, and the attestation gate.

These are the three additions over the vendored engine, and each exists because a
bug-bounty brief is not a pentest scope document: it scopes by URL path, it
excludes vulnerability classes, and it is only valid for a person who is actually
enrolled.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from vayavya.core.kernel.errors import ScopeViolation
from vayavya.program.files import program_from_brief
from vayavya.program.models import Attestation, ProgramScope, RateLimits

BRIEF = """
In scope:
- *.acme.com
- acme.com
- https://api.acme.com/v1/*
- https://app.acme.com/dashboard
Out of scope:
- admin.acme.com
- https://api.acme.com/v1/internal/*
Out of scope vulnerabilities:
- Self-XSS
- Clickjacking
Rate limits: 3 requests per second.
"""


def _scope() -> ProgramScope:
    program, _ = program_from_brief(BRIEF, platform="yeswehack", handle="acme")
    return program.to_scope()


def test_host_scope_is_inherited_and_deny_by_default():
    scope = _scope()
    scope.check_url("https://api.acme.com/v1/users")
    with pytest.raises(ScopeViolation):
        scope.check_url("https://evil.test/")
    with pytest.raises(ScopeViolation):
        scope.check_url("https://admin.acme.com/")


def test_url_patterns_restrict_paths():
    scope = _scope()
    scope.check_url("https://api.acme.com/v1/events/42")
    with pytest.raises(ScopeViolation) as captured:
        scope.check_url("https://api.acme.com/v2/events")
    assert captured.value.rule == "url_patterns"


def test_url_exclusions_win_over_inclusions():
    scope = _scope()
    with pytest.raises(ScopeViolation) as captured:
        scope.check_url("https://api.acme.com/v1/internal/audit")
    assert captured.value.rule == "exclude_url_patterns"


def test_domain_only_programme_does_not_invent_path_limits():
    program, _ = program_from_brief("In scope:\n- example.com\n")
    scope = program.to_scope()
    scope.check_url("https://example.com/anything/at/all")


def test_unsupported_scheme_is_refused():
    scope = _scope()
    with pytest.raises(ScopeViolation):
        scope.check_url("ftp://api.acme.com/v1/x")
    with pytest.raises(ScopeViolation):
        scope.check_url("file:///etc/passwd")


def test_vulnerability_class_exclusions_are_exact_not_substring():
    scope = _scope()
    assert scope.is_class_excluded("self-xss")
    assert scope.is_class_excluded("Self-XSS")
    assert not scope.is_class_excluded("XSS")
    assert not scope.is_class_excluded("stored XSS")


def test_rate_limits_are_carried_into_the_scope():
    scope = _scope()
    assert isinstance(scope.rate_limits, RateLimits)
    assert scope.rate_limits.rps_per_host == 3.0


def test_missing_attestation_blocks_network_activity():
    scope = _scope()
    with pytest.raises(ScopeViolation) as captured:
        scope.check_attestation()
    assert captured.value.rule == "attestation"


def test_valid_attestation_passes():
    scope = _scope()
    scope.attestation = Attestation.create("operator", days=30)
    scope.check_attestation()


def test_expired_attestation_is_refused():
    scope = _scope()
    scope.attestation = Attestation(
        operator="operator",
        authorised=True,
        attested_at="2020-01-01T00:00:00Z",
        expires_at="2020-02-01T00:00:00Z",
    )
    with pytest.raises(ScopeViolation) as captured:
        scope.check_attestation()
    assert "expired" in str(captured.value)


def test_attestation_validity_boundary():
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    attestation = Attestation(
        operator="x", authorised=True, expires_at="2026-02-01T00:00:00Z"
    )
    assert attestation.is_valid(now)[0] is True
    later = now + timedelta(days=45)
    assert attestation.is_valid(later)[0] is False


def test_attestation_cannot_exist_without_an_operator():
    scope = _scope()
    scope.attestation = Attestation(authorised=True)
    with pytest.raises(ScopeViolation):
        scope.check_attestation()


def test_explain_reports_the_rule():
    scope = _scope()
    good = scope.explain("https://api.acme.com/v1/users")
    bad = scope.explain("https://api.acme.com/v2/users")
    assert good["in_scope"] is True
    assert bad["in_scope"] is False
    assert bad["rule"] == "url_patterns"
    assert bad["reason"]
