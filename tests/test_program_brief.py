"""Brief parsing: deterministic, and loud about what it could not classify.

The fixture texts are written to look like real programme pages — headers, bullets,
URLs with paths, wildcard hosts, a separate out-of-scope-vulnerabilities section,
and prose about rate limits. The assertions are about *not guessing*: an
unclassifiable line must appear in `unknowns`, and a brief with no assets must
warn rather than produce an empty scope that silently authorises nothing.
"""

from __future__ import annotations

from vayavya.program.brief import classify_asset, parse_brief
from vayavya.program.files import program_from_brief, scope_to_dict

YESWEHACK_STYLE = """
acme — Bug Bounty Programme
Platform: YesWeHack

In scope:
- *.acme.com
- acme.com
- https://api.acme.com/v1/*
- 203.0.113.0/24

Out of scope:
- blog.acme.com
- "*.dev.acme.com"
- support.acme.com

Out of scope vulnerabilities:
- Self-XSS
- Clickjacking
- Missing security headers, TLS configuration issues
- Spam or social engineering techniques

Rate limits: no more than 5 requests per second and 2 concurrent requests.
Automated scanners are permitted with rate limits.
"""


def test_parses_assets_exclusions_and_classes():
    parsed = parse_brief(YESWEHACK_STYLE)

    domains = parsed.in_scope["domains"]
    assert "*.acme.com" in domains
    assert "acme.com" in domains
    assert "https://api.acme.com/v1/*" in parsed.in_scope["url_patterns"]
    assert "203.0.113.0/24" in parsed.in_scope["networks"]

    excluded = parsed.out_of_scope["domains"]
    assert "blog.acme.com" in excluded
    assert "*.dev.acme.com" in excluded
    assert "support.acme.com" in excluded

    classes = [item.lower() for item in parsed.out_of_scope_vuln_classes]
    assert any("self-xss" in item for item in classes)
    assert any("clickjacking" in item for item in classes)
    assert any("missing security headers" in item for item in classes)


def test_rate_limits_are_read_from_prose():
    parsed = parse_brief(YESWEHACK_STYLE)
    assert parsed.rps_per_host == 5.0
    assert parsed.concurrent == 2
    assert "brief" in parsed.rate_source


def test_automation_policy_is_classified():
    parsed = parse_brief(YESWEHACK_STYLE)
    # Allowed *and* rate-limited is the honest label: it constrains how, not whether.
    assert parsed.automation in ("restricted", "allowed")

    forbidden = parse_brief(
        "Scope:\n- example.com\nAutomated scanners are not permitted on this programme."
    )
    assert forbidden.automation == "forbidden"


def test_platform_is_detected_from_the_text():
    assert parse_brief(YESWEHACK_STYLE).platform_hint == "yeswehack"


def test_quoted_bullets_do_not_break_classification():
    parsed = parse_brief('Out of scope:\n- "*.dev.example.com"\n')
    assert "*.dev.example.com" in parsed.out_of_scope["domains"]


def test_unknown_lines_are_reported_not_guessed():
    parsed = parse_brief(
        "In scope:\n- example.com\n- the mobile applications\n- contact us for details\n"
    )
    assert "example.com" in parsed.in_scope["domains"]
    assert len(parsed.unknowns) == 2
    assert any("mobile applications" in item for item in parsed.unknowns)


def test_empty_brief_warns_instead_of_authorising_nothing_silently():
    parsed = parse_brief("This page is behind a login wall.")
    assert parsed.asset_count == 0
    assert any("no in-scope assets" in warning for warning in parsed.warnings)


def test_unknown_automation_is_stated():
    parsed = parse_brief("In scope:\n- example.com\n")
    assert parsed.automation == "unknown"
    assert any("automation policy not stated" in warning for warning in parsed.warnings)


def test_brief_hash_is_stable_and_content_bound():
    first = parse_brief("In scope:\n- example.com\n")
    second = parse_brief("In scope:\n- example.com\n")
    third = parse_brief("In scope:\n- example.com\n- extra.example.com\n")
    assert first.brief_sha256 == second.brief_sha256
    assert first.brief_sha256 != third.brief_sha256


def test_utf8_bom_does_not_break_the_first_header():
    """Regression: a BOM before `In scope:` used to file every asset as excluded.

    Found by running the CLI on a file written by PowerShell's `Set-Content`,
    which emits a UTF-8 BOM. The unit fixtures had no BOM, so the bug survived a
    green suite and produced a scope where every in-scope host was an exclusion —
    the exact failure mode that makes a campaign refuse to test anything.
    """
    parsed = parse_brief("\ufeffIn scope:\n- example.com\n- *.example.com\n")
    assert parsed.in_scope["domains"] == ["example.com", "*.example.com"]
    assert not parsed.out_of_scope


def test_assets_outside_any_section_are_unlabelled_not_excluded():
    parsed = parse_brief("example.com\napi.example.com\n")
    assert parsed.in_scope == {}
    assert parsed.out_of_scope == {}
    assert parsed.unlabelled["domains"] == ["example.com", "api.example.com"]
    assert any("NOT authorised" in warning for warning in parsed.warnings)


def test_bom_inside_a_line_is_ignored():
    parsed = parse_brief("In scope:\n-\ufeff example.com\n")
    assert "example.com" in parsed.in_scope["domains"]



    cases = {
        "example.com": ("domains", "example.com"),
        "*.example.com": ("domains", "*.example.com"),
        "https://api.example.com/v1/*": ("url_patterns", "https://api.example.com/v1/*"),
        "10.0.0.0/8": ("networks", "10.0.0.0/8"),
        "198.51.100.7": ("hosts", "198.51.100.7"),
    }
    for line, expected in cases.items():
        assert classify_asset(line) == expected
    assert classify_asset("the mobile applications") is None
    assert classify_asset("") is None


def test_programme_from_brief_keeps_exclusions_prefixed():
    program, parsed = program_from_brief(
        YESWEHACK_STYLE, platform="yeswehack", handle="acme"
    )
    assert program.platform == "yeswehack"
    assert program.handle == "acme"
    assert program.scope["exclude_domains"]
    assert program.brief_sha256 == parsed.brief_sha256
    assert program.rate_limits.rps_per_host == 5.0
    assert program.attestation.present is False


def test_scope_document_is_loadable_by_the_vendored_engine(tmp_path):
    from vayavya.core.security.scope import Scope

    program, _ = program_from_brief(YESWEHACK_STYLE, platform="yeswehack", handle="acme")
    document = scope_to_dict(program)
    path = tmp_path / "scope.yaml"

    import yaml

    path.write_text(yaml.safe_dump(document), encoding="utf-8")
    scope = Scope.from_yaml(path)
    # The host/CIDR half is understood by the vendored engine as-is.
    assert "*.acme.com" in scope.domains
    assert "203.0.113.0/24" in scope.networks
    assert "blog.acme.com" in scope.exclude_domains
