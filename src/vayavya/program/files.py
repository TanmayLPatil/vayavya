"""Programme files: brief in, `program.yaml` and `scope.yaml` out.

Keeping the brief hash alongside the parsed rules is the point of this module. A
programme can change its scope mid-engagement; when it does, the hash of the brief
the campaign was built from no longer matches the brief on the page, and the
campaign must stop rather than keep testing assets that may have been removed.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from ..core.kernel.errors import ConfigError
from .brief import BriefParse, parse_brief
from .models import Program, RateLimits, utc_now_iso


def program_from_brief(
    text: str,
    *,
    platform: str = "",
    handle: str = "",
    name: str = "",
    url: str = "",
    policy_url: str = "",
    severity_model: str = "cvss31",
    automation: str = "",
) -> tuple[Program, BriefParse]:
    """Turn a brief into a programme draft, plus the parse for the operator to review."""
    parsed = parse_brief(text)
    chosen_platform = platform or parsed.platform_hint or "custom"

    rate_limits = RateLimits(
        rps_per_host=parsed.rps_per_host if parsed.rps_per_host is not None else 1.0,
        concurrent=parsed.concurrent if parsed.concurrent is not None else 2,
        requests_per_hour=parsed.requests_per_hour or 0,
        source=parsed.rate_source or "default (brief stated no limit)",
    )

    program = Program(
        platform=chosen_platform,
        handle=handle or "",
        name=name or handle or "",
        url=url,
        policy_url=policy_url,
        brief_sha256=parsed.brief_sha256,
        ingested_at=utc_now_iso(),
        automation=automation or parsed.automation,
        rate_limits=rate_limits,
        out_of_scope_vuln_classes=list(parsed.out_of_scope_vuln_classes),
        severity_model=severity_model,
        scope={**parsed.in_scope, **{f"exclude_{key}": value for key, value in parsed.out_of_scope.items()}},
        unknowns=list(parsed.unknowns),
    )
    return program, parsed


def save_program(program: Program, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        yaml.safe_dump(program.to_dict(), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return target


def load_program(path: str | Path) -> Program:
    source = Path(path)
    if not source.exists():
        raise ConfigError(f"programme file not found: {source}")
    try:
        raw = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {source}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{source}: programme root must be a mapping")
    return Program.from_dict(raw)


def scope_to_dict(program: Program) -> dict[str, Any]:
    """The scope.yaml a campaign runs under.

    Shaped so the *vendored* `Scope.from_yaml` can read the host/CIDR half without
    modification, while Vayavya's `ProgramScope` picks up the URL patterns,
    vulnerability-class exclusions and rate limits from the extra keys.
    """
    scope = program.scope or {}
    return {
        "engagement": f"{program.platform}:{program.handle or program.slug}",
        "client": program.name or program.handle,
        "operator": program.attestation.operator,
        "targets": {
            "domains": list(scope.get("domains") or []),
            "networks": list(scope.get("networks") or []),
            "hosts": list(scope.get("hosts") or []),
            "ports": [],
            "paths": ["."],
            "allow_shell": False,
            "exclude_domains": list(scope.get("exclude_domains") or []),
            "exclude_networks": list(scope.get("exclude_networks") or []),
            "exclude_hosts": list(scope.get("exclude_hosts") or []),
            "exclude_paths": [],
        },
        "url_patterns": list(scope.get("url_patterns") or []),
        "exclude_url_patterns": list(scope.get("exclude_url_patterns") or []),
        "vuln_class_exclusions": list(program.out_of_scope_vuln_classes),
        "rate_limits": program.rate_limits.to_dict(),
        "automation": program.automation,
        "program": {
            "platform": program.platform,
            "handle": program.handle,
            "brief_sha256": program.brief_sha256,
        },
        "attestation": program.attestation.to_dict(),
        "max_risk": "active-safe",
    }


def write_scope(program: Program, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        yaml.safe_dump(scope_to_dict(program), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return target


def scope_from_program(program: Program):
    """Build the programme-aware scope object directly from a Programme."""
    return program.to_scope()
