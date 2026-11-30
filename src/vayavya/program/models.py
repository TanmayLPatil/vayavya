"""Programme model: what the brief authorises, and whether anyone has vouched for it.

A bug-bounty engagement differs from a pentest in three ways that this module
encodes:

1. **The brief is the authority, and it is prose.** Scope arrives as a web page,
   not a signed statement of work. So the parse is deterministic and every
   unclassifiable line is surfaced instead of guessed at.
2. **Authorization is asserted by a human, not by the document.** A public
   programme page says "you may test these hosts"; it does not say that *this*
   person is enrolled, that their account is in good standing, or that today's
   rules match the page. `Attestation` is that missing fact, recorded with a
   timestamp so a campaign cannot quietly run on a stale claim.
3. **Rate limits are part of the authorisation.** A programme that permits
   scanning at one request per second does not permit it at fifty, and the
   difference is not a performance question.

`ProgramScope` extends the vendored scope engine rather than replacing it: the
deny-by-default host/CIDR semantics, exclusion precedence and validity window are
already proven, and are inherited unchanged. What is added is the two things bug
bounty needs and a pentest scope does not: URL-path patterns and out-of-scope
vulnerability classes.
"""

from __future__ import annotations

import fnmatch
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlparse

from ..core.kernel.errors import ScopeViolation
from ..core.kernel.types import Target
from ..core.security.scope import Scope

PLATFORMS = ("yeswehack", "hackerone", "bugcrowd", "intigriti", "custom")
AUTOMATION_MODES = ("allowed", "restricted", "forbidden", "unknown")
SEVERITY_MODELS = ("cvss31", "cvss40", "vrt")


# --------------------------------------------------------------------------- #
# Rate limits
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class RateLimits:
    """The programme's own throttling rules.

    Defaults are deliberately conservative rather than permissive: when a brief
    does not state a limit, the engine assumes one request per second per host and
    two concurrent workers. Getting this wrong in the safe direction costs time;
    getting it wrong in the other direction gets a researcher banned.
    """

    rps_per_host: float = 1.0
    concurrent: int = 2
    requests_per_hour: int = 0        # 0 = unstated
    source: str = "default (brief stated no limit)"

    def to_dict(self) -> dict[str, Any]:
        return {
            "rps_per_host": self.rps_per_host,
            "concurrent": self.concurrent,
            "requests_per_hour": self.requests_per_hour,
            "source": self.source,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> RateLimits:
        raw = raw or {}
        return cls(
            rps_per_host=float(raw.get("rps_per_host", 1.0)),
            concurrent=max(1, int(raw.get("concurrent", 2))),
            requests_per_hour=int(raw.get("requests_per_hour", 0)),
            source=str(raw.get("source", "unspecified")),
        )

    def describe(self) -> str:
        return (
            f"{self.rps_per_host:g} req/s per host, {self.concurrent} concurrent"
            + (f", {self.requests_per_hour}/hour" if self.requests_per_hour else "")
            + f" ({self.source})"
        )


# --------------------------------------------------------------------------- #
# Attestation
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Attestation:
    """The operator's assertion that this engagement is authorised."""

    operator: str = ""
    authorised: bool = False
    attested_at: str = ""
    expires_at: str = ""
    reference: str = ""

    @property
    def present(self) -> bool:
        return bool(self.operator and self.authorised)

    def is_valid(self, now: datetime | None = None) -> tuple[bool, str]:
        if not self.present:
            return False, "no attestation recorded; run `vayavya program attest`"
        moment = now or datetime.now(timezone.utc)
        if self.expires_at:
            expiry = _parse_dt(self.expires_at)
            if expiry is None:
                return False, f"attestation has an unparseable expiry: {self.expires_at!r}"
            if moment > expiry:
                return False, (
                    f"attestation expired {expiry.date().isoformat()}; re-attest before "
                    f"running network activity"
                )
        return True, f"attested by {self.operator}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "operator": self.operator,
            "authorised": self.authorised,
            "attested_at": self.attested_at,
            "expires_at": self.expires_at,
            "reference": self.reference,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> Attestation:
        raw = raw or {}
        return cls(
            operator=str(raw.get("operator", "")),
            authorised=bool(raw.get("authorised", False)),
            attested_at=str(raw.get("attested_at", "")),
            expires_at=str(raw.get("expires_at", "")),
            reference=str(raw.get("reference", "")),
        )

    @classmethod
    def create(
        cls,
        operator: str,
        *,
        reference: str = "",
        days: int | None = 30,
        expires_at: str = "",
    ) -> Attestation:
        now = datetime.now(timezone.utc)
        expiry = expires_at or (
            (now + timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
            if days
            else ""
        )
        return cls(
            operator=operator.strip(),
            authorised=True,
            attested_at=now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            expires_at=expiry,
            reference=reference,
        )


# --------------------------------------------------------------------------- #
# Programme
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Program:
    """One programme brief, parsed and attested."""

    platform: str = "custom"
    handle: str = ""
    name: str = ""
    url: str = ""
    policy_url: str = ""
    brief_sha256: str = ""
    ingested_at: str = ""
    automation: str = "unknown"
    rate_limits: RateLimits = field(default_factory=RateLimits)
    out_of_scope_vuln_classes: list[str] = field(default_factory=list)
    severity_model: str = "cvss31"
    notes: str = ""
    attestation: Attestation = field(default_factory=Attestation)
    scope: dict[str, list[str]] = field(default_factory=dict)
    unknowns: list[str] = field(default_factory=list)
    #: Test identities. Secrets are environment variable names, never values.
    credentials: list[dict[str, Any]] = field(default_factory=list)
    #: Where identity is read from, and which object list proves ownership.
    identity: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "handle": self.handle,
            "name": self.name,
            "url": self.url,
            "policy_url": self.policy_url,
            "brief_sha256": self.brief_sha256,
            "ingested_at": self.ingested_at,
            "automation": self.automation,
            "rate_limits": self.rate_limits.to_dict(),
            "out_of_scope_vuln_classes": self.out_of_scope_vuln_classes,
            "severity_model": self.severity_model,
            "notes": self.notes,
            "attestation": self.attestation.to_dict(),
            "scope": self.scope,
            "unknowns": self.unknowns,
            "credentials": self.credentials,
            "identity": self.identity,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Program:
        return cls(
            platform=str(raw.get("platform", "custom")),
            handle=str(raw.get("handle", "")),
            name=str(raw.get("name", "")),
            url=str(raw.get("url", "")),
            policy_url=str(raw.get("policy_url", "")),
            brief_sha256=str(raw.get("brief_sha256", "")),
            ingested_at=str(raw.get("ingested_at", "")),
            automation=str(raw.get("automation", "unknown")),
            rate_limits=RateLimits.from_dict(raw.get("rate_limits")),
            out_of_scope_vuln_classes=[
                str(item) for item in raw.get("out_of_scope_vuln_classes") or []
            ],
            severity_model=str(raw.get("severity_model", "cvss31")),
            notes=str(raw.get("notes", "")),
            attestation=Attestation.from_dict(raw.get("attestation")),
            scope={
                str(key): [str(v) for v in value or []]
                for key, value in (raw.get("scope") or {}).items()
            },
            unknowns=[str(item) for item in (raw.get("unknowns") or [])],
            credentials=[
                dict(item) for item in (raw.get("credentials") or []) if isinstance(item, dict)
            ],
            identity=dict(raw.get("identity") or {}),
        )

    # -- derived ----------------------------------------------------------- #

    @property
    def slug(self) -> str:
        base = self.handle or self.name or "programme"
        return "".join(
            char if char.isalnum() or char in "-_" else "-" for char in base.lower()
        ).strip("-") or "programme"

    def to_scope(self) -> ProgramScope:
        scope = self.scope or {}
        return ProgramScope(
            engagement=f"{self.platform}:{self.handle or self.slug}",
            client=self.name or self.handle,
            operator=self.attestation.operator,
            networks=list(scope.get("networks") or []),
            domains=list(scope.get("domains") or []),
            hosts=list(scope.get("hosts") or []),
            exclude_networks=list(scope.get("exclude_networks") or []),
            exclude_domains=list(scope.get("exclude_domains") or []),
            exclude_hosts=list(scope.get("exclude_hosts") or []),
            paths=["."],
            url_patterns=list(scope.get("url_patterns") or []),
            exclude_url_patterns=list(scope.get("exclude_url_patterns") or []),
            vuln_class_exclusions=list(self.out_of_scope_vuln_classes),
            rate_limits=self.rate_limits,
            attestation=self.attestation,
            automation=self.automation,
        )


# --------------------------------------------------------------------------- #
# Programme-aware scope
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class ProgramScope(Scope):
    """The vendored scope engine plus the two things bounty programmes add.

    Inherited unchanged: deny-by-default, exclusions-always-win, CIDR and domain
    glob matching, the risk ceiling, and the validity window.
    """

    url_patterns: list[str] = field(default_factory=list)
    exclude_url_patterns: list[str] = field(default_factory=list)
    vuln_class_exclusions: list[str] = field(default_factory=list)
    rate_limits: RateLimits = field(default_factory=RateLimits)
    attestation: Attestation = field(default_factory=Attestation)
    automation: str = "unknown"

    # -- attestation ------------------------------------------------------- #

    def check_attestation(self, now: datetime | None = None) -> None:
        valid, reason = self.attestation.is_valid(now)
        if not valid:
            raise ScopeViolation(reason, rule="attestation")

    # -- URL-level scope ---------------------------------------------------- #

    def check_url(self, url: str) -> None:
        """Authorise a full URL: host via the inherited rules, then path.

        Path matching only applies when the programme listed URL patterns. A
        programme that scopes by domain has already been fully described by the
        host check, and inventing a path restriction there would refuse work the
        brief permits.
        """
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            raise ScopeViolation(f"unsupported scheme in {url!r}", rule="url_scheme")
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.check_target(Target("network", host, port, parsed.scheme))

        path = parsed.path or "/"
        normalised = f"{parsed.scheme}://{host}{path}"

        for pattern in self.exclude_url_patterns:
            if _url_matches(normalised, pattern):
                raise ScopeViolation(
                    f"{normalised} matches excluded URL pattern {pattern}",
                    rule="exclude_url_patterns",
                )
        if not self.url_patterns:
            return
        for pattern in self.url_patterns:
            if _url_matches(normalised, pattern):
                return
        raise ScopeViolation(
            f"{normalised} does not match any authorised URL pattern",
            rule="url_patterns",
        )

    # -- vulnerability classes --------------------------------------------- #

    def is_class_excluded(self, vuln_class: str) -> bool:
        name = vuln_class.strip().lower()
        return any(name == excluded.strip().lower() for excluded in self.vuln_class_exclusions)

    # -- explanation -------------------------------------------------------- #

    def explain(self, target: str) -> dict[str, Any]:
        """Why a host/URL is or is not in scope, in the engine's own words."""
        try:
            if "://" in target:
                self.check_url(target)
            else:
                host, port, protocol = _split_host(target)
                self.check_target(Target("network", host, port, protocol))
        except ScopeViolation as exc:
            return {
                "target": target,
                "in_scope": False,
                "rule": getattr(exc, "rule", "scope"),
                "reason": str(exc),
            }
        return {"target": target, "in_scope": True, "rule": "matched", "reason": ""}


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _url_matches(url: str, pattern: str) -> bool:
    """Glob match on scheme+host+path, case-insensitively on the host part."""
    candidate = url.lower()
    rule = pattern.strip().lower()
    if fnmatch.fnmatch(candidate, rule):
        return True
    # `https://api.example.com/v1/*` should also match a deeper path.
    if rule.endswith("*") and candidate.startswith(rule[:-1]):
        return True
    return False


def _split_host(raw: str) -> tuple[str, int | None, str]:
    if ":" in raw and raw.rsplit(":", 1)[1].isdigit():
        host, port = raw.rsplit(":", 1)
        return host, int(port), "tcp"
    return raw, None, "tcp"


def _parse_dt(value: str) -> datetime | None:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
