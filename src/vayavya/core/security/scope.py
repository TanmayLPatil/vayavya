"""Scope engine: rules of engagement, enforced in code.

This is the single most important safety control in the system. An agent with
network tooling and no scope check will eventually touch production. Scope is
therefore not a prompt instruction — models can be talked out of instructions —
but a deterministic check on every tool call before execution.

Design notes:

- Scope is *deny by default*. If no rule matches, the target is out of scope.
  An empty scope authorises nothing, which is the safe failure direction.
- Exclusions always win over inclusions. This lets an operator authorise a /16
  while withholding three production hosts, which is how real engagements are
  scoped.
- A validity window is mandatory. Engagements expire; an agent running on a
  week-old scope file is an incident.
"""

from __future__ import annotations

import fnmatch
import ipaddress
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import yaml

from ..kernel.errors import ScopeViolation
from ..kernel.types import Risk, Target, risk_from_str


# --------------------------------------------------------------------------- #
# Scope document
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Scope:
    """An authorised engagement boundary.

    Loaded from YAML and optionally signed so the authorised document can be
    proven unmodified during an audit.
    """

    engagement: str = "unspecified"
    client: str = ""
    operator: str = ""

    # Network authorisation
    networks: list[str] = field(default_factory=list)       # CIDRs
    domains: list[str] = field(default_factory=list)        # glob patterns
    hosts: list[str] = field(default_factory=list)          # literal host/ip
    ports: list[int] = field(default_factory=list)          # empty = all

    # Path authorisation for filesystem tools
    paths: list[str] = field(default_factory=list)          # glob patterns
    allow_shell: bool = False

    # Hard exclusions — always win
    exclude_networks: list[str] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_hosts: list[str] = field(default_factory=list)
    exclude_paths: list[str] = field(default_factory=list)

    # Limits
    max_risk: Risk = Risk.ACTIVE_SAFE
    valid_from: datetime | None = None
    valid_until: datetime | None = None

    # Pre-compiled lookups (built by __post_init__ / load)
    _networks: list[ipaddress._BaseNetwork] = field(
        default_factory=list, repr=False, compare=False
    )
    _exclude_networks_parsed: list[ipaddress._BaseNetwork] = field(
        default_factory=list, repr=False, compare=False
    )

    def __post_init__(self) -> None:
        self._compile()

    def _compile(self) -> None:
        self._networks = _parse_networks(self.networks)
        self._exclude_networks_parsed = _parse_networks(self.exclude_networks)

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def from_yaml(cls, path: str | Path) -> Scope:
        raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Scope:
        def as_list(value: Any) -> list[Any]:
            if value is None:
                return []
            if isinstance(value, str):
                return [value]
            return list(value)

        target = raw.get("targets", raw)  # tolerate flat and nested layouts

        window = raw.get("validity", {}) or {}
        valid_from = _parse_dt(window.get("from") or raw.get("valid_from"))
        valid_until = _parse_dt(window.get("until") or raw.get("valid_until"))

        max_risk_raw = raw.get("max_risk") or raw.get("risk_ceiling") or "active-safe"

        return cls(
            engagement=raw.get("engagement", "unspecified"),
            client=raw.get("client", ""),
            operator=raw.get("operator", ""),
            networks=[str(x) for x in as_list(target.get("networks"))],
            domains=[str(x) for x in as_list(target.get("domains"))],
            hosts=[str(x) for x in as_list(target.get("hosts"))],
            ports=[int(x) for x in as_list(target.get("ports"))],
            paths=[str(x) for x in as_list(target.get("paths"))],
            allow_shell=bool(target.get("allow_shell", False)),
            exclude_networks=[
                str(x) for x in as_list(target.get("exclude_networks"))
            ],
            exclude_domains=[str(x) for x in as_list(target.get("exclude_domains"))],
            exclude_hosts=[str(x) for x in as_list(target.get("exclude_hosts"))],
            exclude_paths=[str(x) for x in as_list(target.get("exclude_paths"))],
            max_risk=risk_from_str(str(max_risk_raw)),
            valid_from=valid_from,
            valid_until=valid_until,
        )

    # -- checks ------------------------------------------------------------ #

    def check_time(self, at: datetime | None = None) -> None:
        now = at or datetime.now(timezone.utc)
        if self.valid_from and now < self.valid_from:
            raise ScopeViolation(
                f"scope not yet valid (starts {self.valid_from.isoformat()})",
                rule="validity",
            )
        if self.valid_until and now > self.valid_until:
            raise ScopeViolation(
                f"scope expired {self.valid_until.isoformat()}",
                rule="validity",
            )

    def check_risk(self, risk: Risk) -> None:
        if risk.rank > self.max_risk.rank:
            raise ScopeViolation(
                f"risk {risk.value} exceeds scope ceiling {self.max_risk.value}",
                rule="max_risk",
            )

    def check_target(self, target: Target) -> None:
        """Raise ScopeViolation unless `target` is authorised."""
        if target.kind == "network":
            self._check_network(target)
        elif target.kind == "file":
            self._check_path(target)
        elif target.kind == "process":
            if not self.allow_shell:
                raise ScopeViolation(
                    "shell execution not authorised for this engagement",
                    rule="allow_shell",
                )
        else:
            raise ScopeViolation(
                f"unclassifiable target {target.value!r}; refusing by default",
                rule="unknown_target",
            )

    def _check_network(self, target: Target) -> None:
        value = target.value.strip().lower()
        if not value:
            raise ScopeViolation("empty network target", rule="empty_target")

        # Exclusions first — they always win.
        if value in {h.lower() for h in self.exclude_hosts}:
            raise ScopeViolation(
                f"{value} is explicitly excluded from scope", rule="exclude_hosts"
            )
        for pattern in self.exclude_domains:
            if _domain_matches(value, pattern, cover_apex=True):
                raise ScopeViolation(
                    f"{value} matches excluded domain {pattern}", rule="exclude_domains"
                )

        addr = _try_ip(value)
        if addr is not None:
            for net in self._exclude_networks_parsed:
                if addr in net:
                    raise ScopeViolation(
                        f"{value} is inside excluded network {net}", rule="exclude_networks"
                    )

        # Ports
        if self.ports and target.port is not None and target.port not in self.ports:
            raise ScopeViolation(
                f"port {target.port} not in authorised port list", rule="ports"
            )

        # Inclusions
        if value in {h.lower() for h in self.hosts}:
            return

        if addr is not None:
            for net in self._networks:
                if addr in net:
                    return
            raise ScopeViolation(
                f"{value} is not within any authorised network", rule="networks"
            )

        for pattern in self.domains:
            if _domain_matches(value, pattern):
                return

        raise ScopeViolation(
            f"{value} is not in scope (no matching network, domain, or host)",
            rule="not_in_scope",
        )

    def _check_path(self, target: Target) -> None:
        try:
            resolved = Path(target.value).expanduser().resolve()
        except (OSError, RuntimeError) as exc:
            raise ScopeViolation(
                f"unresolvable path {target.value!r}: {exc}", rule="path"
            ) from exc

        normalised = str(resolved).replace("\\", "/")

        # Exclusions are compared in every spelling, including the resolved one.
        # Comparing them unresolved made a symlinked exclusion match nothing,
        # which fails open — the one direction that matters.
        for pattern in self.exclude_paths:
            if _matches_any(normalised, _pattern_forms(pattern)):
                raise ScopeViolation(
                    f"{normalised} matches excluded path {pattern}", rule="exclude_paths"
                )

        if not self.paths:
            raise ScopeViolation(
                "no filesystem paths authorised for this engagement", rule="paths"
            )

        for pattern in self.paths:
            if _matches_any(normalised, _pattern_forms(pattern)):
                return

        raise ScopeViolation(
            f"{normalised} is outside authorised paths", rule="paths"
        )

    # -- helpers ----------------------------------------------------------- #

    def describe(self) -> str:
        bits = [f"engagement={self.engagement}"]
        if self.networks:
            bits.append(f"networks={','.join(self.networks)}")
        if self.domains:
            bits.append(f"domains={','.join(self.domains)}")
        if self.hosts:
            bits.append(f"hosts={','.join(self.hosts)}")
        bits.append(f"max_risk={self.max_risk.value}")
        if self.valid_until:
            bits.append(f"expires={self.valid_until.date().isoformat()}")
        return " ".join(bits)

    def is_empty(self) -> bool:
        return not (self.networks or self.domains or self.hosts or self.paths)


def _parse_networks(values: Iterable[str]) -> list[ipaddress._BaseNetwork]:
    nets: list[ipaddress._BaseNetwork] = []
    for raw in values:
        try:
            nets.append(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            continue
    return nets


_GLOB_CHARS = frozenset("*?[")


def _pattern_forms(pattern: str) -> list[str]:
    """Every spelling a path pattern should be compared in.

    Targets are always compared *resolved*, because that is the path the
    filesystem will actually open. Comparing patterns unresolved therefore fails
    **open** for exclusions: an exclusion written as a symlink or junction never
    matches the resolved target, so the thing meant to be forbidden stays
    reachable. Proven before this helper existed:

        via real path    ALLOWED  <-- exclusion did not hold
        via junction     ALLOWED  <-- exclusion did not hold
        control real     denied (exclude_paths)

    Both the literal and resolved spellings are returned. The literal keeps
    glob patterns working; the resolved one closes the link gap. For a pattern
    containing glob characters the literal prefix is resolved and the glob tail
    reattached, since resolving the whole thing would raise.
    """
    raw = str(Path(pattern).expanduser())
    forms = {raw, raw.replace("\\", "/")}

    if not (_GLOB_CHARS & set(raw)):
        try:
            resolved = str(Path(raw).resolve())
        except (OSError, RuntimeError):
            resolved = ""
        if resolved:
            forms.update({resolved, resolved.replace("\\", "/")})
        return sorted(forms)

    # Glob: resolve what is literal, keep the pattern part intact.
    parts = Path(raw).parts
    literal: list[str] = []
    for index, part in enumerate(parts):
        if _GLOB_CHARS & set(part):
            head = str(Path(*parts[:index])) if index else ""
            tail = os.sep.join(parts[index:])
            if head:
                try:
                    resolved_head = str(Path(head).resolve())
                except (OSError, RuntimeError):
                    resolved_head = ""
                if resolved_head:
                    joined = resolved_head + os.sep + tail
                    forms.update({joined, joined.replace("\\", "/")})
            break
        literal.append(part)
    return sorted(forms)


def _matches_any(normalised: str, forms: Iterable[str]) -> bool:
    """True when `normalised` is, or sits beneath, any of `forms`."""
    for form in forms:
        root = form.rstrip("/\\")
        if not root:
            continue
        if fnmatch.fnmatch(normalised, form):
            return True
        if normalised == root or normalised.startswith(root + "/"):
            return True
    return False


def _domain_matches(host: str, pattern: str, *, cover_apex: bool = False) -> bool:
    """Match a hostname against a domain pattern.

    `cover_apex` is what makes exclusions safe. Writing `exclude_domains:
    ["*.corp.local"]` and then reaching `corp.local` itself was possible, because
    `fnmatch("corp.local", "*.corp.local")` is False — the wildcard covers
    subdomains only. An exclusion that misses the apex fails **open**, so for
    exclusions both spellings cover the domain and its subdomains:

        *.corp.local  ->  corp.local, api.corp.local
        corp.local    ->  corp.local, api.corp.local

    Inclusions keep strict semantics: `*.example.com` means subdomains only, and
    the apex must be listed explicitly if it is in scope. Widening an inclusion is
    never the safe default.
    """
    value = host.strip().lower().rstrip(".")
    rule = pattern.strip().lower().rstrip(".")

    # `*.example.com` is the common spelling; handle it before the generic glob
    # branch, which would otherwise return False for the apex.
    if rule.startswith("*."):
        base = rule[2:]
        if not base:
            return False
        if value == base:
            return cover_apex
        return value.endswith("." + base)

    if _GLOB_CHARS & set(rule):
        return fnmatch.fnmatch(value, rule)

    if value == rule:
        return True
    if cover_apex and value.endswith("." + rule):
        return True
    return False


def _try_ip(value: str) -> ipaddress._BaseAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


# --------------------------------------------------------------------------- #
# Default scopes
# --------------------------------------------------------------------------- #


def local_only_scope() -> Scope:
    """A safe default: nothing authorised except the workspace, no shell.

    Deliberately useless as a real engagement scope. It exists so the tool runs
    in a demonstrable, harmless state when nobody has supplied a scope file,
    rather than failing open or refusing to start.
    """
    return Scope(
        engagement="local-sandbox",
        client="none",
        max_risk=Risk.PASSIVE,
        paths=[str(Path.cwd()), str(Path.cwd() / "*")],
        allow_shell=False,
    )


def empty_scope() -> Scope:
    """Authorises nothing at all."""
    return Scope(engagement="empty", max_risk=Risk.PASSIVE)
