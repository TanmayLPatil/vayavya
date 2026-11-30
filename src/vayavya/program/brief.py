"""Parsing a programme brief.

This is deterministic on purpose. A brief is the authorisation document; asking a
language model to summarise it and then treating the summary as scope is how a
campaign ends up testing a host the programme excluded. The parser is therefore a
small, testable state machine over lines, and anything it cannot classify is
reported as unknown rather than guessed at.

What it extracts:

* **Assets** — domains, wildcard domains, URLs (with path patterns), CIDRs, hosts.
* **Exclusions** — the same shapes, which always win.
* **Out-of-scope vulnerability classes** — "self-XSS", "missing headers", …
* **Rate limits** — "5 requests per second", "no more than 100 requests/hour".
* **Automation policy** — permitted, restricted, forbidden, or unknown.
* **Unknowns** — every non-empty line in a scope section that did not classify.

The output is a draft a human confirms. `Program.unknowns` is not decoration: the
CLI prints it, the UI shows it, and a campaign that has unresolved unknowns says so
in its report.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field

AUTOMATION_ALLOWED = re.compile(
    r"(?i)\b(?:automated|automation|scanners?|scanning)\b[^.\n]{0,80}?"
    r"\b(?:is |are )?(?:allowed|permitted|acceptable|authorised|authorized)\b"
)
AUTOMATION_FORBIDDEN = re.compile(
    r"(?i)\b(?:automated|automation|scanners?|scanning)\b[^.\n]{0,80}?"
    r"\b(?:not allowed|not permitted|prohibited|forbidden|disallowed|not acceptable|"
    r"not authorised|not authorized|isn't allowed|are not allowed)\b"
)

RATE_PATTERNS = [
    # "5 requests per second", "10 req/s", "no more than 60 requests per minute"
    re.compile(
        r"(?i)(\d+(?:\.\d+)?)\s*(?:http\s*)?(?:requests?|req(?:uests)?)\s*"
        r"(?:per|/|a)\s*(second|sec|s|minute|min|m|hour|hr|h)\b"
    ),
    re.compile(r"(?i)(?:rate[ -]?limit|throttl\w*)[^.\n]{0,40}?(\d+(?:\.\d+)?)\s*(?:req|request)"),
]

CONCURRENCY_PATTERN = re.compile(
    r"(?i)(\d+)\s*(?:concurrent|simultaneous|parallel)\s*(?:requests?|connections?)"
)

URL_PATTERN = re.compile(r"(?i)^https?://[^\s,;]+$")
WILDCARD_DOMAIN = re.compile(r"^\*\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.?$", re.I)
DOMAIN = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.I)

IN_SCOPE_HEADERS = (
    "in scope",
    "in-scope",
    "assets in scope",
    "scope",
    "targets",
    "programme assets",
    "program assets",
)
OUT_SCOPE_HEADERS = (
    "out of scope",
    "out-of-scope",
    "excluded",
    "not in scope",
    "exclusions",
    "non-qualifying",
)
VULN_HEADERS = (
    "out of scope vulnerabilit",
    "out-of-scope vulnerabilit",
    "non-qualifying vulnerabilit",
    "vulnerabilities out of scope",
    "excluded vulnerabilit",
    "not eligible",
)
RATE_HEADERS = ("rate limit", "rate-limit", "throttl", "testing rules", "limitations")

BULLET = re.compile(r"^\s*(?:[-*•+]|\d+[.)])\s+")
SECTION_HEADER = re.compile(r"^\s*(?:#+\s*)?([A-Za-z][A-Za-z0-9 /&(),'\-]{2,60}?)\s*:?\s*$")

VULN_SPLIT = re.compile(r"[,;]| and ")


@dataclass(slots=True)
class BriefParse:
    brief_sha256: str
    in_scope: dict[str, list[str]] = field(default_factory=dict)
    out_of_scope: dict[str, list[str]] = field(default_factory=dict)
    #: Assets that appear outside any labelled section. They are neither
    #: authorised nor excluded: the operator has to say which, because guessing
    #: "probably in scope" is how a campaign tests an excluded host.
    unlabelled: dict[str, list[str]] = field(default_factory=dict)
    out_of_scope_vuln_classes: list[str] = field(default_factory=list)
    rps_per_host: float | None = None
    concurrent: int | None = None
    requests_per_hour: int | None = None
    rate_source: str = ""
    automation: str = "unknown"
    platform_hint: str = ""
    unknowns: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def asset_count(self) -> int:
        return sum(len(values) for values in self.in_scope.values())

    def summary(self) -> dict[str, object]:
        return {
            "brief_sha256": self.brief_sha256,
            "in_scope": {key: value for key, value in self.in_scope.items() if value},
            "out_of_scope": {key: value for key, value in self.out_of_scope.items() if value},
            "unlabelled": {key: value for key, value in self.unlabelled.items() if value},
            "out_of_scope_vuln_classes": self.out_of_scope_vuln_classes,
            "rate_limits": {
                "rps_per_host": self.rps_per_host,
                "concurrent": self.concurrent,
                "requests_per_hour": self.requests_per_hour,
                "source": self.rate_source,
            },
            "automation": self.automation,
            "platform_hint": self.platform_hint,
            "unknowns": self.unknowns,
            "warnings": self.warnings,
        }


IN_SCOPE = "in_scope"
OUT_SCOPE = "out_of_scope"
VULNS = "vulns"
RATES = "rates"
OTHER = "other"


def parse_brief(text: str) -> BriefParse:
    """Parse a programme brief into a draft scope. Never guesses."""
    # A UTF-8 BOM is invisible in an editor and sits *before* the first header, so
    # `"In scope:".startswith("in scope")` fails and every following asset lands in
    # the wrong bucket. Found the hard way: PowerShell's Set-Content writes one.
    text = text.lstrip("\ufeff")
    result = BriefParse(brief_sha256=hashlib.sha256(text.encode("utf-8")).hexdigest())
    section = OTHER
    for raw_line in text.splitlines():
        line = raw_line.replace("\ufeff", "").strip()
        if not line:
            continue

        detected = _detect_section(line)
        if detected is not None:
            section = detected
            # A header and content on the same line ("In scope: *.x.com") is common.
            remainder = _remainder_after_colon(line)
            if remainder:
                _consume(remainder, section, result)
            continue

        _consume(BULLET.sub("", line), section, result)

    _scan_global(text, result)
    _finish(result)
    return result


# --------------------------------------------------------------------------- #
# Internals
# --------------------------------------------------------------------------- #


def _detect_section(line: str) -> str | None:
    lowered = line.lower().strip("# ").strip()
    # Most specific first: "out of scope vulnerabilities" is not an asset exclusion.
    if any(lowered.startswith(header) for header in VULN_HEADERS):
        return VULNS
    if any(lowered.startswith(header) for header in OUT_SCOPE_HEADERS):
        return OUT_SCOPE
    if any(lowered.startswith(header) for header in RATE_HEADERS):
        return RATES
    if any(lowered.startswith(header) for header in IN_SCOPE_HEADERS):
        return IN_SCOPE
    if not SECTION_HEADER.match(line):
        return None
    # A bare short header line with no asset shape is treated as a section change
    # only when we are not mid-list of assets.
    return None


def _remainder_after_colon(line: str) -> str:
    if ":" not in line:
        return ""
    _, _, tail = line.partition(":")
    return tail.strip()


def _consume(line: str, section: str, result: BriefParse) -> None:
    if not line:
        return
    if section == VULNS:
        for item in VULN_SPLIT.split(line):
            item = item.strip().strip(".").strip()
            if len(item) >= 3 and not _looks_like_asset(item):
                if item.lower() not in {existing.lower() for existing in result.out_of_scope_vuln_classes}:
                    result.out_of_scope_vuln_classes.append(item)
        return

    if section == RATES:
        if _scan_rate_line(line, result):
            return
        # Rate-limit sections often contain prose; keep only lines with numbers.
        if not re.search(r"\d", line):
            return
        result.unknowns.append(f"[rates] {line}")
        return

    classified = classify_asset(line)
    if classified is None:
        if section in (IN_SCOPE, OUT_SCOPE):
            result.unknowns.append(f"[{section}] {line}")
        return

    kind, value = classified
    if section == IN_SCOPE:
        bucket = result.in_scope
    elif section == OUT_SCOPE:
        bucket = result.out_of_scope
    else:
        bucket = result.unlabelled
    bucket.setdefault(kind, [])
    if value not in bucket[kind]:
        bucket[kind].append(value)


def classify_asset(line: str) -> tuple[str, str] | None:
    """Return (kind, value) for an asset line, or None if it is not an asset.

    Programme pages quote and punctuate assets inconsistently — `"*.x.com"`,
    `*.x.com,`, `*.x.com.` — because they are written by people in a CMS. The
    value is normalised here rather than at every consumer.
    """
    token = line.strip().strip(",").strip()
    token = token.strip("\"'`").strip().strip(",").strip()
    if not token:
        return None
    # Drop trailing ownership annotations: "api.example.com (mobile API)".
    if " " in token and not URL_PATTERN.match(token):
        token = token.split()[0].strip(",")

    if URL_PATTERN.match(token):
        return ("url_patterns", token)

    if "/" in token:
        try:
            ipaddress.ip_network(token, strict=False)
            return ("networks", token)
        except ValueError:
            pass

    if WILDCARD_DOMAIN.match(token):
        return ("domains", token.lower())

    if DOMAIN.match(token):
        return ("domains", token.lower())

    try:
        ipaddress.ip_address(token)
        return ("hosts", token)
    except ValueError:
        return None


def _looks_like_asset(line: str) -> bool:
    return classify_asset(line) is not None


def _scan_rate_line(line: str, result: BriefParse) -> bool:
    found = False
    for pattern in RATE_PATTERNS:
        match = pattern.search(line)
        if match:
            value = float(match.group(1))
            unit = match.group(2).lower() if match.lastindex and match.lastindex >= 2 else "second"
            if unit.startswith("m"):
                result.requests_per_hour = int(value * 60)
            elif unit.startswith("h"):
                result.requests_per_hour = int(value)
            else:
                result.rps_per_host = value
            result.rate_source = f"brief: {line.strip()[:120]}"
            found = True
    concurrency = CONCURRENCY_PATTERN.search(line)
    if concurrency:
        result.concurrent = int(concurrency.group(1))
        result.rate_source = result.rate_source or f"brief: {line.strip()[:120]}"
        found = True
    return found


def _scan_global(text: str, result: BriefParse) -> None:
    """Facts that may appear anywhere in the document."""
    if result.rps_per_host is None and result.requests_per_hour is None:
        for pattern in RATE_PATTERNS:
            match = pattern.search(text)
            if match:
                value = float(match.group(1))
                unit = match.group(2).lower() if match.lastindex and match.lastindex >= 2 else "second"
                if unit.startswith("h"):
                    result.requests_per_hour = int(value)
                elif unit.startswith("m"):
                    result.requests_per_hour = int(value * 60)
                else:
                    result.rps_per_host = value
                result.rate_source = f"brief: {match.group(0)[:80]}"
                break

    if AUTOMATION_FORBIDDEN.search(text):
        result.automation = "forbidden"
    elif AUTOMATION_ALLOWED.search(text):
        # Allowed *and* rate-limited is the common pairing; "restricted" is the
        # honest label when a limit exists, because it constrains how, not whether.
        result.automation = "restricted" if (result.rps_per_host or result.requests_per_hour) else "allowed"

    lowered = text.lower()
    for platform in ("yeswehack", "hackerone", "bugcrowd", "intigriti"):
        if platform in lowered:
            result.platform_hint = platform
            break


def _finish(result: BriefParse) -> None:
    unlabelled_count = sum(len(values) for values in result.unlabelled.values())
    if unlabelled_count:
        result.warnings.append(
            f"{unlabelled_count} asset(s) appeared outside any in-scope/out-of-scope "
            "section and were NOT authorised; label them in the brief or add them by hand"
        )
    if not result.in_scope:
        result.warnings.append(
            "no in-scope assets were found; the brief may be an image, a login page, "
            "or formatted in a way this parser does not recognise"
        )
    empty = [kind for kind, values in result.out_of_scope.items() if not values]
    for kind in empty:
        result.out_of_scope.pop(kind, None)

    if result.automation == "unknown":
        result.warnings.append(
            "automation policy not stated; the engine will treat scanning as "
            "restricted until the operator confirms it"
        )
    if result.platform_hint and result.platform_hint not in ("",):
        result.warnings.append(
            f"platform appears to be {result.platform_hint}; pass --platform to override"
        )
