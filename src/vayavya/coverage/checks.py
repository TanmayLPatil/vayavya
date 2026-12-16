"""Deterministic checks: the part of coverage that needs no model.

Each check turns one matrix cell into a terminal status from a concrete exchange
with the target. That is the whole point: a cell marked `dead` here means "I sent
the request and looked", not "I decided this was unlikely".

Design rules:

* **A check never claims more than it observed.** Missing security headers are a
  fact about a response, not a vulnerability; the finding says what was missing and
  lets triage decide whether the programme pays for it.
* **A check that cannot run says why.** `skipped` requires a reason, and reasons
  come from a closed set (no parameters to inject, no cookies set, TLS inspection
  not implemented). A silent skip would let a phase look complete while the check
  never ran.
* **Evidence is the URL plus the exchange.** The probe already logged it; the
  finding cites that reference so the validator can resolve it later.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Coroutine
from urllib.parse import quote, urlencode, urlparse, urlunparse
import re

from ..capabilities.http import Probe, ProbeResponse

PATH_PARAM = re.compile(r"\{([A-Za-z0-9_.-]+)\}")


def sample_url(url: str, samples: dict[str, str] | None = None) -> str:
    """Fill path template parameters with a concrete sample for a baseline request."""
    def replace(match: re.Match[str]) -> str:
        value = (samples or {}).get(match.group(1), "1")
        return quote(str(value), safe="")

    return PATH_PARAM.sub(replace, url)

#: Headers whose absence is worth recording on any web endpoint.
SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS missing", "low"),
    "content-security-policy": ("CSP missing", "low"),
    "x-frame-options": ("X-Frame-Options missing", "low"),
    "x-content-type-options": ("X-Content-Type-Options missing", "low"),
    "referrer-policy": ("Referrer-Policy missing", "info"),
}

CORS_PROBE_ORIGIN = "https://vayavya-probe.example"
REDIRECT_PROBE_URL = "https://vayavya-probe.example/redirect"
HOSTHEADER_PROBE = "vayavya-probe.example"


@dataclass(slots=True)
class CheckOutcome:
    status: str
    reason: str
    finding: dict[str, Any] | None = None
    evidence: str = ""

    @classmethod
    def dead(cls, reason: str) -> CheckOutcome:
        return cls("dead", reason)

    @classmethod
    def skipped(cls, reason: str) -> CheckOutcome:
        return cls("skipped", reason)

    @classmethod
    def blocked(cls, reason: str) -> CheckOutcome:
        return cls("blocked", reason)


CheckFn = Callable[..., Coroutine[Any, Any, CheckOutcome]]


async def check_headers(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    if not baseline.ok:
        return CheckOutcome.blocked(baseline.error or "baseline request failed")

    present = {name.lower() for name in baseline.headers}
    missing = [name for name in SECURITY_HEADERS if name not in present]
    if not missing:
        return CheckOutcome.dead("all tracked security headers present")

    labels = ", ".join(SECURITY_HEADERS[name][0] for name in missing)
    return CheckOutcome(
        "confirmed",
        f"missing: {', '.join(missing)}",
        finding={
            "title": f"Security headers absent on {endpoint['path_shape']}",
            "severity": "info",
            "confidence": "confirmed",
            "description": (
                f"A GET to {baseline.url} returned HTTP {baseline.status} without "
                f"the following headers: {', '.join(missing)}."
            ),
            "impact": (
                "Defence-in-depth headers reduce the impact of other flaws "
                "(clickjacking, MIME sniffing, referrer leakage, mixed content). "
                "Their absence is a weakness, not by itself an exploitable issue."
            ),
            "remediation": (
                "Set the missing headers at the edge: "
                "Strict-Transport-Security, Content-Security-Policy, "
                "X-Frame-Options (or frame-ancestors), X-Content-Type-Options: "
                "nosniff, Referrer-Policy."
            ),
            "tags": ["headers", labels],
        },
        evidence=baseline.url,
    )


async def check_cors(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    response = await probe.request(
        _baseline_url(endpoint), headers={"Origin": CORS_PROBE_ORIGIN}, note="cors-probe"
    )
    if not response.ok:
        return CheckOutcome.blocked(response.error or "CORS probe failed")

    allow_origin = response.header("access-control-allow-origin").strip()
    allow_credentials = response.header("access-control-allow-credentials").strip().lower()

    if not allow_origin:
        return CheckOutcome.dead("no Access-Control-Allow-Origin in response")

    reflected = allow_origin in {"*", CORS_PROBE_ORIGIN}
    if not reflected:
        return CheckOutcome.dead(f"ACAO does not reflect the probe origin ({allow_origin})")

    credentials = allow_credentials == "true"
    severity = "high" if (credentials and allow_origin != "*") else "medium"
    return CheckOutcome(
        "confirmed",
        f"ACAO={allow_origin}" + (", credentials=true" if credentials else ""),
        finding={
            "title": f"Permissive CORS on {endpoint['path_shape']}",
            "severity": severity,
            "confidence": "confirmed",
            "description": (
                f"The endpoint reflected the arbitrary Origin {CORS_PROBE_ORIGIN} "
                f"in Access-Control-Allow-Origin"
                + (" with Access-Control-Allow-Credentials: true." if credentials else ".")
            ),
            "impact": (
                "Any site can read authenticated responses from this endpoint on "
                "behalf of a logged-in visitor."
                if credentials
                else "Any site can read responses from this endpoint, which can "
                "expose data that was assumed to be same-origin only."
            ),
            "remediation": (
                "Allowlist origins explicitly; never reflect the request Origin. "
                "Do not combine a wildcard/reflected origin with credentials."
            ),
            "tags": ["cors"],
        },
        evidence=response.url,
    )


async def check_cookies(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    raw = baseline.header("set-cookie")
    if not raw:
        return CheckOutcome.skipped("response set no cookies")

    lowered = raw.lower()
    issues = []
    if "secure" not in lowered:
        issues.append("Secure")
    if "httponly" not in lowered:
        issues.append("HttpOnly")
    if "samesite" not in lowered:
        issues.append("SameSite")
    if not issues:
        return CheckOutcome.dead("cookie attributes all present")

    name = raw.split("=", 1)[0].strip()
    return CheckOutcome(
        "confirmed",
        f"cookie {name} missing: {', '.join(issues)}",
        finding={
            "title": f"Cookie {name} missing {', '.join(issues)}",
            "severity": "low",
            "confidence": "confirmed",
            "description": (
                f"{baseline.url} set cookie `{name}` without "
                f"{', '.join(issues)}."
            ),
            "impact": (
                "A cookie without Secure can travel over plaintext; without "
                "HttpOnly it is readable by any script on the origin; without "
                "SameSite it is attached to cross-site requests."
            ),
            "remediation": "Set Secure, HttpOnly and SameSite on session cookies.",
            "tags": ["cookies"],
        },
        evidence=baseline.url,
    )


async def check_redirect(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    params = endpoint.get("params") or []
    if not params:
        return CheckOutcome.skipped("no parameters to carry a redirect target")

    tried = []
    for name in params[:8]:
        target = _endpoint_target(endpoint, name, REDIRECT_PROBE_URL)
        response = await probe.request(target, note=f"redirect-probe:{name}")
        tried.append(name)
        if not response.ok:
            continue
        location = response.header("location")
        if 300 <= response.status < 400 and REDIRECT_PROBE_URL.split("//")[1] in location:
            return CheckOutcome(
                "confirmed",
                f"parameter {name} controls the redirect target",
                finding={
                    "title": f"Open redirect via `{name}` on {endpoint['path_shape']}",
                    "severity": "medium",
                    "confidence": "confirmed",
                    "description": (
                        f"Requesting {target} returned HTTP {response.status} with "
                        f"Location: {location} — the parameter supplied the host."
                    ),
                    "impact": (
                        "Attackers can craft links on the trusted domain that send "
                        "users to a host they control, which defeats link "
                        "reputation and enables phishing and token theft in flows "
                        "that trust the referrer."
                    ),
                    "remediation": (
                        "Redirect only to an allowlist of relative paths or known "
                        "hosts; reject absolute URLs in redirect parameters."
                    ),
                    "tags": ["redirect", name],
                },
                evidence=response.url,
            )

    return CheckOutcome.dead(f"no redirect control via {', '.join(tried)}")


async def check_hostheader(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    response = await probe.request(
        _baseline_url(endpoint), headers={"Host": HOSTHEADER_PROBE}, note="hostheader-probe"
    )
    if not response.ok:
        return CheckOutcome.blocked(response.error or "Host header probe failed")

    location = response.header("location")
    if HOSTHEADER_PROBE in location:
        return CheckOutcome(
            "confirmed",
            "Host header reflected into a redirect",
            finding={
                "title": f"Host header injection on {endpoint['path_shape']}",
                "severity": "medium",
                "confidence": "confirmed",
                "description": (
                    f"Sending Host: {HOSTHEADER_PROBE} produced "
                    f"Location: {location}."
                ),
                "impact": (
                    "Host-header-controlled redirects and links enable password "
                    "reset poisoning, cache poisoning and phishing from the "
                    "trusted origin."
                ),
                "remediation": (
                    "Derive absolute URLs from a configured canonical host, not "
                    "from the request Host header; reject unknown hosts."
                ),
                "tags": ["hostheader"],
            },
            evidence=response.url,
        )

    if response.body_hash and baseline.body_hash and response.body_hash != baseline.body_hash:
        return CheckOutcome(
            "partial",
            "response body changed with an attacker-controlled Host header; "
            "manual review needed before calling it a finding",
        )
    return CheckOutcome.dead("Host header did not influence the response")


async def check_tls(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    parsed = urlparse(endpoint["url"])
    if parsed.scheme != "https":
        return CheckOutcome.skipped("endpoint is not served over TLS")
    # Certificate chain and protocol analysis needs a dedicated TLS inspector; the
    # honest answer is that this cell was not tested rather than a guess.
    return CheckOutcome.skipped("TLS inspection not implemented in this build")


def _with_param(
    url: str, name: str, value: str, samples: dict[str, str] | None = None
) -> str:
    parsed = urlparse(url)
    if "{" + name + "}" in parsed.path:
        encoded = quote(str(value), safe="")
        path = parsed.path.replace("{" + name + "}", encoded)
        path = PATH_PARAM.sub(
            lambda m: quote(str((samples or {}).get(m.group(1), "1")), safe=""), path
        )
        return urlunparse(parsed._replace(path=path))
    path = sample_url(parsed.path, samples)
    query = parse_query(parsed.query)
    query[name] = value
    return urlunparse(parsed._replace(path=path, query=urlencode(query)))


def _endpoint_target(
    endpoint: dict[str, Any], name: str, value: str
) -> str:
    return _with_param(endpoint["url"], name, value, endpoint.get("path_samples"))


def _baseline_url(endpoint: dict[str, Any]) -> str:
    return sample_url(endpoint["url"], endpoint.get("path_samples"))


async def check_xss(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    params = endpoint.get("params") or []
    if not params:
        return CheckOutcome.skipped("no parameters to inject into")
    tried: list[str] = []
    for index, name in enumerate(params[:8]):
        marker = f"<vayavya-xss-{index}>"
        target = _endpoint_target(endpoint, name, marker)
        response = await probe.request(target, note=f"xss-probe:{name}")
        tried.append(name)
        if not response.ok:
            continue
        content_type = response.header("content-type").lower()
        if marker in response.text and (
            "html" in content_type or "<html" in response.text.lower() or "<body" in response.text.lower()
        ):
            return CheckOutcome(
                "confirmed",
                f"parameter {name} reflected the marker unencoded",
                finding={
                    "title": f"Reflected XSS via `{name}` on {endpoint['path_shape']}",
                    "severity": "high",
                    "confidence": "high",
                    "description": f"A GET to {target} returned the marker unencoded in the HTML response.",
                    "impact": "A crafted link can execute script in a victim's origin.",
                    "remediation": "Encode output for HTML context and tighten CSP.",
                    "tags": ["xss", name],
                },
                evidence=response.url,
            )
    return CheckOutcome.dead(f"no unencoded reflection via {', '.join(tried) or 'parameters'}")


SQLI_SIGNATURES = (
    "sql syntax",
    "sqlite",
    "sqlalchemy",
    "unrecognized token",
    "syntax error",
    "ora-",
    "mysql",
    "postgresql",
    "sqlstate",
    "quoted string not properly terminated",
)


async def check_sqli(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    params = endpoint.get("params") or []
    if not params:
        return CheckOutcome.skipped("no parameters to inject into")
    baseline_text = baseline.text.lower()
    for name in params[:8]:
        target = _endpoint_target(endpoint, name, "'")
        response = await probe.request(target, note=f"sqli-probe:{name}")
        if not response.ok:
            continue
        text = response.text.lower()
        hit = next(
            (sig for sig in SQLI_SIGNATURES if sig in text and sig not in baseline_text),
            "",
        )
        if hit:
            return CheckOutcome(
                "confirmed",
                f"SQL error signature {hit!r} after injecting a quote into {name}",
                finding={
                    "title": f"SQL injection via `{name}` on {endpoint['path_shape']}",
                    "severity": "critical",
                    "confidence": "high",
                    "description": f"Requesting {target} returned a database error ({hit}).",
                    "impact": "An attacker can alter queries and likely read or modify database contents.",
                    "remediation": "Use parameterised queries; never interpolate user input into SQL.",
                    "tags": ["sqli", name],
                },
                evidence=response.url,
            )
    return CheckOutcome.dead("no SQL error signature from quote injection")


LFI_SIGNATURES = ("root:x:0:0", "root:*:0:0", "[fonts]", "[extensions]")


async def check_lfi(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    params = endpoint.get("params") or []
    if not params:
        return CheckOutcome.skipped("no parameters to inject into")
    for name in params[:8]:
        target = _endpoint_target(endpoint, name, "../../../../etc/passwd")
        response = await probe.request(target, note=f"lfi-probe:{name}")
        if not response.ok:
            continue
        text = response.text.lower()
        hit = next((sig for sig in LFI_SIGNATURES if sig in text), "")
        if hit:
            return CheckOutcome(
                "confirmed",
                f"path traversal returned {hit!r} via {name}",
                finding={
                    "title": f"Path traversal via `{name}` on {endpoint['path_shape']}",
                    "severity": "high",
                    "confidence": "high",
                    "description": f"Requesting {target} returned a file-read signature ({hit}).",
                    "impact": "An attacker can read files outside the intended directory.",
                    "remediation": "Normalise and allowlist paths; never concatenate user input into file paths.",
                    "tags": ["lfi", name],
                },
                evidence=response.url,
            )
    return CheckOutcome.dead("no file-read signature from traversal probes")


SSTI_MARKER = "vayavya{{7*7}}"
SSTI_RESULT = "vayavya49"


async def check_ssti(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    params = endpoint.get("params") or []
    if not params:
        return CheckOutcome.skipped("no parameters to inject into")
    for name in params[:8]:
        target = _endpoint_target(endpoint, name, SSTI_MARKER)
        response = await probe.request(target, note=f"ssti-probe:{name}")
        if not response.ok:
            continue
        if SSTI_RESULT in response.text:
            return CheckOutcome(
                "confirmed",
                f"template expression evaluated via {name}",
                finding={
                    "title": f"Server-side template injection via `{name}` on {endpoint['path_shape']}",
                    "severity": "high",
                    "confidence": "high",
                    "description": f"Requesting {target} evaluated the arithmetic marker to {SSTI_RESULT}.",
                    "impact": "An attacker can execute template logic server-side, often leading to code execution.",
                    "remediation": "Do not render user input as a template; use safe string interpolation.",
                    "tags": ["ssti", name],
                },
                evidence=response.url,
            )
    return CheckOutcome.dead("template marker was not evaluated")


DEBUG_PATHS = ("debug", "phpinfo", "actuator", "server-status")


async def check_debugpage(
    probe: Probe, endpoint: dict[str, Any], baseline: ProbeResponse
) -> CheckOutcome:
    path = endpoint["path_shape"].lower()
    if not any(marker in path for marker in DEBUG_PATHS) or baseline.status != 200:
        return CheckOutcome.dead("no debug-path signature")
    body = baseline.text.lower()
    if any(marker in body for marker in ('"password"', "'password'", '"secret"', "traceback")):
        return CheckOutcome(
            "confirmed",
            "debug path returned sensitive fields",
            finding={
                "title": f"Debug endpoint exposes sensitive data on {endpoint['path_shape']}",
                "severity": "medium",
                "confidence": "confirmed",
                "description": f"A GET to {baseline.url} returned 200 with password/secret/traceback fields.",
                "impact": "Sensitive user data or internals are readable without authentication.",
                "remediation": "Disable debug endpoints in production and remove credentials from debug output.",
                "tags": ["debugpage"],
            },
            evidence=baseline.url,
        )
    return CheckOutcome.dead("debug path did not return sensitive fields")


def parse_query(raw: str) -> dict[str, str]:
    from urllib.parse import parse_qsl

    return dict(parse_qsl(raw, keep_blank_values=True))


#: class id -> checker. The sweep refuses to close a deterministic cell with no
#: entry here, so the catalogue and the sweep cannot drift apart silently.
CHECKS: dict[str, CheckFn] = {
    "headers": check_headers,
    "cors": check_cors,
    "cookies": check_cookies,
    "redirect": check_redirect,
    "hostheader": check_hostheader,
    "tls": check_tls,
    "xss": check_xss,
    "sqli": check_sqli,
    "lfi": check_lfi,
    "ssti": check_ssti,
    "debugpage": check_debugpage,
}
