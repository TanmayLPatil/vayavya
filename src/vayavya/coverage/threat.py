"""Threat model: deterministic priors over the catalogue.

A "threat model" that is prose is decoration. This one is a ranked list of concrete
hypotheses derived from what the engine actually observed — technology fingerprints,
endpoint shapes, parameters and authentication state — each carrying the reason it
was raised, the precondition it needs and the test that would settle it.

Two rules keep it honest:

* **Priors are data, not vibes.** A Next.js app raises "API routes and RSC
  endpoints" because that is what the technology implies, and the hypothesis says
  so. Nothing is raised because it "feels likely".
* **A hypothesis is not a finding.** Every entry is marked untested, and the
  report keeps them separate from findings. The value is prioritisation: it tells
  the agent tier where the surface earns attention first.

The model also names what it could not reason about — assets with no fingerprint
and endpoints with no parameters — because an empty hypothesis for an asset is a
coverage gap, not a clean bill of health.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

from .classes import get as get_class
from .ledger import Ledger

#: Technology -> (class, rationale). Matched case-insensitively against the tech
#: strings a prober recorded on the asset.
TECH_PRIORS: dict[str, list[tuple[str, str]]] = {
    "next.js": [
        ("openapi", "Next.js apps expose /api routes and RSC payloads worth enumerating"),
        ("jssink", "client-rendered routes put attacker-controlled data into DOM sinks"),
        ("cors", "mixed same-origin API routes often misconfigure CORS on preview hosts"),
    ],
    "nextjs": [
        ("openapi", "Next.js apps expose /api routes and RSC payloads worth enumerating"),
        ("jssink", "client-rendered routes put attacker-controlled data into DOM sinks"),
    ],
    "react": [
        ("jssink", "React apps frequently pass URL data into dangerouslySetInnerHTML"),
    ],
    "graphql": [
        ("graphql", "a GraphQL endpoint invites introspection and object-level authorisation checks"),
        ("idor", "GraphQL node ids commonly bypass per-object authorisation"),
    ],
    "wordpress": [
        ("authz", "WordPress plugins routinely expose unauthenticated admin-ajax actions"),
        ("debugpage", "plugin and theme paths expose debug pages and backups"),
    ],
    "spring": [
        ("authz", "Spring Security matchers are easy to misconfigure on new routes"),
        ("massassign", "Spring data binding binds request fields onto entities"),
    ],
    "django": [
        ("authz", "Django views missing a decorator are the classic authorisation gap"),
        ("debugpage", "Django debug pages leak settings and stack traces when enabled"),
    ],
    "laravel": [
        ("authz", "Laravel route groups are easy to leave outside auth middleware"),
    ],
    "express": [
        ("authz", "Express routers register middleware per-path, so new routes miss it"),
    ],
    "fastapi": [
        ("authz", "FastAPI dependencies are opt-in per route, so enforcement is easy to omit"),
    ],
    "jwt": [
        ("authz", "JWT parsing accepts more algorithms and claims than the app expects"),
    ],
    "s3": [
        ("secrets", "cloud storage references in bundles frequently become public buckets"),
    ],
    "nginx": [
        ("smuggling", "proxy/backend parser differences enable request smuggling"),
    ],
}

#: Path fragment -> (class, rationale). Applied to the endpoint's path shape.
PATH_PRIORS: list[tuple[str, str, str]] = [
    ("/admin", "authz", "administrative paths are the most common authorisation gap"),
    ("/internal", "authz", "internal paths assume a network boundary that may not exist"),
    ("/api/", "idor", "object ids in API paths are the canonical object-level authorisation test"),
    ("/graphql", "graphql", "GraphQL endpoint: introspection and per-object checks"),
    ("/upload", "upload", "upload handlers commonly trust the declared content type"),
    ("/avatar", "upload", "image handlers commonly trust the declared content type"),
    ("/export", "authz", "bulk export endpoints often skip per-record authorisation"),
    ("/invoice", "idor", "per-document endpoints are a frequent horizontal access gap"),
    ("/user", "idor", "user-scoped endpoints invite id substitution"),
    ("/search", "xss", "search reflects input into the results page"),
    ("/redirect", "redirect", "redirect endpoints take the destination from the request"),
    ("/debug", "debugpage", "debug paths leak configuration and stack traces"),
    ("/swagger", "openapi", "API documentation left enabled exposes the full surface"),
    ("/api-docs", "openapi", "API documentation left enabled exposes the full surface"),
]

#: Parameter name -> (class, rationale).
PARAM_PRIORS: dict[str, tuple[str, str]] = {
    "url": ("ssrf", "a URL parameter asks the server to fetch an attacker-controlled host"),
    "uri": ("ssrf", "a URI parameter asks the server to fetch an attacker-controlled host"),
    "next": ("redirect", "next/return parameters usually drive a redirect"),
    "return": ("redirect", "return parameters usually drive a redirect"),
    "redirect": ("redirect", "redirect parameters usually drive a redirect"),
    "dest": ("redirect", "destination parameters usually drive a redirect"),
    "path": ("lfi", "path parameters commonly reach the filesystem"),
    "file": ("lfi", "file parameters commonly reach the filesystem"),
    "template": ("ssti", "template parameters are rendered server-side"),
    "id": ("idor", "identifier parameters are the primary object-level authorisation test"),
    "user_id": ("idor", "user identifiers invite substitution"),
    "account": ("idor", "account identifiers invite substitution"),
    "tenant": ("idor", "tenant identifiers are the cross-tenant boundary"),
}

#: Login-shaped endpoints that make session and CSRF hypotheses concrete.
AUTH_PATH_HINTS = ("/login", "/signin", "/oauth", "/token", "/password", "/reset")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass(slots=True)
class Hypothesis:
    asset: str
    vuln_class: str
    rationale: str
    severity: str = "medium"
    precondition: str = ""
    test: str = ""
    confidence: str = "low"
    source: str = "prior"

    def to_dict(self) -> dict[str, Any]:
        return {
            "asset": self.asset,
            "class": self.vuln_class,
            "rationale": self.rationale,
            "severity": self.severity,
            "precondition": self.precondition,
            "test": self.test,
            "confidence": self.confidence,
            "source": self.source,
        }

    def brief(self) -> str:
        return (
            f"Hypothesis: {self.vuln_class} on {self.asset} ({self.severity}, "
            f"confidence {self.confidence}).\n"
            f"Why: {self.rationale}\n"
            f"Precondition: {self.precondition or 'none identified'}\n"
            f"Test: {self.test or 'validate with the smallest request that proves it'}"
        )


@dataclass(slots=True)
class ThreatModel:
    campaign_id: str
    generated_at: float = field(default_factory=time.time)
    assets: int = 0
    endpoints: int = 0
    hypotheses: list[Hypothesis] = field(default_factory=list)
    #: Version-to-CVE matches. Hypotheses, not findings: reachability is untested.
    cve_matches: list[dict[str, Any]] = field(default_factory=list)
    blind_spots: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "campaign_id": self.campaign_id,
            "generated_at": self.generated_at,
            "assets": self.assets,
            "endpoints": self.endpoints,
            "hypotheses": [item.to_dict() for item in self.hypotheses],
            "cve_matches": self.cve_matches,
            "blind_spots": self.blind_spots,
        }

    def summary(self) -> str:
        classes = sorted({item.vuln_class for item in self.hypotheses})
        return (
            f"{len(self.hypotheses)} hypothesis(es) over {self.endpoints} endpoint(s) "
            f"and {self.assets} asset(s); classes: {', '.join(classes) or 'none'}; "
            f"{len(self.blind_spots)} blind spot(s)"
        )


def build_threat_model(
    ledger: Ledger,
    *,
    campaign_id: str = "",
    limit: int = 200,
    intel: Any = None,
    fingerprints: list[dict[str, str]] | None = None,
) -> ThreatModel:
    campaign = campaign_id or ledger.campaign_id
    model = ThreatModel(campaign_id=campaign)
    endpoints = ledger.endpoints()
    assets = ledger.assets()
    model.endpoints = len(endpoints)
    model.assets = len(assets)

    tech_by_host = _tech_index(assets)
    seen: set[tuple[str, str]] = set()

    for endpoint in endpoints:
        host = urlparse(endpoint["url"]).hostname or ""
        path = endpoint["path_shape"].lower()
        params = [str(item).lower() for item in endpoint.get("params") or []]
        asset = f"{endpoint['method']} {endpoint['path_shape']}"

        for keyword, hypotheses in tech_by_host.get(host, []):
            for class_id, rationale in hypotheses:
                _add(model, seen, Hypothesis(
                    asset=asset,
                    vuln_class=class_id,
                    rationale=f"{keyword}: {rationale}",
                    severity=_severity(class_id),
                    precondition="technology fingerprint confirmed on the host",
                    test=_test_for(class_id, endpoint),
                    confidence="low",
                    source="tech",
                ))

        for fragment, class_id, rationale in PATH_PRIORS:
            if fragment in path:
                _add(model, seen, Hypothesis(
                    asset=asset,
                    vuln_class=class_id,
                    rationale=rationale,
                    severity=_severity(class_id),
                    precondition=_precondition(class_id, endpoint),
                    test=_test_for(class_id, endpoint),
                    confidence="medium" if params else "low",
                    source="path",
                ))

        for name in params:
            prior = PARAM_PRIORS.get(name)
            if prior is not None:
                class_id, rationale = prior
                _add(model, seen, Hypothesis(
                    asset=asset,
                    vuln_class=class_id,
                    rationale=f"parameter {name!r}: {rationale}",
                    severity=_severity(class_id),
                    precondition=_precondition(class_id, endpoint),
                    test=_test_for(class_id, endpoint),
                    confidence="medium" if endpoint.get("auth") else "low",
                    source="param",
                ))

        if endpoint["method"] in ("POST", "PUT", "PATCH") and endpoint.get("auth"):
            _add(model, seen, Hypothesis(
                asset=asset,
                vuln_class="massassign",
                rationale="authenticated write endpoint binding request fields",
                severity="high",
                precondition="an account can write the object",
                test="add an unlisted field (role, tenant_id) and read the object back",
                confidence="medium",
                source="method",
            ))

        if any(hint in path for hint in AUTH_PATH_HINTS):
            _add(model, seen, Hypothesis(
                asset=asset,
                vuln_class="authz",
                rationale="authentication endpoint: check rate limiting, enumeration and logic",
                severity="medium",
                precondition="valid credentials",
                test="test account enumeration and lockout behaviour without spraying passwords",
                confidence="medium",
                source="auth",
            ))

    if fingerprints:
        if intel is None:
            model.blind_spots.append(
                "fingerprints were supplied but no CVE index is configured, so version "
                "matches could not be attempted"
            )
        else:
            for match in intel.match(fingerprints):
                cve = match.cve
                model.cve_matches.append(match.to_dict())
                _add(model, seen, Hypothesis(
                    asset=f"{match.product} {match.version}",
                    vuln_class="cve",
                    rationale=(
                        f"{cve.cve_id} affects {match.product} {match.version}"
                        + (" (CISA KEV)" if cve.kev else "")
                        + (f" (EPSS {cve.epss:.2f})" if cve.epss else "")
                        + (f": {cve.summary[:160]}" if cve.summary else "")
                    ),
                    severity=cve.severity if cve.severity in SEVERITY_RANK else "medium",
                    precondition="the affected component is reachable from the surface",
                    test=(
                        "confirm the reported version, then validate reachability with a "
                        "non-destructive request before claiming impact"
                    ),
                    confidence="medium" if cve.kev else "low",
                    source="cve",
                ))

    model.hypotheses.sort(
        key=lambda item: (SEVERITY_RANK.get(item.severity, 9), item.asset, item.vuln_class)
    )
    model.hypotheses = model.hypotheses[:limit]

    for record in assets:
        if record.get("kind") != "url":
            continue
        host = urlparse(record.get("value", "")).hostname or ""
        if host and host not in tech_by_host and record.get("scope_status") == "in_scope":
            model.blind_spots.append(
                f"{host}: no technology fingerprint recorded, so technology priors "
                f"could not be applied — probe it before trusting this model"
            )
    for endpoint in endpoints:
        if not endpoint.get("params"):
            model.blind_spots.append(
                f"{endpoint['method']} {endpoint['path_shape']}: no parameters catalogued; "
                f"parameter-driven classes cannot be raised for it"
            )
    model.blind_spots = sorted(set(model.blind_spots))[:50]
    return model


def write_threat_model(model: ThreatModel, workspace: Any) -> str:
    path = workspace.path("raw/threat-model.json")
    import json

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(model.to_dict(), indent=2), encoding="utf-8")
    return workspace.relative(path)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _tech_index(assets: list[dict[str, Any]]) -> dict[str, list[tuple[str, list[tuple[str, str]]]]]:
    index: dict[str, list[tuple[str, list[tuple[str, str]]]]] = {}
    for asset in assets:
        tech_blob = str(asset.get("tech") or "").lower()
        if not tech_blob:
            continue
        host = urlparse(asset.get("value", "")).hostname or ""
        if not host:
            continue
        for keyword, hypotheses in TECH_PRIORS.items():
            if keyword in tech_blob:
                index.setdefault(host, []).append((keyword, hypotheses))
    return index


def _add(model: ThreatModel, seen: set[tuple[str, str]], hypothesis: Hypothesis) -> None:
    key = (hypothesis.asset, hypothesis.vuln_class)
    if key in seen:
        return
    seen.add(key)
    model.hypotheses.append(hypothesis)


def _severity(class_id: str) -> str:
    klass = get_class(class_id)
    return klass.severity_hint if klass else "medium"


def _precondition(class_id: str, endpoint: dict[str, Any]) -> str:
    if class_id in ("idor", "authz", "massassign", "csrf", "upload"):
        return (
            "two authenticated accounts with their own objects"
            if endpoint.get("auth")
            else "an authenticated account, and a second account to compare against"
        )
    if class_id in ("ssrf", "lfi", "ssti", "sqli", "xss", "redirect"):
        return "a parameter the server processes without sanitisation"
    return ""


def _test_for(class_id: str, endpoint: dict[str, Any]) -> str:
    target = f"{endpoint['method']} {endpoint['path_shape']}"
    plan = {
        "idor": "create an object as account A, read it as account B, compare bodies",
        "authz": f"call {target} as an unprivileged account and as no account",
        "massassign": "add a privileged field to a write request and read the object back",
        "graphql": "attempt introspection, then a per-object query as another account",
        "ssrf": "point the URL parameter at a host you control and watch for the callback",
        "lfi": "supply a traversal path and confirm whether file content returns",
        "ssti": "supply an arithmetic template expression and look for its evaluation",
        "xss": "supply a benign marker and check whether it returns unencoded",
        "redirect": "supply an external destination and check the Location header",
        "upload": "upload a benign file with a mismatched content type and fetch it back",
        "openapi": "request the documentation paths and diff against the catalogue",
        "debugpage": "request known debug paths and check for configuration disclosure",
        "jssink": "trace the parameter into a DOM sink in the client bundle",
        "secrets": "scan the served bundles for credential-shaped strings",
        "smuggling": "send ambiguous length headers and compare front-end and back-end parsing",
        "cors": "send an arbitrary Origin and inspect the ACAO/ACAC response headers",
    }
    return plan.get(class_id, f"probe {target} for {class_id} with the smallest proving request")
