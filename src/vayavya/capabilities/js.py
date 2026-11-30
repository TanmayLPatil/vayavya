"""JavaScript analysis: endpoints, parameters, secrets, and chunk URLs.

Modern bug-bounty surface lives in the bundle. An SPA's routes, API hosts, object
IDs and occasionally its credentials are all in the JavaScript the browser
downloads, and none of it is discoverable by crawling HTML.

This module is deliberately dependency-free and file-based: it takes text, not
URLs, so it is testable offline and so the fetching (which needs the operator's
session and the programme's rate limits) stays a separate, auditable step.

Three judgement calls:

* **Values are redacted by default.** A secret scanner that writes the full secret
  into a report turns the report into a credential leak; the finding needs a
  location and a masked sample, not the value.
* **Provenance is mandatory.** Every hit carries file and line, because
  "somewhere in app.js" is not evidence a triager can reproduce.
* **Chunk discovery is heuristic and says so.** Reconstructing a bundler's chunk
  names from its runtime is the difference between seeing one bundle and seeing
  two hundred; it is also the part that breaks when a bundler changes. Candidates
  are marked as candidates and must be fetched and confirmed before use.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlparse

# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #

#: Absolute URLs and quoted root-relative paths. The quote classes are separate so
#: a quoted `'...'` path inside a double-quoted string is not truncated mid-way.
QUOTED_PATH = re.compile(
    r"""(?P<q>["'`])(?P<value>(?:https?://|//|/)[^"'`\s<>\\]{1,300})(?P=q)"""
)

#: `.get('/api/x')`, `fetch("/api/y")`, `axios.post("/api/z")`.
CALL_WITH_PATH = re.compile(
    r"""\.(?:get|post|put|patch|delete|head|options)\s*\(\s*["'`](?P<value>[^"'`\s]{1,300})["'`]""",
    re.IGNORECASE,
)
FETCH_WITH_PATH = re.compile(
    r"""\bfetch\s*\(\s*["'`](?P<value>[^"'`\s]{1,300})["'`]"""
)

#: Object keys that usually carry parameters.
OBJECT_KEYS = re.compile(
    r"""(?:params|data|body|query|json|headers)\s*:\s*\{(?P<body>[^{}]{1,600})\}""",
    re.IGNORECASE,
)
KEY_NAME = re.compile(r"""["']?(?P<key>[A-Za-z_][A-Za-z0-9_]{1,40})["']?\s*:""")

#: Bundler runtime hints.
PUBLIC_PATH = re.compile(
    r"""(?:\.p\s*=\s*|publicPath\s*[:=]\s*)["'`](?P<value>[^"'`]{0,200})["'`]"""
)
QUOTED_ASSET = re.compile(
    r"""["'`](?P<value>(?:[\w.@~-]+/)*[\w.@~-]+\.(?:js|mjs|css|json))["'`]"""
)
VITE_MAP_DEPS = re.compile(r"""__vite__\w*[Dd]eps\s*=\s*\[(?P<body>[^\]]{0,4000})\]""")

#: A webpack chunk-name runtime: `__webpack_require__.u = function(e) { return
#: "static/chunks/" + e + "." + {...}[e] + ".js" }`. Parsing this properly means
#: interpreting the template; parsing it *usefully* means taking the first string
#: literal as a prefix, the last as a suffix, and the map's keys and values as the
#: variable parts — which is what actually varies between builds.
WEBPACK_CHUNK_FN = re.compile(
    r"""\.(?:u|miniCssF)\s*=\s*(?:function\s*\([^)]*\)|\w+\s*=>|\([^)]*\)\s*=>)"""
    r"""(?P<body>[\s\S]{0,600}?);"""
)
MAP_ENTRY = re.compile(
    r"""["']?(?P<key>[A-Za-z0-9_$.-]{1,40})["']?\s*:\s*["'](?P<value>[A-Za-z0-9_$.-]{1,60})["']"""
)
STRING_LITERAL = re.compile(r"""["'`]([^"'`]{0,120})["'`]""")

MAX_TEXT = 4 * 1024 * 1024
MAX_HITS_PER_KIND = 500


@dataclass(frozen=True, slots=True)
class SecretPattern:
    name: str
    pattern: re.Pattern[str]


def _secret(name: str, expression: str) -> SecretPattern:
    return SecretPattern(name, re.compile(expression))


#: Curated rather than exhaustive. Every entry must be specific enough that a
#: match is worth a human's attention: a scanner that flags the string "token" is
#: a scanner whose output gets ignored.
SECRET_PATTERNS: tuple[SecretPattern, ...] = (
    _secret("aws_access_key_id", r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
    _secret("google_api_key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    _secret("google_oauth_client_secret", r"\bGOCSPX-[0-9A-Za-z_\-]{28}\b"),
    _secret("stripe_secret_key", r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    _secret("stripe_publishable_key", r"\bpk_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    _secret("github_token", r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
    _secret("slack_token", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    _secret("twilio_key", r"\bSK[0-9a-fA-F]{32}\b"),
    _secret("sendgrid_key", r"\bSG\.[0-9A-Za-z_\-]{16,}\.[0-9A-Za-z_\-]{16,}\b"),
    _secret("mailgun_key", r"\bkey-[0-9a-zA-Z]{32}\b"),
    _secret("private_key_block", r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    _secret(
        "jwt",
        r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b",
    ),
    _secret("bearer_literal", r"(?i)\bbearer\s+([A-Za-z0-9\-._~+/]{20,}=*)"),
    _secret(
        "url_basic_auth",
        r"\b[a-z][a-z0-9+.-]*://[^/\s:@]{1,64}:[^/\s@]{1,64}@[^\s/]+",
    ),
    _secret(
        "firebase_server_key",
        r"\bAAAA[A-Za-z0-9_-]{7}:[A-Za-z0-9_-]{140,}\b",
    ),
    _secret("anthropic_key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}\b"),
    _secret("openai_key", r"\bsk-[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}\b"),
)


# --------------------------------------------------------------------------- #
# Results
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Hit:
    kind: str            # endpoint | param | secret | chunk | public_path
    value: str
    file: str = ""
    line: int = 0
    context: str = ""
    extra: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, object]:
        return {
            "kind": self.kind,
            "value": self.value,
            "file": self.file,
            "line": self.line,
            "context": self.context,
            "extra": self.extra,
        }


@dataclass(slots=True)
class JsResult:
    files_scanned: int = 0
    endpoints: list[Hit] = field(default_factory=list)
    params: list[Hit] = field(default_factory=list)
    secrets: list[Hit] = field(default_factory=list)
    chunks: list[Hit] = field(default_factory=list)
    public_paths: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            "files": self.files_scanned,
            "endpoints": len(self.endpoints),
            "params": len(self.params),
            "secrets": len(self.secrets),
            "chunks": len(self.chunks),
        }

    def to_dict(self) -> dict[str, object]:
        return {
            "counts": self.counts(),
            "endpoints": [hit.to_dict() for hit in self.endpoints],
            "params": [hit.to_dict() for hit in self.params],
            "secrets": [hit.to_dict() for hit in self.secrets],
            "chunks": [hit.to_dict() for hit in self.chunks],
            "public_paths": self.public_paths,
        }


# --------------------------------------------------------------------------- #
# Extraction
# --------------------------------------------------------------------------- #


def extract_text(text: str, *, filename: str = "", base_url: str = "") -> JsResult:
    """Analyse one JavaScript document."""
    result = JsResult(files_scanned=1)
    text = text[:MAX_TEXT]
    seen_endpoints: set[str] = set()
    seen_params: set[str] = set()

    for match in QUOTED_PATH.finditer(text):
        value = _clean_path(match.group("value"))
        if not value or value in seen_endpoints:
            continue
        seen_endpoints.add(value)
        result.endpoints.append(
            Hit("endpoint", value, filename, _line_of(text, match.start()),
                extra={"absolute": "true" if _is_absolute(value) else "false"})
        )
        if len(result.endpoints) >= MAX_HITS_PER_KIND:
            break

    for pattern, method in ((CALL_WITH_PATH, ""), (FETCH_WITH_PATH, "GET")):
        for match in pattern.finditer(text):
            value = _clean_path(match.group("value"))
            if not value or value in seen_endpoints:
                continue
            seen_endpoints.add(value)
            result.endpoints.append(
                Hit("endpoint", value, filename, _line_of(text, match.start()),
                    extra={"method_hint": method} if method else {})
            )

    for endpoint in result.endpoints:
        for name in _query_params(endpoint.value):
            if name not in seen_params:
                seen_params.add(name)
                result.params.append(Hit("param", name, filename, endpoint.line))

    for match in OBJECT_KEYS.finditer(text):
        body = match.group("body")
        for key_match in KEY_NAME.finditer(body):
            name = key_match.group("key")
            if name in seen_params or name in {"type", "id"}:
                continue
            seen_params.add(name)
            result.params.append(Hit("param", name, filename, _line_of(text, match.start())))

    for secret in SECRET_PATTERNS:
        for match in secret.pattern.finditer(text):
            value = match.group(0)
            result.secrets.append(
                Hit(
                    "secret",
                    redact(value),
                    filename,
                    _line_of(text, match.start()),
                    extra={
                        "pattern": secret.name,
                        "length": str(len(value)),
                        # The masked value is enough to triage; the full value stays
                        # in the bundle, where the operator can look if needed.
                        "prefix": value[:4],
                    },
                )
            )
            if len(result.secrets) >= MAX_HITS_PER_KIND:
                break

    chunks, public_paths = chunk_candidates(text, base_url=base_url)
    result.public_paths = public_paths
    for url in chunks:
        result.chunks.append(Hit("chunk", url, filename, 0, extra={"confirmed": "false"}))

    return result


def extract_files(paths: list[Path], *, base_url: str = "") -> JsResult:
    """Analyse a set of local JS files, deduplicating across them."""
    combined = JsResult()
    seen: dict[str, set[str]] = {"endpoint": set(), "param": set(), "secret": set(), "chunk": set()}
    for path in paths:
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        result = extract_text(text, filename=path.name, base_url=base_url)
        combined.files_scanned += 1
        for kind in ("endpoints", "params", "secrets", "chunks"):
            bucket = getattr(combined, kind)
            key = kind[:-1]
            for hit in getattr(result, kind):
                if hit.value in seen[key]:
                    continue
                seen[key].add(hit.value)
                bucket.append(hit)
        for public_path in result.public_paths:
            if public_path not in combined.public_paths:
                combined.public_paths.append(public_path)
    return combined


def chunk_candidates(text: str, *, base_url: str = "") -> tuple[list[str], list[str]]:
    """Guess chunk URLs from a bundle.

    Two sources, both cheap and both honest about being guesses: the bundler's
    `publicPath`, and the quoted asset filenames it inlines into its runtime. A
    candidate is only real once it has been fetched and returned JavaScript, which
    is why the ledger marks them unconfirmed.
    """
    public_paths = [match.group("value") for match in PUBLIC_PATH.finditer(text)]
    public_paths = sorted({path.strip() for path in public_paths if path.strip()})

    assets: set[str] = set()
    for match in QUOTED_ASSET.finditer(text):
        value = match.group("value").strip()
        if not value or value.startswith(("http://", "https://", "//")):
            continue
        if " " in value or value.startswith("."):
            continue
        assets.add(value.lstrip("./"))

    for match in VITE_MAP_DEPS.finditer(text):
        for asset in re.findall(r"""["']([^"']+\.(?:js|mjs|css))["']""", match.group("body")):
            assets.add(asset.lstrip("./"))

    assets.update(_webpack_assets(text))

    urls: list[str] = []
    seen: set[str] = set()
    for path in public_paths or [""]:
        for asset in assets:
            url = _join(base_url, path, asset)
            if url and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls, public_paths


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def redact(value: str) -> str:
    """Keep enough to recognise a secret, not enough to use one."""
    if len(value) <= 8:
        return value[:2] + "…"
    return f"{value[:4]}…{value[-2:]} ({len(value)} chars)"


def _clean_path(value: str) -> str:
    value = value.strip()
    if not value or any(char in value for char in " \t\n\"'`"):
        return ""
    if value.startswith("//"):
        return "https:" + value
    return value


def _is_absolute(value: str) -> bool:
    return value.startswith(("http://", "https://"))


def _query_params(value: str) -> list[str]:
    from urllib.parse import parse_qsl

    query = urlparse(value).query
    return [name for name, _ in parse_qsl(query)]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _webpack_assets(text: str) -> set[str]:
    """Reconstruct chunk paths from a webpack chunk-name runtime."""
    assets: set[str] = set()
    for match in WEBPACK_CHUNK_FN.finditer(text):
        body = match.group("body")
        literals = [item for item in STRING_LITERAL.findall(body) if item]
        if len(literals) < 2:
            continue
        prefix, suffix = literals[0], literals[-1]
        if not suffix.startswith("."):
            continue
        for entry in MAP_ENTRY.finditer(body):
            for part in (entry.group("value"), entry.group("key")):
                if not part:
                    continue
                assets.add(f"{prefix}{part}{suffix}")
    return {asset.lstrip("./") for asset in assets if asset}


def _join(base_url: str, public_path: str, asset: str) -> str:
    """Resolve one candidate chunk path.

    `publicPath` and the chunk filename frequently overlap: a bundle can declare
    `publicPath = "/static/"` while its chunk template already emits
    `static/chunks/x.js`. Concatenating blindly produces
    `/static/static/chunks/x.js`, which is a guaranteed 404 and wasted requests —
    so a filename that already carries the public directory is not prefixed again.
    """
    if not base_url:
        return ""
    base = base_url if base_url.endswith("/") else base_url + "/"
    asset_path = asset.lstrip("./")
    public = public_path.strip("/")

    if public and not asset_path.startswith(public + "/"):
        asset_path = f"{public}/{asset_path}"

    joined = urljoin(base, asset_path)
    parsed = urlparse(joined)
    if parsed.scheme not in ("http", "https"):
        return ""
    return joined
