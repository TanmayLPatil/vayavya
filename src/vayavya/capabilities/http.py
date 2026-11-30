"""Scope-checked HTTP probing with evidence capture.

This is the only way Vayavya sends an HTTP request during a deterministic sweep.
Three guarantees, each of which has to hold for the resulting report to be worth
anything:

* **Scope before send.** The URL is authorised immediately before the request, not
  once at the start of the phase, so a redirect or a rewritten path cannot slip
  through on an earlier approval.
* **Rate before send.** Every request waits on the programme's limiter.
* **Evidence after send.** Request line, status, selected headers, a body prefix
  and a hash are appended to the workspace, so a finding can cite something a
  reader can open.

Redirects are followed manually for the same reason the vendored network tool
does it: an authorised URL can redirect to an unauthorised host, and following it
automatically would be a scope escape performed by the HTTP library.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

import httpx

from ..campaign.workspace import Workspace
from ..core.kernel.errors import ScopeViolation
from .ratelimit import RateLimiter, RateLimitExhausted

MAX_BODY = 256 * 1024
DEFAULT_TIMEOUT = 20.0
MAX_REDIRECTS = 5


@dataclass(slots=True)
class ProbeResponse:
    url: str
    status: int
    headers: dict[str, str]
    text: str
    method: str = "GET"
    request_headers: dict[str, str] = field(default_factory=dict)
    redirects: list[str] = field(default_factory=list)
    error: str = ""
    body_hash: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and self.status > 0

    def header(self, name: str) -> str:
        target = name.lower()
        for key, value in self.headers.items():
            if key.lower() == target:
                return value
        return ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.url,
            "method": self.method,
            "status": self.status,
            "headers": self.headers,
            "redirects": self.redirects,
            "body_hash": self.body_hash,
            "error": self.error,
        }


class Probe:
    """Rate-limited, scope-checked HTTP client."""

    def __init__(
        self,
        workspace: Workspace,
        *,
        scope: Any = None,
        limiter: RateLimiter | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        verify_tls: bool = False,
    ) -> None:
        self.workspace = workspace
        self.scope = scope
        self.limiter = limiter or RateLimiter()
        self.timeout = timeout
        # Certificate verification is off by default *for scanning*: expired and
        # self-signed certificates are themselves findings, and refusing to talk to
        # such hosts would hide the very endpoints worth testing. Set it on when
        # the programme's rules require it or when replaying a validated request.
        self.verify_tls = verify_tls
        self._client: httpx.AsyncClient | None = None

    async def __aenter__(self) -> Probe:
        self._client = httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=False,
            verify=self.verify_tls,  # noqa: S501 - see the constructor note
        )
        return self

    async def __aexit__(self, *exc: Any) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    async def request(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        follow: bool = False,
        note: str = "",
    ) -> ProbeResponse:
        from urllib.parse import urlparse

        if self._client is None:
            raise RuntimeError("Probe must be used as an async context manager")

        hops: list[str] = []
        current = url
        sent_headers = dict(headers or {})

        for _ in range(MAX_REDIRECTS + 1):
            parsed = urlparse(current)
            if parsed.scheme not in ("http", "https"):
                return ProbeResponse(current, 0, {}, "", method, sent_headers,
                                     error=f"unsupported scheme {parsed.scheme!r}")

            try:
                self._authorise(current)
            except ScopeViolation as exc:
                return ProbeResponse(current, 0, {}, "", method, sent_headers,
                                     error=f"scope: {exc}")
            except RateLimitExhausted as exc:
                return ProbeResponse(current, 0, {}, "", method, sent_headers,
                                     error=str(exc))

            host = parsed.hostname or ""
            try:
                await self.limiter.wait(host)
            except RateLimitExhausted as exc:
                return ProbeResponse(current, 0, {}, "", method, sent_headers,
                                     error=str(exc))

            async with self.limiter.slot():
                try:
                    response = await self._client.request(
                        method, current, headers=sent_headers
                    )
                except httpx.HTTPError as exc:
                    result = ProbeResponse(
                        current, 0, {}, "", method, sent_headers, hops,
                        error=f"request failed: {exc}",
                    )
                    self._record(result, note)
                    return result

            hops.append(current)
            raw = response.content[:MAX_BODY]
            text = raw.decode(response.encoding or "utf-8", errors="replace")
            result = ProbeResponse(
                url=current,
                status=response.status_code,
                headers={key: value for key, value in response.headers.items()},
                text=text,
                method=method,
                request_headers=sent_headers,
                redirects=list(hops),
                body_hash=hashlib.sha256(raw).hexdigest(),
            )

            if not (follow and response.is_redirect and response.next_request):
                self._record(result, note)
                return result

            current = str(response.next_request.url)

        result = ProbeResponse(
            current, 0, {}, "", method, sent_headers, hops,
            error=f"too many redirects (>{MAX_REDIRECTS})",
        )
        self._record(result, note)
        return result

    # -- internals --------------------------------------------------------- #

    def _authorise(self, url: str) -> None:
        if self.scope is None:
            raise ScopeViolation("no scope is loaded", rule="no_scope")
        if hasattr(self.scope, "check_url"):
            self.scope.check_url(url)
            return
        from urllib.parse import urlparse

        from ..core.kernel.types import Target

        parsed = urlparse(url)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self.scope.check_target(Target("network", parsed.hostname or "", port, parsed.scheme))

    def _record(self, response: ProbeResponse, note: str) -> None:
        """Append the exchange to the workspace, capped and hashed."""
        try:
            self.workspace.append_jsonl(
                "raw/http.jsonl",
                {
                    "url": response.url,
                    "method": response.method,
                    "status": response.status,
                    "headers": _interesting_headers(response.headers),
                    "request_headers": response.request_headers,
                    "redirects": response.redirects,
                    "body_hash": response.body_hash,
                    "body_prefix": response.text[:400],
                    "error": response.error,
                    "note": note,
                },
            )
        except Exception:  # noqa: BLE001 - evidence logging must not break a check
            pass


def _interesting_headers(headers: dict[str, str]) -> dict[str, str]:
    """Keep the headers a finding might cite, not the whole set."""
    keep = (
        "server",
        "content-type",
        "content-length",
        "location",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "set-cookie",
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "x-powered-by",
        "via",
        "x-cache",
    )
    lowered = {key.lower(): value for key, value in headers.items()}
    return {name: lowered[name] for name in keep if name in lowered}


def summarise(response: ProbeResponse) -> str:
    """One-line, JSON-safe summary used in evidence and finding descriptions."""
    return json.dumps(
        {
            "url": response.url,
            "status": response.status,
            "headers": _interesting_headers(response.headers),
        },
        sort_keys=True,
    )
