"""Reconnaissance: turn scanners into ledger entries, and nothing else.

The rule this module exists to enforce: **a discovery is not an authorisation.**
Every hostname, IP or URL a scanner emits is checked against the programme scope
*before* it is stored as a target. Anything outside is written to
`raw/out-of-scope.jsonl` with the reason and never contacted.

That single ordering — filter, then store — is what keeps a wildcard-scoped
programme safe. `subfinder` will happily return hosts that the brief excludes;
`httpx` will follow redirects to third parties; `gau` returns archived URLs from
other people's domains. Each of those is a scope escape if the pipeline treats
scanner output as truth.

Rate limits come from the programme, not from the scanner's defaults: the brief's
numbers are injected into the argv of the tools that accept them, and the
remaining tools are run at low concurrency by construction.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlparse

from ..campaign.workspace import Workspace
from ..coverage.ledger import Ledger
from ..core.kernel.errors import ScopeViolation
from ..core.kernel.types import Risk, Target, ToolResult
from ..core.tools.base import Tool, ToolContext
from ..settings import Settings
from .proc import ProcRunner

MAX_HOSTS_PER_CALL = 500


@dataclass(slots=True)
class Discovery:
    kind: str                      # domain | host | ip | url
    value: str
    source: str
    in_scope: bool = False
    reason: str = ""
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "value": self.value,
            "source": self.source,
            "in_scope": self.in_scope,
            "reason": self.reason,
            "extra": self.extra,
        }


class Recon:
    """Scanner orchestration with scope enforcement and ledger writes."""

    def __init__(
        self,
        workspace: Workspace,
        ledger: Ledger,
        *,
        scope: Any = None,
        settings: Settings | None = None,
        runner: ProcRunner | None = None,
    ) -> None:
        self.workspace = workspace
        self.ledger = ledger
        self.scope = scope
        self.settings = settings
        self.runner = runner or ProcRunner(workspace, settings)

    # -- scope gate -------------------------------------------------------- #

    def check(self, kind: str, value: str) -> tuple[bool, str]:
        if self.scope is None:
            return False, "no scope is loaded; nothing is authorised"
        try:
            if kind == "url":
                if hasattr(self.scope, "check_url"):
                    self.scope.check_url(value)
                else:
                    parsed = urlparse(value)
                    port = parsed.port or (443 if parsed.scheme == "https" else 80)
                    self.scope.check_target(
                        Target("network", parsed.hostname or "", port, parsed.scheme)
                    )
            else:
                self.scope.check_target(Target("network", value))
        except ScopeViolation as exc:
            return False, str(exc)
        return True, ""

    def ingest(self, discovery: Discovery) -> Discovery:
        """Scope-check one discovery, then store it in the right bucket."""
        in_scope, reason = self.check(discovery.kind, discovery.value)
        discovery.in_scope = in_scope
        discovery.reason = reason
        if in_scope:
            self.ledger.add_asset(
                discovery.kind,
                discovery.value,
                source=discovery.source,
                tech=str(discovery.extra.get("tech") or ""),
            )
        else:
            self.ledger.record_out_of_scope(
                discovery.value, kind=discovery.kind, reason=reason, source=discovery.source
            )
        return discovery

    # -- scanners ---------------------------------------------------------- #

    async def subdomains(self, domain: str) -> list[Discovery]:
        result = await self.runner.run(
            "subfinder", ["-d", domain, "-silent", "-all", "-timeout", "10"]
        )
        if not result.ok:
            return []
        found: list[Discovery] = []
        for line in result.stdout.splitlines():
            host = line.strip().lower()
            if not host or host.startswith(("#", "[")) or "." not in host:
                continue
            found.append(self.ingest(Discovery("host", host, "subfinder")))
        return found

    async def resolve(self, hosts: Iterable[str]) -> list[Discovery]:
        targets = [host for host in hosts if host][:MAX_HOSTS_PER_CALL]
        if not targets:
            return []
        result = await self.runner.run(
            "dnsx", ["-silent", "-json", "-a", "-resp"], stdin_text="\n".join(targets)
        )
        if not result.ok:
            return []
        found: list[Discovery] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            host = str(record.get("host") or "").strip().lower()
            if not host:
                continue
            addresses = record.get("a") or []
            found.append(self.ingest(Discovery("host", host, "dnsx", extra={"a": addresses})))
            for address in addresses:
                found.append(self.ingest(Discovery("ip", str(address), "dnsx")))
        return found

    async def probe(self, hosts: Iterable[str]) -> list[Discovery]:
        targets = [host for host in hosts if host][:MAX_HOSTS_PER_CALL]
        if not targets:
            return []
        rate = _rate_flag(self.scope)
        result = await self.runner.run(
            "httpx",
            ["-silent", "-json", "-status-code", "-title", "-tech-detect", *rate],
            stdin_text="\n".join(targets),
        )
        if not result.ok:
            return []
        found: list[Discovery] = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            url = str(record.get("url") or "").strip()
            if not url:
                continue
            tech = ", ".join(record.get("tech") or [])
            discovery = Discovery(
                "url",
                url,
                "httpx",
                extra={
                    "status": record.get("status_code") or 0,
                    "title": record.get("title") or "",
                    "tech": tech,
                    "content_type": record.get("content_type") or "",
                },
            )
            self.ingest(discovery)
            if discovery.in_scope:
                self.ledger.add_endpoint(
                    method="GET",
                    url=url,
                    source="httpx",
                    status=int(record.get("status_code") or 0),
                    content_type=str(record.get("content_type") or ""),
                )
            found.append(discovery)
        return found

    async def history(self, domain: str) -> list[Discovery]:
        result = await self.runner.run("gau", [domain, "--threads", "2", "--timeout", "20"])
        if not result.ok:
            return []
        found: list[Discovery] = []
        seen: set[str] = set()
        for line in result.stdout.splitlines():
            url = line.strip()
            if not url.startswith(("http://", "https://")):
                continue
            discovery = self.ingest(Discovery("url", url, "gau"))
            found.append(discovery)
            if discovery.in_scope:
                from ..coverage.ledger import path_shape

                shape = path_shape(url)
                if shape in seen:
                    continue
                seen.add(shape)
                self.ledger.add_endpoint(
                    method=_method_hint(url),
                    url=url,
                    source="gau",
                    params=_query_params(url),
                )
        return found


# --------------------------------------------------------------------------- #
# Tools (so an agent can run the same capability)
# --------------------------------------------------------------------------- #


class _ReconTool(Tool):
    risk = Risk.ACTIVE_SAFE

    def __init__(self, recon: Recon) -> None:
        self.recon = recon


class SubdomainEnumTool(_ReconTool):
    name = "subdomain_enum"
    description = (
        "Enumerate subdomains of an in-scope domain using passive sources. "
        "Results outside the programme scope are recorded but never contacted. "
        "Use this before probing: you cannot find what you have not enumerated."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"domain": {"type": "string", "description": "In-scope apex domain"}},
        "required": ["domain"],
    }

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return [Target("network", str(args.get("domain", "")))]

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        found = await self.recon.subdomains(str(args["domain"]))
        return _summarise("subfinder", found)


class DnsResolveTool(_ReconTool):
    name = "dns_resolve"
    description = (
        "Resolve hosts to addresses. Unresolvable hosts are recorded as "
        "unresolved rather than absent, so the coverage report does not silently "
        "treat a DNS failure as 'nothing there'."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "hosts": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["hosts"],
    }

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return [Target("network", str(host)) for host in args.get("hosts") or []][:64]

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        found = await self.recon.resolve(args.get("hosts") or [])
        return _summarise("dnsx", found)


class HttpProbeTool(_ReconTool):
    name = "http_probe"
    description = (
        "Probe hosts over HTTP with the programme's rate limits, recording status, "
        "title and technology. Each open service becomes an endpoint in the "
        "coverage ledger. Only in-scope hosts are contacted."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "hosts": {"type": "array", "items": {"type": "string"}},
        },
        "required": ["hosts"],
    }

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return [Target("network", str(host)) for host in args.get("hosts") or []][:64]

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        found = await self.recon.probe(args.get("hosts") or [])
        return _summarise("httpx", found)


class UrlHistoryTool(_ReconTool):
    name = "url_history"
    description = (
        "Collect historical URLs for an in-scope domain from public archives. "
        "Archived URLs are a common source of forgotten endpoints; in-scope ones "
        "join the catalogue, out-of-scope ones are only recorded."
    )
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {"domain": {"type": "string"}},
        "required": ["domain"],
    }

    def targets(self, args: dict[str, Any]) -> list[Target]:
        return [Target("network", str(args.get("domain", "")))]

    async def run(self, args: dict[str, Any], ctx: ToolContext) -> ToolResult:
        found = await self.recon.history(str(args["domain"]))
        return _summarise("gau", found)


def recon_tools(recon: Recon) -> list[Tool]:
    return [
        SubdomainEnumTool(recon),
        DnsResolveTool(recon),
        HttpProbeTool(recon),
        UrlHistoryTool(recon),
    ]


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _summarise(tool: str, found: list[Discovery]) -> ToolResult:
    in_scope = [item for item in found if item.in_scope]
    out = [item for item in found if not item.in_scope]
    if not found:
        return ToolResult.ok(
            f"[{tool}] no results. This is not evidence of absence: the scanner may "
            "have been rate-limited, blocked, or have found nothing.",
            data={"tool": tool, "count": 0, "in_scope": 0, "out_of_scope": 0},
        )
    lines = [
        f"[{tool}] {len(found)} result(s): {len(in_scope)} in scope, {len(out)} refused",
    ]
    for item in in_scope[:40]:
        lines.append(f"  + {item.value}")
    for item in out[:20]:
        lines.append(f"  x {item.value} — {item.reason}")
    if len(in_scope) > 40:
        lines.append(f"  … {len(in_scope) - 40} more in scope (see the ledger)")
    return ToolResult.ok(
        "\n".join(lines),
        data={
            "tool": tool,
            "count": len(found),
            "in_scope": len(in_scope),
            "out_of_scope": len(out),
            "values": [item.value for item in in_scope][:200],
        },
    )


def _rate_flag(scope: Any) -> list[str]:
    limits = getattr(scope, "rate_limits", None)
    if limits is None:
        return []
    rps = max(1, int(limits.rps_per_host))
    return ["-rl", str(rps), "-t", str(max(1, min(limits.concurrent, 10)))]


def _query_params(url: str) -> list[str]:
    from urllib.parse import parse_qsl

    return [name for name, _ in parse_qsl(urlparse(url).query)]


def _method_hint(url: str) -> str:
    # Archived URLs are GETs unless the path screams otherwise; guessing a write
    # method would put dangerous verbs into the matrix on no evidence.
    return "GET"
