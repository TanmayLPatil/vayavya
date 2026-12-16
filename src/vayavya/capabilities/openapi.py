"""OpenAPI ingestion: turn a published spec into coverage endpoints.

Many modern APIs advertise themselves through ``/openapi.json`` (or a Swagger
spec). Reading it is not cheating: it is discovery that a real tester does first,
and it gives shape (path, method, parameters) that a black-box crawler would
otherwise have to guess.

Only paths, methods and parameter names are taken from the spec. ``servers`` is
ignored when an explicit base URL is supplied, because a lab's spec often points
at a production host while the test target is a local copy.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

from ..coverage.ledger import Ledger

HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def parse_spec(text: str) -> dict[str, Any]:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = yaml.safe_load(text) or {}
    return data if isinstance(data, dict) else {}


def _origin(url: str) -> str:
    parsed = urlparse(url)
    return f"{parsed.scheme}://{parsed.netloc}"


def _parameters(shared: Any, operation: Any) -> list[str]:
    names: list[str] = []
    for entry in [*(shared or []), *(operation or [])]:
        if not isinstance(entry, dict):
            continue
        if entry.get("in") in ("path", "query") and entry.get("name"):
            name = str(entry["name"])
            if name not in names:
                names.append(name)
    return names


def ingest_spec(
    ledger: Ledger,
    spec_text: str,
    *,
    base_url: str,
    source: str = "openapi",
) -> list[dict[str, Any]]:
    """Register every path/method from a spec. Returns what was added."""
    spec = parse_spec(spec_text)
    base = base_url.rstrip("/")
    added: list[dict[str, Any]] = []
    for path, item in (spec.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method, operation in item.items():
            if method.lower() not in HTTP_METHODS or not isinstance(operation, dict):
                continue
            params = _parameters(shared, operation.get("parameters"))
            url = f"{base}{path if path.startswith('/') else '/' + path}"
            endpoint_id = ledger.add_endpoint(
                method=method.upper(),
                url=url,
                source=source,
                params=params,
            )
            added.append(
                {
                    "endpoint_id": endpoint_id,
                    "method": method.upper(),
                    "path": path,
                    "params": params,
                }
            )
    return added


def ingest_file(
    ledger: Ledger, spec_path: str | Path, *, base_url: str
) -> list[dict[str, Any]]:
    text = Path(spec_path).read_text(encoding="utf-8")
    return ingest_spec(ledger, text, base_url=base_url, source=f"openapi-file:{Path(spec_path).name}")


async def ingest_url(
    probe: Any, ledger: Ledger, spec_url: str, *, base_url: str = ""
) -> list[dict[str, Any]]:
    response = await probe.request(spec_url, note="openapi-spec")
    if not response.ok:
        return []
    return ingest_spec(
        ledger,
        response.text,
        base_url=base_url or _origin(spec_url),
        source="openapi-url",
    )
