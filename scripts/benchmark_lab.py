"""Benchmark Vayavya against a local graded lab and the proven VAmPI lab.

The graded lab has a ground truth file, so precision and recall are meaningful.
VAmPI is the real-world sanity check: a well-known OWASP API Top 10 lab with a
published spec, SQL injection and broken object-level authorisation.

Usage:
    python scripts/benchmark_lab.py graded
    python scripts/benchmark_lab.py vampi
"""

from __future__ import annotations

import argparse
import asyncio
import json
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

import httpx

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "src"))

from vayavya.capabilities.http import Probe  # noqa: E402
from vayavya.capabilities.identity import IdentityLedger, capture_identity, prove_idor  # noqa: E402
from vayavya.capabilities.openapi import ingest_file, ingest_url  # noqa: E402
from vayavya.capabilities.ratelimit import RateLimiter  # noqa: E402
from vayavya.capabilities.session import Account, HttpSession  # noqa: E402
from vayavya.campaign.state import CampaignStore  # noqa: E402
from vayavya.coverage.ledger import Ledger  # noqa: E402
from vayavya.coverage.sweep import Sweep  # noqa: E402
from vayavya.core.system.store import FindingsStore  # noqa: E402
from vayavya.program.files import save_program, write_scope  # noqa: E402
from vayavya.program.models import Attestation, Program, RateLimits  # noqa: E402


def _program(host: str, handle: str) -> Program:
    return Program(
        platform="custom",
        handle=handle,
        name=handle,
        brief_sha256="0" * 64,
        automation="restricted",
        rate_limits=RateLimits(rps_per_host=300, concurrent=10, source="benchmark"),
        attestation=Attestation.create("benchmark", days=1),
        scope={"hosts": [host]},
    )


def _wait_for(url: str, timeout: float = 30.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            response = httpx.get(url, timeout=2)
            if response.status_code < 500:
                return
        except httpx.HTTPError:
            pass
        time.sleep(0.3)
    raise RuntimeError(f"server did not become ready: {url}")


async def _run_campaign(
    *,
    handle: str,
    base_url: str,
    spec_url: str = "",
    spec_file: str = "",
    path_samples: dict[str, str] | None = None,
) -> dict:
    root = REPO / ".tmp" / "benchmarks" / f"{handle}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    store = CampaignStore(root)
    state, workspace = store.create(name=handle, slug=handle, phases=["P5-sweep"])
    host = urlparse(base_url).hostname or "127.0.0.1"
    program = _program(host, handle)
    save_program(program, workspace.path("program.yaml"))
    write_scope(program, workspace.path("scope.yaml"))
    scope = program.to_scope()
    scope.check_attestation()
    ledger = Ledger(workspace, state.id)

    limiter = RateLimiter(rps_per_host=300, concurrent=10)
    if spec_url:
        async with Probe(workspace, scope=scope, limiter=limiter) as probe:
            added = await ingest_url(probe, ledger, spec_url, base_url=base_url)
    else:
        added = ingest_file(ledger, spec_file, base_url=base_url)
    ledger.write_matrix()

    findings_store = FindingsStore(root / "findings.db")
    started = time.monotonic()
    sweep = Sweep(
        workspace,
        ledger,
        scope,
        store=findings_store,
        campaign_id=state.id,
        campaign_name=handle,
        limiter=RateLimiter(rps_per_host=300, concurrent=10),
        path_samples=path_samples,
    )
    report = await sweep.run()
    elapsed = time.monotonic() - started
    ledger.write_matrix()
    findings = findings_store.list_findings(campaign_id=state.id, limit=1000)
    return {
        "campaign_id": state.id,
        "workspace": str(workspace.root),
        "endpoints_imported": len(added),
        "report": report.to_dict(),
        "elapsed_s": round(elapsed, 2),
        "findings": [
            {
                "id": finding.id,
                "title": finding.title,
                "severity": finding.severity.value,
                "class": (finding.tags[0] if finding.tags else ""),
                "target": finding.target,
                "description": finding.description[:200],
            }
            for finding in findings
        ],
    }


def _stats(result: dict, ground_truth: list[dict]) -> dict:
    found = result["findings"]
    expected = list(ground_truth)
    matched: list[str] = []
    false_positives: list[dict] = []
    severity_matches = 0
    unmatched_expected = list(expected)

    for finding in found:
        path = urlparse(finding["target"]).path.rstrip("/") or "/"
        match = next(
            (
                item
                for item in unmatched_expected
                if item["class"] == finding["class"] and item["path"] == path
            ),
            None,
        )
        if match is None:
            false_positives.append(finding)
        else:
            unmatched_expected.remove(match)
            matched.append(match["id"])
            if match.get("severity") == finding["severity"]:
                severity_matches += 1
    true_positives = len(matched)
    precision = true_positives / len(found) if found else 0.0
    recall = true_positives / len(expected) if expected else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "expected": len(expected),
        "detected": true_positives,
        "missed": [item["id"] for item in unmatched_expected],
        "false_positives": len(false_positives),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "severity_matches": severity_matches,
        "true_positive_ids": matched,
    }


def run_graded(port: int = 8765) -> dict:
    base = f"http://127.0.0.1:{port}"
    server = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "labs.graded.app:app", "--host", "127.0.0.1",
         "--port", str(port), "--log-level", "warning"],
        cwd=str(REPO), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        _wait_for(f"{base}/health")
        result = asyncio.run(
            _run_campaign(
                handle="graded",
                base_url=base,
                spec_url=f"{base}/openapi.json",
            )
        )
        truth = json.loads((REPO / "labs" / "graded" / "ground_truth.json").read_text(encoding="utf-8"))
        result["stats"] = _stats(result, truth["expected"])
        result["target"] = base
        return result
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def _vampi_login(client: httpx.Client, base: str, username: str, password: str) -> str:
    client.post(
        f"{base}/users/v1/register",
        json={"username": username, "password": password, "email": f"{username}@lab.test"},
        timeout=5,
    )
    response = client.post(
        f"{base}/users/v1/login",
        json={"username": username, "password": password},
        timeout=5,
    )
    token = response.json().get("auth_token")
    if not token:
        raise RuntimeError(f"could not log in as {username}: {response.text[:200]}")
    return str(token)


async def _vampi_bola(base: str) -> dict:
    host = urlparse(base).hostname or "127.0.0.1"
    program = _program(host, "vampi-bola")
    scope = program.to_scope()
    scope.check_attestation()
    root = REPO / ".tmp" / "benchmarks" / f"vampi-bola-{int(time.time())}"
    store = CampaignStore(root)
    state, workspace = store.create(name="vampi-bola", slug="vampi", phases=["P5-sweep"])
    identities = IdentityLedger(workspace, state.id)

    with httpx.Client(timeout=10) as client:
        suffix = uuid.uuid4().hex[:6]
        user_a = f"bench_a_{suffix}"
        user_b = f"bench_b_{suffix}"
        token_a = _vampi_login(client, base, user_a, "pass-a")
        token_b = _vampi_login(client, base, user_b, "pass-b")
        title = f"vayavya-book-{suffix}"
        create = client.post(
            f"{base}/books/v1",
            headers={"authorization": f"Bearer {token_a}"},
            json={"book_title": title, "secret": "vayavya-benchmark-secret"},
            timeout=5,
        )
        if create.status_code != 200:
            return {"error": f"could not create book: {create.status_code} {create.text[:200]}"}

    sessions: dict[str, HttpSession] = {}
    for label, token in (("a", token_a), ("b", token_b)):
        session = HttpSession(Account(label=label, kind="bearer", bearer=token), scope=scope,
                              limiter=RateLimiter(rps_per_host=300, concurrent=4))
        await session.__aenter__()
        identities.record(await capture_identity(session, f"{base}/me"))
        sessions[label] = session
    try:
        verdicts = await prove_idor(
            sessions,
            identities,
            candidates=[{"owner": "a", "other": "b", "url": f"{base}/books/v1/{title}"}],
        )
    finally:
        for session in sessions.values():
            await session.__aexit__()
    return {
        "target": base,
        "title": title,
        "verdicts": verdicts,
        "identities": [identity.to_dict() for identity in identities.all()],
    }


def run_vampi(base: str = "http://127.0.0.1:5055") -> dict:
    _wait_for(f"{base}/")
    httpx.get(f"{base}/createdb", timeout=5)
    result = asyncio.run(
        _run_campaign(
            handle="vampi",
            base_url=base,
            spec_url=f"{base}/openapi.json",
            path_samples={"username": "name1"},
        )
    )
    result["target"] = base
    result["bola"] = asyncio.run(_vampi_bola(base))
    return result


def _print_summary(result: dict) -> None:
    print(json.dumps(result, indent=2, default=str)[:12000])


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("target", choices=["graded", "vampi"])
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--base-url", default="http://127.0.0.1:5055")
    parser.add_argument("--save", default="")
    args = parser.parse_args()
    result = run_graded(args.port) if args.target == "graded" else run_vampi(args.base_url)
    if args.save:
        Path(args.save).parent.mkdir(parents=True, exist_ok=True)
        Path(args.save).write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")
    _print_summary(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
