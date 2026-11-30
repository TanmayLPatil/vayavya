"""HTTP surface: the same operations as the CLI, for a browser.

Rules this module follows, each for a reason:

* **No second implementation.** Every route calls the same library code the CLI
  calls. A console that re-implements scope checking or coverage accounting is a
  second place for the invariants to be wrong.
* **Nothing is authorised by a click alone.** Creating a campaign requires the
  attestation flag in the request body; the wizard can *preview* a parse without
  writing anything.
* **Long work is a job, not a request.** Recon, sweep and the agent run take
  minutes; they start a background task and the UI polls the job, so a slow scan
  never looks like a hung page.
* **Local by default.** The server binds 127.0.0.1 and can require a bearer token;
  an attack-surface tool should not be the easiest thing on the network to reach.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ..campaign.state import CampaignState, CampaignStore
from ..campaign.workspace import Workspace
from ..coverage.audit import Auditor
from ..coverage.ledger import Ledger
from ..core.system.store import FindingsStore
from ..program.files import load_program, program_from_brief, save_program, write_scope
from ..settings import Settings

WEB_DIR = Path(__file__).resolve().parent.parent.parent.parent / "web"


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #


class ParseRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=200_000)
    platform: str = ""
    handle: str = ""
    name: str = ""


class AttestRequest(BaseModel):
    """The operator's assertion. `authorised` must be explicitly true."""

    operator: str = Field(..., min_length=1)
    authorised: bool = False
    reference: str = ""


class CreateCampaignRequest(BaseModel):
    program: dict[str, Any]
    operator: str = Field(..., min_length=1)
    authorised: bool = False
    name: str = ""


class ActionRequest(BaseModel):
    backend: str = ""
    workers: int = 0


# --------------------------------------------------------------------------- #
# Job registry
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Job:
    id: str
    campaign_id: str
    kind: str
    status: str = "running"          # running | done | error
    started_at: float = field(default_factory=time.time)
    finished_at: float = 0.0
    result: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["elapsed_s"] = round((self.finished_at or time.time()) - self.started_at, 1)
        return payload


class JobRegistry:
    def __init__(self) -> None:
        self._jobs: dict[str, Job] = {}

    def start(self, campaign_id: str, kind: str) -> Job:
        job_id = f"job-{int(time.time() * 1000)}-{kind}"
        job = Job(id=job_id, campaign_id=campaign_id, kind=kind)
        self._jobs[job_id] = job
        return job

    def finish(self, job: Job, *, result: dict[str, Any] | None = None) -> None:
        job.status = "done"
        job.finished_at = time.time()
        job.result = result or {}

    def fail(self, job: Job, error: str) -> None:
        job.status = "error"
        job.finished_at = time.time()
        job.error = error

    def get(self, job_id: str) -> Job | None:
        return self._jobs.get(job_id)

    def for_campaign(self, campaign_id: str) -> list[Job]:
        return [job for job in self._jobs.values() if job.campaign_id == campaign_id]


# --------------------------------------------------------------------------- #
# App
# --------------------------------------------------------------------------- #


def create_app(settings: Settings | None = None, *, token: str = "") -> FastAPI:
    settings = settings or Settings.load()
    store = CampaignStore(settings.campaigns_dir)
    findings = FindingsStore(settings.findings_db)
    jobs = JobRegistry()

    app = FastAPI(title="Vayavya", version="0.1.0", docs_url="/api/docs")
    app.state.settings = settings
    app.state.store = store
    app.state.findings = findings
    app.state.jobs = jobs

    def require_token(authorization: str | None = Header(default=None)) -> None:
        if not token:
            return
        expected = f"Bearer {token}"
        if authorization != expected:
            raise HTTPException(status_code=401, detail="invalid or missing token")

    guard = [Depends(require_token)]

    # -- basics ------------------------------------------------------------ #

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "ok": True,
            "version": "0.1.0",
            "campaigns": len(store.list()),
            "campaigns_dir": str(settings.campaigns_dir),
            "backend": settings.backend,
            "workers": settings.max_workers,
        }

    @app.get("/api/campaigns", dependencies=guard)
    def list_campaigns() -> list[dict[str, Any]]:
        out = []
        for state in store.list():
            coverage: dict[str, Any] = {}
            try:
                workspace = store.workspace(state.id)
                if workspace.exists("state/ledger.db"):
                    coverage = Ledger(workspace, state.id).coverage()
            except Exception:  # noqa: BLE001 - a broken campaign must not break the list
                coverage = {"error": "ledger unreadable"}
            out.append({**state.summary(), "coverage": coverage})
        return out

    @app.get("/api/campaigns/{campaign_id}", dependencies=guard)
    def campaign_detail(campaign_id: str) -> dict[str, Any]:
        state = _load_state(store, campaign_id)
        workspace = store.workspace(campaign_id)
        ledger = _ledger(workspace, campaign_id)
        coverage = ledger.coverage() if ledger else {}
        deterministic = ledger.coverage(deterministic_only=True) if ledger else {}
        return {
            "state": state.to_dict(),
            "coverage": coverage,
            "deterministic_coverage": deterministic,
            "assets": len(ledger.assets()) if ledger else 0,
            "endpoints": len(ledger.endpoints()) if ledger else 0,
            "findings": len(findings.list_findings(campaign_id=campaign_id, limit=1000)),
            "jobs": [job.to_dict() for job in jobs.for_campaign(campaign_id)],
            "artifacts": [item.to_dict() for item in workspace.list_artifacts()][:100],
        }

    @app.get("/api/campaigns/{campaign_id}/matrix", dependencies=guard)
    def campaign_matrix(campaign_id: str, limit: int = 500) -> list[dict[str, Any]]:
        workspace = store.workspace(campaign_id)
        ledger = _ledger(workspace, campaign_id)
        if ledger is None:
            return []
        return [cell.to_dict() for cell in ledger.matrix()[:limit]]

    @app.get("/api/campaigns/{campaign_id}/findings", dependencies=guard)
    def campaign_findings(campaign_id: str) -> list[dict[str, Any]]:
        _load_state(store, campaign_id)
        return [
            finding.to_dict()
            for finding in findings.list_findings(campaign_id=campaign_id, limit=500)
        ]

    @app.get("/api/campaigns/{campaign_id}/audit", dependencies=guard)
    def campaign_audit(campaign_id: str) -> dict[str, Any]:
        state = _load_state(store, campaign_id)
        workspace = store.workspace(campaign_id)
        ledger = _ledger(workspace, campaign_id)
        if ledger is None:
            raise HTTPException(status_code=404, detail="campaign has no ledger yet")
        scope = None
        if workspace.exists("program.yaml"):
            scope = load_program(workspace.path("program.yaml")).to_scope()
        report = Auditor(
            workspace,
            ledger,
            scope=scope,
            findings=findings.list_findings(campaign_id=campaign_id, limit=5000),
        ).audit()
        return {"campaign_id": state.id, **report.to_dict()}

    # -- programme ingestion ------------------------------------------------ #

    @app.post("/api/program/parse", dependencies=guard)
    def parse_brief(request: ParseRequest) -> dict[str, Any]:
        """Preview a parse. Writes nothing: the operator confirms first."""
        program, parsed = program_from_brief(
            request.text,
            platform=request.platform,
            handle=request.handle,
            name=request.name,
        )
        return {"program": program.to_dict(), "parse": parsed.summary()}

    @app.post("/api/campaigns", dependencies=guard)
    async def create_campaign(request: CreateCampaignRequest) -> dict[str, Any]:
        if not request.authorised:
            raise HTTPException(
                status_code=400,
                detail=(
                    "attestation required: this creates an engagement and records "
                    "that a human is authorised to test the programme"
                ),
            )
        from ..program.models import Attestation, Program

        program = Program.from_dict(request.program)
        program.attestation = Attestation.create(request.operator)
        if not program.handle:
            raise HTTPException(status_code=400, detail="programme needs a handle")

        state, workspace = store.create(
            name=request.name or program.name or program.handle,
            program_file="",
            program_handle=program.handle,
            brief_sha256=program.brief_sha256,
            slug=program.slug,
            phases=_phase_order(),
        )
        saved = workspace.path("program.yaml")
        save_program(program, saved)
        write_scope(program, workspace.path("scope.yaml"))
        state.program_file = str(saved)
        store.save(state, workspace)
        return {"campaign": state.to_dict(), "workspace": str(workspace.root)}

    # -- actions ------------------------------------------------------------ #

    @app.post("/api/campaigns/{campaign_id}/recon", dependencies=guard)
    async def run_recon(campaign_id: str) -> dict[str, Any]:
        state = _load_state(store, campaign_id)
        workspace = store.workspace(campaign_id)
        program = _program(workspace, campaign_id)
        job = jobs.start(campaign_id, "recon")

        async def work() -> None:
            try:
                result = await _surface_phase(workspace, state, program)
                jobs.finish(job, result=result)
            except Exception as exc:  # noqa: BLE001
                jobs.fail(job, f"{type(exc).__name__}: {exc}")

        asyncio.create_task(work())
        return {"job": job.to_dict()}

    @app.post("/api/campaigns/{campaign_id}/sweep", dependencies=guard)
    async def run_sweep(campaign_id: str) -> dict[str, Any]:
        _load_state(store, campaign_id)
        job = jobs.start(campaign_id, "sweep")

        async def work() -> None:
            try:
                jobs.finish(job, result=await _sweep_phase(settings, store, campaign_id))
            except Exception as exc:  # noqa: BLE001
                jobs.fail(job, f"{type(exc).__name__}: {exc}")

        asyncio.create_task(work())
        return {"job": job.to_dict()}

    @app.post("/api/campaigns/{campaign_id}/run", dependencies=guard)
    async def run_campaign(campaign_id: str, request: ActionRequest) -> dict[str, Any]:
        _load_state(store, campaign_id)
        job = jobs.start(campaign_id, "agent-run")

        async def work() -> None:
            try:
                jobs.finish(job, result=await _agent_phase(settings, store, campaign_id, request))
            except Exception as exc:  # noqa: BLE001
                jobs.fail(job, f"{type(exc).__name__}: {exc}")

        asyncio.create_task(work())
        return {"job": job.to_dict()}

    @app.get("/api/jobs/{job_id}", dependencies=guard)
    def job_status(job_id: str) -> dict[str, Any]:
        job = jobs.get(job_id)
        if job is None:
            raise HTTPException(status_code=404, detail="unknown job")
        return job.to_dict()

    @app.get("/api/tools", dependencies=guard)
    def tools_and_backends() -> dict[str, Any]:
        """What this build can do, and which runtime would run it."""
        from ..backends.registry import build_all
        from ..capabilities.registry import build_registry

        probe = Workspace(settings.campaigns_dir / ".probe", create=False)
        registry = build_registry(probe)
        backends = build_all(settings, probe)
        return {
            "tools": [
                {"name": tool.name, "risk": tool.risk.value, "description": tool.description}
                for tool in registry
            ],
            "backends": [backend.describe() for _, backend in sorted(backends.items())],
        }

    # -- static UI ---------------------------------------------------------- #

    if WEB_DIR.exists():
        app.mount("/ui", StaticFiles(directory=str(WEB_DIR), html=True), name="ui")

        @app.get("/")
        def index() -> Any:
            return FileResponse(WEB_DIR / "index.html")

    @app.exception_handler(Exception)
    async def unhandled(request: Any, exc: Exception) -> JSONResponse:  # pragma: no cover
        return JSONResponse(status_code=500, content={"detail": f"{type(exc).__name__}: {exc}"})

    return app


# --------------------------------------------------------------------------- #
# Shared operations (the CLI's library calls, not copies of its logic)
# --------------------------------------------------------------------------- #


def _load_state(store: CampaignStore, campaign_id: str) -> CampaignState:
    try:
        return store.load(campaign_id)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=404, detail=str(exc)) from exc


def _workspace(store: CampaignStore, campaign_id: str) -> Workspace:
    return store.workspace(campaign_id)


def _program(workspace: Workspace, campaign_id: str):
    if not workspace.exists("program.yaml"):
        raise HTTPException(status_code=400, detail=f"{campaign_id} has no frozen programme")
    return load_program(workspace.path("program.yaml"))


def _ledger(workspace: Workspace, campaign_id: str) -> Ledger | None:
    if not workspace.exists("state/ledger.db"):
        return None
    return Ledger(workspace, campaign_id)


def _phase_order() -> list[str]:
    return [
        "P0-scope", "P1-recon", "P2-probe", "P3-catalogue", "P4-threat-model",
        "P5-sweep", "P6-review", "P7-validate", "P8-triage", "P9-audit",
    ]


async def _surface_phase(workspace: Workspace, state: CampaignState, program) -> dict[str, Any]:
    """Recon, reusing the CLI's capability rather than re-implementing it."""
    from ..capabilities.recon import Recon

    scope = program.to_scope()
    scope.check_attestation()
    ledger = Ledger(workspace, state.id)
    recon = Recon(workspace, ledger, scope=scope)
    hosts: list[str] = []
    for apex in [name for name in scope.domains if not name.startswith("*")]:
        found = await recon.subdomains(apex)
        hosts.extend(item.value for item in found if item.in_scope)
        await recon.history(apex)
    await recon.resolve(hosts)
    await recon.probe(hosts)
    ledger.write_matrix()
    return {"hosts": len(hosts), "coverage": ledger.coverage()}


async def _sweep_phase(
    settings: Settings, store: CampaignStore, campaign_id: str
) -> dict[str, Any]:
    from ..coverage.sweep import Sweep

    workspace = store.workspace(campaign_id)
    program = _program(workspace, campaign_id)
    scope = program.to_scope()
    scope.check_attestation()
    ledger = Ledger(workspace, campaign_id)
    sweep = Sweep(
        workspace,
        ledger,
        scope,
        store=FindingsStore(settings.findings_db),
        campaign_id=campaign_id,
        campaign_name=program.name,
    )
    report = await sweep.run()
    return report.to_dict()


async def _agent_phase(
    settings: Settings, store: CampaignStore, campaign_id: str, request: ActionRequest
) -> dict[str, Any]:
    from ..campaign.runner import CampaignRunner

    state = store.load(campaign_id)
    workspace = store.workspace(campaign_id)
    program = _program(workspace, campaign_id)
    runner = CampaignRunner(
        settings,
        store,
        state,
        workspace,
        scope=program.to_scope(),
        program_name=program.name,
        backend_name=request.backend,
        findings=FindingsStore(settings.findings_db),
        max_workers=request.workers or None,
    )
    report = await runner.run()
    return report.to_dict()
