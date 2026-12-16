"""The `vayavya` command line.

Design rule: the CLI is the product's API. Every capability is reachable here and
produces machine-readable output on request, because that is what makes the same
system usable from a terminal, from a harness skill, from a script, and from the
web console. The web UI is a client of these commands' equivalent library calls,
not a second implementation.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Optional

import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .backends.base import BackendError, PhaseOutcome, PhaseRequest, ProviderBlocked
from .backends.mcp_server import McpServer, build_runtime
from .backends.registry import build_all, select
from .campaign.workspace import Workspace
from .capabilities import binaries as binaries_mod
from .capabilities.registry import build_registry
from .core.security.scope import Scope, local_only_scope
from .program.files import load_program, program_from_brief, save_program, write_scope
from .program.models import Attestation
from .settings import CONFIG_NAME, Settings

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Vayavya — harness-agnostic, LLM-agnostic bug bounty engine.",
)
scope_app = typer.Typer(no_args_is_help=True, help="Inspect the authorisation boundary.")
program_app = typer.Typer(no_args_is_help=True, help="Programme briefs, scope and attestation.")
campaign_app = typer.Typer(no_args_is_help=True, help="Campaign state on disk.")
recon_app = typer.Typer(no_args_is_help=True, help="Deterministic reconnaissance.")
ledger_app = typer.Typer(no_args_is_help=True, help="The coverage ledger.")
sweep_app = typer.Typer(no_args_is_help=True, help="Deterministic check sweep.")
audit_app = typer.Typer(no_args_is_help=True, help="Verify claims against artifacts.")
workspace_app = typer.Typer(no_args_is_help=True, help="Inspect or create a campaign workspace.")
phase_app = typer.Typer(no_args_is_help=True, help="Run one phase through a backend.")
skills_app = typer.Typer(no_args_is_help=True, help="Portable skill packs.")
mcp_app = typer.Typer(no_args_is_help=True, help="MCP server for external harnesses.")

app.add_typer(scope_app, name="scope")
app.add_typer(program_app, name="program")
app.add_typer(campaign_app, name="campaign")
app.add_typer(recon_app, name="recon")
app.add_typer(ledger_app, name="ledger")
app.add_typer(sweep_app, name="sweep")
app.add_typer(audit_app, name="audit")
app.add_typer(workspace_app, name="workspace")
app.add_typer(phase_app, name="phase")
app.add_typer(skills_app, name="skills")
app.add_typer(mcp_app, name="mcp")

#: The campaign's phase order. Kept here as data so `campaign new` seeds the same
#: sequence the runner will later walk; a mismatch between the two would be a
#: source of "phase not found" at the worst possible moment.
PHASE_ORDER = [
    "P0-scope",
    "P1-recon",
    "P2-probe",
    "P3-catalogue",
    "P4-threat-model",
    "P5-sweep",
    "P6-review",
    "P7-validate",
    "P8-triage",
    "P9-audit",
]

console = Console()
error_console = Console(stderr=True)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _settings(config: Optional[Path]) -> Settings:
    try:
        return Settings.load(config)
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]configuration error:[/red] {exc}")
        raise typer.Exit(1) from None


def _load_scope(path: Optional[Path], engagement: str = "local-sandbox") -> Scope:
    if path is None:
        scope = local_only_scope()
        scope.engagement = engagement
        return scope
    if not path.exists():
        error_console.print(f"[red]scope file not found:[/red] {path}")
        raise typer.Exit(1)
    try:
        return Scope.from_yaml(path)
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]cannot load scope:[/red] {exc}")
        raise typer.Exit(1) from None


def _workspace(path: Optional[Path], *, create: bool = True) -> Workspace:
    root = path or Path.cwd()
    return Workspace(root, create=create)


def _print_json(value: Any) -> None:
    console.print_json(json.dumps(value, indent=2, default=str))


def _now_iso() -> str:
    import time

    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# --------------------------------------------------------------------------- #
# Commands: basics
# --------------------------------------------------------------------------- #


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"vayavya {__version__}")


@app.command()
def init(directory: Path = typer.Argument(Path("."), help="Where to write config")) -> None:
    """Write a starter vayavya.yaml and scope.yaml."""
    directory = directory.resolve()
    directory.mkdir(parents=True, exist_ok=True)

    config_path = directory / CONFIG_NAME
    if config_path.exists():
        console.print(f"[yellow]exists[/yellow] {config_path}")
    else:
        config_path.write_text(CONFIG_TEMPLATE, encoding="utf-8")
        console.print(f"[green]wrote[/green] {config_path}")

    scope_path = directory / "scope.yaml"
    if scope_path.exists():
        console.print(f"[yellow]exists[/yellow] {scope_path}")
    else:
        scope_path.write_text(SCOPE_TEMPLATE, encoding="utf-8")
        console.print(f"[green]wrote[/green] {scope_path}")

    console.print(
        "\nNext: edit scope.yaml to authorise real targets, then "
        "[bold]vayavya doctor[/bold] to see what this machine can do."
    )


# --------------------------------------------------------------------------- #
# doctor
# --------------------------------------------------------------------------- #


@app.command()
def doctor(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json", help="Machine-readable output"),
) -> None:
    """Check what works on this machine and what to do about the rest."""
    settings = _settings(config)
    report: dict[str, Any] = {"version": __version__, "checks": [], "blocking": []}

    def add(name: str, ok: bool, detail: str, fix: str = "", blocking: bool = False) -> None:
        report["checks"].append({"name": name, "ok": ok, "detail": detail, "fix": fix})
        if not ok and blocking:
            report["blocking"].append(name)

    add("python", sys.version_info >= (3, 10), sys.version.split()[0], "install Python 3.10+")

    config_found = settings.path is not None
    add(
        "config",
        config_found,
        str(settings.path) if config_found else f"no {CONFIG_NAME} found (defaults in use)",
        f"run `vayavya init` to write {CONFIG_NAME}",
    )

    # Providers
    provider_lines = []
    for name in sorted(settings.core.providers):
        try:
            from .backends.providers import build_provider

            provider = build_provider(settings.core.providers[name])
            provider_lines.append(f"{name}: {provider.default_model or 'default'}")
            add(f"provider:{name}", True, f"{provider.default_model or 'default'}")
        except Exception as exc:  # noqa: BLE001
            add(f"provider:{name}", False, str(exc), "set the API key for this profile")
    if not settings.core.providers:
        add(
            "provider",
            False,
            "no provider profiles configured",
            f"add one under `providers:` in {CONFIG_NAME}",
        )

    # Backends
    workspace = _workspace(None, create=False)
    backends = build_all(settings, workspace)
    for key, backend in sorted(backends.items()):
        usable, reason = backend.available()
        add(f"backend:{key}", usable, reason, "see `vayavya backends`")

    # Binaries
    for name, binary in sorted(binaries_mod.resolve_all(settings).items()):
        if binary.found:
            add(f"binary:{name}", True, f"{binary.path} ({binary.source})")
        else:
            add(
                f"binary:{name}",
                True,
                f"not available — {binary.note}",
                "install it or set tools.binaries in vayavya.yaml (optional)",
            )

    browser = binaries_mod.chrome()
    add(
        "browser",
        browser is not None,
        str(browser) if browser else "no Chrome/Edge found",
        "install Chrome (needed for browser-driven phases)",
    )

    # Vendor integrity
    manifest = Path(__file__).resolve().parent / "core" / "VENDORED.md"
    add(
        "core",
        manifest.exists(),
        "vendored core manifest present" if manifest.exists() else "VENDORED.md missing",
        "run scripts/vendor_core.py",
        blocking=True,
    )

    # Skills
    skills = _skill_library()
    issues = []
    for skill in skills:
        from .skills.registry import lint

        issues.extend(lint(skill))
    add(
        "skills",
        not issues,
        f"{len(skills)} skill pack(s), {len(issues)} portability issue(s)",
        "; ".join(issues[:3]) or "",
    )

    # Usable backend?
    try:
        selection = select(settings, backends)
        add("selected-backend", True, f"{selection.backend.name}: {selection.reason}")
    except BackendError as exc:
        add("selected-backend", False, str(exc), "configure a provider or install a harness",
            blocking=True)

    # Writable state
    try:
        settings.home.mkdir(parents=True, exist_ok=True)
        probe = settings.home / ".write-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        add("state", True, f"{settings.home} is writable")
    except OSError as exc:
        add("state", False, str(exc), "fix permissions on the state directory", blocking=True)

    if as_json:
        _print_json(report)
    else:
        table = Table(title="vayavya doctor", show_lines=False)
        table.add_column("check")
        table.add_column("status")
        table.add_column("detail", overflow="fold")
        for check in report["checks"]:
            status = "[green]ok[/green]" if check["ok"] else "[yellow]attention[/yellow]"
            detail = check["detail"]
            if not check["ok"] and check["fix"]:
                detail = f"{detail}\n[dim]fix: {check['fix']}[/dim]"
            table.add_row(check["name"], status, detail)
        console.print(table)
        if provider_lines:
            console.print("[dim]providers: " + ", ".join(provider_lines) + "[/dim]")

    if report["blocking"]:
        error_console.print(
            "[red]blocking:[/red] " + ", ".join(report["blocking"])
        )
        raise typer.Exit(1)


# --------------------------------------------------------------------------- #
# backends / tools
# --------------------------------------------------------------------------- #


@app.command()
def backends(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List agent runtimes available on this machine."""
    settings = _settings(config)
    available = build_all(settings, _workspace(None, create=False))

    if as_json:
        _print_json({key: backend.describe() for key, backend in sorted(available.items())})
        return

    table = Table(title="agent backends")
    table.add_column("backend")
    table.add_column("tier")
    table.add_column("available")
    table.add_column("detail", overflow="fold")
    for key, backend in sorted(available.items()):
        info = backend.describe()
        table.add_row(
            key,
            info["tier"],
            "[green]yes[/green]" if info["available"] else "[dim]no[/dim]",
            info["reason"],
        )
    console.print(table)
    try:
        selection = select(settings, available)
        console.print(
            f"\n[bold]auto[/bold] would use [bold]{selection.backend.name}[/bold] "
            f"({selection.backend.tier}) — {selection.reason}"
        )
    except BackendError as exc:
        console.print(f"\n[red]no backend available:[/red] {exc}")


@app.command()
def tools(
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List the tool bus with risk levels."""
    settings = _settings(config)
    registry = build_registry(_workspace(None, create=False))
    rows = [
        {"name": tool.name, "risk": tool.risk.value, "description": tool.description}
        for tool in registry
    ]
    if as_json:
        _print_json(rows)
        return
    table = Table(title=f"tools ({len(rows)})")
    table.add_column("name")
    table.add_column("risk")
    table.add_column("description", overflow="fold")
    for row in rows:
        table.add_row(row["name"], row["risk"], row["description"].split("\n")[0][:110])
    console.print(table)
    _ = settings


# --------------------------------------------------------------------------- #
# scope
# --------------------------------------------------------------------------- #


@scope_app.command("check")
def scope_check(
    targets: list[str] = typer.Argument(..., help="Host, IP, or URL"),
    scope_file: Optional[Path] = typer.Option(None, "--scope", "-s"),
    program_file: Optional[Path] = typer.Option(
        None, "--program", "-p", help="Use a programme's scope (URL patterns, attestation)"
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Ask the scope engine whether targets are authorised, and why."""
    from .core.kernel.errors import ScopeViolation
    from .core.kernel.types import Target
    from .capabilities.tools import _split_target

    scope: Any
    if program_file is not None:
        program = load_program(program_file)
        scope = program.to_scope()
    else:
        scope = _load_scope(scope_file)

    results = []
    for raw in targets:
        try:
            scope.check_time()
            if hasattr(scope, "check_url") and "://" in raw:
                scope.check_url(raw)
            else:
                host, port, protocol = _split_target(raw)
                scope.check_target(Target("network", host, port, protocol))
            results.append({"target": raw, "in_scope": True, "rule": "matched", "reason": ""})
        except ScopeViolation as exc:
            results.append(
                {
                    "target": raw,
                    "in_scope": False,
                    "rule": getattr(exc, "rule", "scope"),
                    "reason": str(exc),
                }
            )
        except Exception as exc:  # noqa: BLE001
            results.append(
                {"target": raw, "in_scope": False, "rule": "error", "reason": str(exc)}
            )

    if as_json:
        _print_json(results)
    else:
        for item in results:
            marker = "[green]IN SCOPE[/green]" if item["in_scope"] else "[red]OUT OF SCOPE[/red]"
            detail = item["reason"] or item["rule"]
            console.print(f"{marker}  {item['target']}  [dim]({detail})[/dim]")

    if not all(item["in_scope"] for item in results):
        raise typer.Exit(1)


# --------------------------------------------------------------------------- #
# programme
# --------------------------------------------------------------------------- #


@program_app.command("import")
def program_import(
    brief: Path = typer.Argument(..., help="Brief text: save the programme page as .md/.txt"),
    platform: str = typer.Option("", "--platform", help="yeswehack|hackerone|bugcrowd|intigriti|custom"),
    handle: str = typer.Option("", "--handle", help="Programme handle, e.g. acme"),
    name: str = typer.Option("", "--name"),
    url: str = typer.Option("", "--url"),
    policy_url: str = typer.Option("", "--policy-url"),
    severity_model: str = typer.Option("cvss31", "--severity-model"),
    automation: str = typer.Option("", "--automation"),
    out: Path = typer.Option(Path("program.yaml"), "--out", "-o"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Parse a programme brief into program.yaml. Nothing is authorised yet."""
    if not brief.exists():
        error_console.print(f"[red]brief not found:[/red] {brief}")
        raise typer.Exit(1)
    text = brief.read_text(encoding="utf-8", errors="replace")
    program, parsed = program_from_brief(
        text,
        platform=platform,
        handle=handle,
        name=name,
        url=url,
        policy_url=policy_url,
        severity_model=severity_model,
        automation=automation,
    )
    path = save_program(program, out)

    if as_json:
        _print_json({**parsed.summary(), "program": str(path)})
    else:
        console.print(f"[green]wrote[/green] {path}")
        table = Table(title="parsed scope (review before attesting)")
        table.add_column("category")
        table.add_column("values", overflow="fold")
        for kind, values in program.scope.items():
            if values:
                table.add_row(kind, "\n".join(values[:12]) + ("\n…" if len(values) > 12 else ""))
        table.add_row("automation", program.automation)
        table.add_row("rate limits", program.rate_limits.describe())
        table.add_row("out-of-scope classes", ", ".join(program.out_of_scope_vuln_classes) or "-")
        console.print(table)

        if parsed.unknowns:
            console.print("[yellow]could not determine[/yellow] (fix the brief or the parser):")
            for item in parsed.unknowns[:12]:
                console.print(f"  {item}")
        if parsed.unlabelled:
            console.print(
                "[yellow]not authorised[/yellow] — assets outside any section; "
                "label them or add them to program.yaml by hand:"
            )
            for kind, values in parsed.unlabelled.items():
                if values:
                    console.print(f"  {kind}: {', '.join(values[:10])}")
        for warning in parsed.warnings:
            console.print(f"[yellow]warning[/yellow] {warning}")
        console.print(
            "\nNext: review program.yaml, then "
            "[bold]vayavya program attest -o <your name> --confirm[/bold]"
        )

    if parsed.asset_count == 0:
        error_console.print(
            "[red]no in-scope assets parsed[/red] — this brief authorises nothing yet"
        )
        raise typer.Exit(1)


@program_app.command("show")
def program_show(
    file: Path = typer.Option(Path("program.yaml"), "--file", "-f"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show a parsed programme, its rules and its attestation state."""
    program = load_program(file)
    valid, reason = program.attestation.is_valid()
    if as_json:
        _print_json({**program.to_dict(), "attestation_valid": valid,
                     "attestation_reason": reason})
        return
    console.print(f"[bold]{program.name or program.handle}[/bold] ({program.platform}:{program.handle})")
    console.print(f"  brief sha256 : {program.brief_sha256[:16]}…")
    console.print(f"  automation   : {program.automation}")
    console.print(f"  rate limits  : {program.rate_limits.describe()}")
    console.print(f"  attestation  : {'[green]valid[/green]' if valid else '[yellow]' + reason + '[/yellow]'}")
    for kind, values in program.scope.items():
        if values:
            console.print(f"  {kind:22}: {len(values)} — {', '.join(values[:5])}"
                          + ("…" if len(values) > 5 else ""))
    if program.unknowns:
        console.print(f"  unknowns     : {len(program.unknowns)}")


@program_app.command("attest")
def program_attest(
    file: Path = typer.Option(Path("program.yaml"), "--file", "-f"),
    operator: str = typer.Option(..., "--operator", "-o", help="Your name / handle"),
    confirm: bool = typer.Option(
        False, "--confirm", help="I am enrolled and authorised to test this programme"
    ),
    days: int = typer.Option(30, "--days", help="Attestation validity in days"),
    reference: str = typer.Option("", "--reference", help="Ticket, email or programme URL"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Record that a human has confirmed authorisation. Required before network work."""
    if not confirm:
        error_console.print(
            "[red]refusing to attest without --confirm[/red]: this records that you are "
            "authorised to test the programme, which no parser can determine."
        )
        raise typer.Exit(1)

    program = load_program(file)
    program.attestation = Attestation.create(operator, days=days, reference=reference)
    path = save_program(program, file)
    valid, reason = program.attestation.is_valid()

    if as_json:
        _print_json({"file": str(path), "attestation": program.attestation.to_dict(),
                     "valid": valid, "reason": reason})
        return
    console.print(f"[green]attested[/green] {path}")
    console.print(f"  operator : {program.attestation.operator}")
    console.print(f"  expires  : {program.attestation.expires_at or 'never'}")
    console.print(f"  status   : {reason}")


@program_app.command("scope")
def program_scope(
    file: Path = typer.Option(Path("program.yaml"), "--file", "-f"),
    out: Path = typer.Option(Path("scope.yaml"), "--out", "-o"),
) -> None:
    """Write the scope.yaml a campaign runs under."""
    program = load_program(file)
    path = write_scope(program, out)
    console.print(f"[green]wrote[/green] {path}")
    console.print(f"  domains/urls: {len(program.scope.get('domains') or [])} / "
                  f"{len(program.scope.get('url_patterns') or [])}")
    console.print(f"  rate limits : {program.rate_limits.describe()}")


session_app = typer.Typer(no_args_is_help=True, help="Authenticated sessions and identities.")
app.add_typer(session_app, name="session")


@session_app.command("health")
def session_health(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Open every configured test account, capture its identity, and check health.

    Credentials are read from the environment variables named in program.yaml; the
    output never contains a secret.
    """
    from .campaign.state import CampaignStore
    from .capabilities.identity import IdentityLedger, capture_identity, capture_owned
    from .capabilities.ratelimit import limiter_for
    from .capabilities.session import SessionPool, accounts_from_program

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    accounts = accounts_from_program(program)
    if not accounts:
        error_console.print(
            "[yellow]no credentials configured[/yellow] — add a `credentials:` list to program.yaml"
        )
        raise typer.Exit(1)

    identity_cfg = program.identity or {}
    profile_url = str(identity_cfg.get("profile_url", ""))
    list_url = str(identity_cfg.get("owned_url", ""))
    id_field = str(identity_cfg.get("owned_id_field", "id"))
    probe_url = str(identity_cfg.get("probe_url", "") or profile_url)
    ledger = IdentityLedger(workspace, state.id)
    pool = SessionPool(accounts, workspace=workspace, scope=scope, limiter=limiter_for(scope))

    rows: list[dict[str, object]] = []

    async def run() -> None:
        sessions = await pool.open_all()
        for label, session in sessions.items():
            row: dict[str, object] = {
                "label": label,
                "authenticated": session.state.authenticated,
                "stale": session.state.stale,
                "detail": session.state.detail,
            }
            if probe_url:
                health = await session.health(probe_url)
                row.update(
                    {"authenticated": health.authenticated, "stale": health.stale,
                     "detail": health.detail}
                )
            if profile_url and session.state.authenticated:
                try:
                    identity = await capture_identity(session, profile_url)
                    if list_url:
                        identity = await capture_owned(
                            identity, session, list_url, id_field=id_field
                        )
                    ledger.record(identity)
                    row.update(
                        {"user_id": identity.user_id, "tenant": identity.tenant,
                         "owned": len(identity.owned)}
                    )
                except Exception as exc:  # noqa: BLE001
                    row["identity_error"] = str(exc)
            rows.append(row)
            await session.__aexit__()

    asyncio.run(run())

    if as_json:
        _print_json({"campaign": state.id, "sessions": rows, "identities": [i.to_dict() for i in ledger.all()]})
    else:
        table = Table(title=f"sessions ({state.id})")
        table.add_column("account")
        table.add_column("auth")
        table.add_column("stale")
        table.add_column("identity", overflow="fold")
        table.add_column("detail", overflow="fold")
        for row in rows:
            table.add_row(
                str(row["label"]),
                "[green]yes[/green]" if row["authenticated"] else "[red]no[/red]",
                "[yellow]yes[/yellow]" if row["stale"] else "no",
                f"{row.get('user_id', '-')} / {row.get('tenant', '-')} / {row.get('owned', '-')} owned",
                str(row.get("detail") or row.get("identity_error") or ""),
            )
        console.print(table)

    failed = any(not row["authenticated"] or row["stale"] for row in rows)
    raise typer.Exit(2 if failed else 0)


# --------------------------------------------------------------------------- #
# campaign
# --------------------------------------------------------------------------- #


@campaign_app.command("new")
def campaign_new(
    program_file: Path = typer.Option(Path("program.yaml"), "--program", "-p"),
    name: str = typer.Option("", "--name"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Create a campaign workspace from an attested programme."""
    from .campaign.state import CampaignStore

    settings = _settings(config)
    program = load_program(program_file)
    valid, reason = program.attestation.is_valid()
    if not valid:
        error_console.print(f"[red]programme is not attested:[/red] {reason}")
        raise typer.Exit(1)

    store = CampaignStore(root or settings.campaigns_dir)
    state, workspace = store.create(
        name=name or program.name or program.slug,
        program_file=str(program_file.resolve()),
        program_handle=program.handle,
        brief_sha256=program.brief_sha256,
        slug=program.slug,
        phases=PHASE_ORDER,
    )
    # Freeze the authorisation documents into the campaign: a later edit to the
    # programme file must not silently retarget work already in progress.
    workspace.write_text("program.yaml", program_file.read_text(encoding="utf-8"))
    write_scope(program, workspace.path("scope.yaml"))

    if as_json:
        _print_json({"campaign": state.to_dict(), "workspace": str(workspace.root)})
        return
    console.print(f"[green]campaign[/green] {state.id}")
    console.print(f"  workspace : {workspace.root}")
    console.print(f"  programme : {program.platform}:{program.handle} (brief {program.brief_sha256[:12]})")
    console.print(f"  phases    : {len(state.phases)} seeded, all pending")
    console.print(f"  rate limit: {program.rate_limits.describe()}")


@campaign_app.command("list")
def campaign_list(
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """List campaigns under the campaign root."""
    from .campaign.state import CampaignStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    states = store.list()
    if as_json:
        _print_json([state.summary() for state in states])
        return
    if not states:
        console.print("[dim]no campaigns yet — run `vayavya campaign new`[/dim]")
        return
    table = Table(title=f"campaigns ({len(states)})")
    table.add_column("id")
    table.add_column("status")
    table.add_column("done", justify="right")
    table.add_column("current")
    table.add_column("updated")
    for state in states:
        table.add_row(
            state.id,
            state.status,
            f"{len(state.completed())}/{len(state.phases)}",
            state.current_phase or "-",
            state.updated_at,
        )
    console.print(table)


@campaign_app.command("status")
def campaign_status(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show one campaign's phase state and artifacts."""
    from .campaign.state import CampaignStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)

    if as_json:
        _print_json(
            {
                "state": state.to_dict(),
                "artifacts": [artifact.to_dict() for artifact in workspace.list_artifacts()],
            }
        )
        return

    console.print(f"[bold]{state.id}[/bold] — {state.name} [{state.status}]")
    console.print(f"  workspace: {workspace.root}")
    table = Table(title="phases")
    table.add_column("phase")
    table.add_column("status")
    table.add_column("backend")
    table.add_column("reason", overflow="fold")
    for record in state.phases:
        colour = {"complete": "green", "blocked": "red", "paused": "yellow"}.get(
            record.status, "dim"
        )
        table.add_row(record.id, f"[{colour}]{record.status}[/{colour}]",
                      record.backend or "-", record.reason[:80])
    console.print(table)
    artifacts = workspace.list_artifacts()
    if artifacts:
        console.print(f"[dim]{len(artifacts)} artifact(s); workspace index:[/dim]")
        console.print(workspace.index())


@campaign_app.command("run")
def campaign_run(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    backend_name: str = typer.Option("", "--backend", "-b", help="auto | api | harness:<name> | manual"),
    workers: int = typer.Option(0, "--workers", help="Override the worker cap (max 4)"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Drain the agent-tier queue, then audit the campaign.

    Each item is handed to a worker one at a time; a verdict must be machine
    readable or the cell is recorded as partial. A provider block pauses the
    campaign instead of failing it, and the audit has the final say.
    """
    from .campaign.runner import CampaignRunner
    from .campaign.state import CampaignStore
    from .core.system.store import FindingsStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    if not workspace.exists("program.yaml"):
        error_console.print(f"[red]{state.id} has no frozen programme[/red]")
        raise typer.Exit(1)

    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    runner = CampaignRunner(
        settings,
        store,
        state,
        workspace,
        scope=scope,
        program_name=program.name or state.name,
        backend_name=backend_name,
        findings=FindingsStore(settings.findings_db),
        max_workers=workers or None,
    )
    report = asyncio.run(runner.run())

    if as_json:
        _print_json(report.to_dict())
    else:
        colour = "yellow" if report.paused else ("red" if report.audit_failed else "green")
        console.print(f"[bold]{state.id}[/bold] — campaign run")
        console.print(f"  [{colour}]{report.summary()}[/{colour}]")
        for escalation in report.escalations[:5]:
            console.print(f"  escalation: {escalation}")

    failed = report.paused or report.audit_failed
    raise typer.Exit(2 if failed else 0)


# --------------------------------------------------------------------------- #
# recon
# --------------------------------------------------------------------------- #


@recon_app.command("surface")
def recon_surface(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    domain: Optional[list[str]] = typer.Option(
        None, "--domain", "-d", help="Apex domain(s); defaults to the programme's own"
    ),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    skip_history: bool = typer.Option(False, "--no-history", help="Skip archived-URL collection"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run the deterministic surface phase: enumerate, resolve, probe, catalogue.

    No model is involved. Every scanner result is scope-checked before it is
    stored, the campaign state is updated, and a surface floor is enforced so a
    phase cannot claim success on an empty catalogue.
    """
    from .campaign.state import CampaignStore
    from .capabilities.recon import Recon
    from .coverage.ledger import Ledger

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found; run `vayavya campaign new`[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)

    if not workspace.exists("program.yaml"):
        error_console.print(
            f"[red]{state.id} has no frozen programme[/red] — was it created by an older version?"
        )
        raise typer.Exit(1)
    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()

    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001 - ScopeViolation by contract
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    domains = list(domain or [])
    if not domains:
        domains = [name for name in scope.domains if not name.startswith("*")]
    if not domains:
        error_console.print(
            "[red]no apex domain to enumerate[/red] — pass --domain explicitly"
        )
        raise typer.Exit(1)

    ledger = Ledger(workspace, state.id)
    recon = Recon(workspace, ledger, scope=scope, settings=settings)

    state.status = "running"
    state.current_phase = "P1-recon"
    record = state.phase("P1-recon")
    if record is not None:
        record.status = "running"
        record.backend = "deterministic"
        record.tier = "A"
        record.started_at = _now_iso()
    store.save(state, workspace)

    async def run() -> dict[str, Any]:
        hosts: list[str] = []
        for apex in domains:
            discovered = await recon.subdomains(apex)
            hosts.extend(item.value for item in discovered if item.in_scope)
            if not skip_history:
                await recon.history(apex)
        await recon.resolve(hosts)
        probed = await recon.probe(hosts)
        return {
            "domains": domains,
            "hosts": hosts,
            "probed": [item.value for item in probed if item.in_scope],
        }

    with console.status("[dim]running surface recon[/dim]"):
        outcome = asyncio.run(run())

    ledger.write_matrix()
    summary = ledger.summary()
    matrix_path = workspace.relative(workspace.path("raw/coverage.json"))

    # Surface floor: an empty catalogue is not a successful phase.
    endpoint_count = summary["endpoints"]
    floor = max(1, len(domains))
    passed = endpoint_count >= floor
    reason = (
        f"{endpoint_count} endpoint(s) across {len(outcome['hosts'])} host(s)"
        if passed
        else (
            f"surface floor not met: {endpoint_count} endpoint(s), expected at least "
            f"{floor}. Check scanner availability and the in-scope domains before "
            "accepting this phase."
        )
    )

    if record is not None:
        record.status = "complete" if passed else "blocked"
        record.reason = reason
        record.summary = reason
        record.ended_at = _now_iso()
        record.gates = [{"gate": "surface_floor", "passed": passed, "detail": reason}]
    state.current_phase = "P1-recon"
    state.status = "running" if passed else "blocked"
    store.save(state, workspace)

    payload = {
        "campaign": state.id,
        "domains": outcome["domains"],
        "hosts": len(outcome["hosts"]),
        "probed": len(outcome["probed"]),
        "ledger": summary,
        "matrix": matrix_path,
        "surface_floor": {"passed": passed, "detail": reason},
    }

    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold]{state.id}[/bold] — surface phase")
        console.print(f"  domains   : {', '.join(outcome['domains'])}")
        console.print(f"  hosts     : {len(outcome['hosts'])} in scope")
        console.print(f"  endpoints : {summary['endpoints']}")
        colour = "green" if passed else "red"
        console.print(f"  floor     : [{colour}]{reason}[/{colour}]")
        coverage = summary["coverage"]
        console.print(
            f"  coverage  : {coverage['terminal']}/{coverage['cells']} cells terminal, "
            f"{coverage['pending']} pending — matrix at {matrix_path}"
        )

    raise typer.Exit(0 if passed else 2)


@ledger_app.command("show")
def ledger_show(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    pending: bool = typer.Option(False, "--pending", help="List pending cells"),
    limit: int = typer.Option(25, "--limit"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show assets, endpoints and coverage for a campaign."""
    from .campaign.state import CampaignStore
    from .coverage.ledger import Ledger

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    ledger = Ledger(store.workspace(state.id), state.id)
    summary = ledger.summary()

    if as_json:
        payload: dict[str, Any] = {"campaign": state.id, "summary": summary}
        if pending:
            payload["pending"] = [cell.to_dict() for cell in ledger.pending_cells(limit)]
        _print_json(payload)
        return

    console.print(f"[bold]{state.id}[/bold] — ledger")
    console.print(f"  assets    : {summary['assets']}")
    console.print(f"  endpoints : {summary['endpoints']}")
    coverage = summary["coverage"]
    console.print(
        f"  coverage  : {coverage['terminal']}/{coverage['cells']} terminal, "
        f"{coverage['pending']} pending, complete={coverage['complete']}"
    )
    if coverage["by_status"]:
        console.print("  by status : " + ", ".join(
            f"{status}={count}" for status, count in sorted(coverage["by_status"].items())
        ))
    if pending:
        cells = ledger.pending_cells(limit)
        table = Table(title=f"pending cells ({len(cells)} shown)")
        table.add_column("endpoint")
        table.add_column("method")
        table.add_column("class")
        table.add_column("severity")
        for cell in cells:
            table.add_row(cell.path_shape, cell.method, cell.vuln_class, cell.severity_hint)
        console.print(table)


@recon_app.command("openapi")
def recon_openapi(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    spec_url: str = typer.Option("", "--url", help="URL of an OpenAPI/Swagger document"),
    spec_file: Optional[Path] = typer.Option(None, "--file", help="Local OpenAPI/Swagger file"),
    base_url: str = typer.Option("", "--base-url", help="Target base URL (defaults to spec origin)"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Import endpoints, methods and parameter names from an OpenAPI spec."""
    from .campaign.state import CampaignStore
    from .capabilities.openapi import ingest_file, ingest_url
    from .capabilities.http import Probe
    from .capabilities.ratelimit import limiter_for
    from .coverage.ledger import Ledger

    if not spec_url and spec_file is None:
        error_console.print("[red]give --url or --file[/red]")
        raise typer.Exit(1)
    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    if not workspace.exists("program.yaml"):
        error_console.print(f"[red]{state.id} has no frozen programme[/red]")
        raise typer.Exit(1)
    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None
    ledger = Ledger(workspace, state.id)

    if spec_file is not None:
        if not spec_file.exists():
            error_console.print(f"[red]spec file not found:[/red] {spec_file}")
            raise typer.Exit(1)
        added = ingest_file(ledger, spec_file, base_url=base_url)
    else:
        async def fetch() -> list[dict[str, Any]]:
            async with Probe(workspace, scope=scope, limiter=limiter_for(scope)) as probe:
                return await ingest_url(probe, ledger, spec_url, base_url=base_url)

        added = asyncio.run(fetch())

    ledger.write_matrix()
    payload = {"campaign": state.id, "added": len(added), "endpoints": added}
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold]{state.id}[/bold] — openapi")
        console.print(f"  imported {len(added)} endpoint(s) from {spec_file or spec_url}")
        for item in added[:20]:
            console.print(f"  {item['method']:6} {item['path']}  params={','.join(item['params']) or '-'}")

    raise typer.Exit(0 if added else 2)


# --------------------------------------------------------------------------- #
# sweep
# --------------------------------------------------------------------------- #


@sweep_app.command("run")
def sweep_run(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    classes: Optional[list[str]] = typer.Option(
        None, "--class", "-k", help="Limit to these classes (default: all with a checker)"
    ),
    limit: int = typer.Option(0, "--limit", help="Maximum cells to close (0 = all)"),
    path_sample: Optional[list[str]] = typer.Option(
        None, "--path-sample", help="name=value used for path-template parameters"
    ),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Close deterministic coverage cells from real responses.

    No model is involved. Every request goes through the programme's rate limiter
    and the scope engine, and a cell is only closed when a checker actually looked.
    """
    from .campaign.state import CampaignStore
    from .coverage.ledger import Ledger
    from .coverage.sweep import Sweep
    from .core.system.store import FindingsStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)

    if not workspace.exists("program.yaml"):
        error_console.print(f"[red]{state.id} has no frozen programme[/red]")
        raise typer.Exit(1)
    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    ledger = Ledger(workspace, state.id)
    findings = FindingsStore(settings.findings_db)
    samples: dict[str, str] = {}
    for item in path_sample or []:
        if "=" in item:
            key, value = item.split("=", 1)
            samples[key.strip()] = value
    sweep = Sweep(
        workspace,
        ledger,
        scope,
        store=findings,
        campaign_id=state.id,
        campaign_name=program.name or state.name,
        path_samples=samples or None,
    )

    state.status = "running"
    state.current_phase = "P5-sweep"
    record = state.phase("P5-sweep")
    if record is not None:
        record.status = "running"
        record.backend = "deterministic"
        record.tier = "A"
        record.started_at = _now_iso()
    store.save(state, workspace)

    with console.status("[dim]running deterministic sweep[/dim]"):
        report = asyncio.run(
            sweep.run(classes=classes, limit=limit or None)
        )

    passed = report.deterministic_pending == 0
    if record is not None:
        record.status = "complete" if passed else "blocked"
        record.reason = report.summary()
        record.summary = report.summary()
        record.ended_at = _now_iso()
        record.gates = [
            {
                "gate": "deterministic_coverage",
                "passed": passed,
                "pending": report.deterministic_pending,
            }
        ]
    state.status = "running" if passed else "blocked"
    store.save(state, workspace)

    payload = {"campaign": state.id, "sweep": report.to_dict(), "passed": passed}
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold]{state.id}[/bold] — deterministic sweep")
        colour = "green" if passed else "red"
        console.print(f"  {report.summary()}")
        console.print(
            f"  requests  : {report.requests} "
            f"({report.waited_seconds:.1f}s spent in rate-limit waits)"
        )
        console.print(f"  findings  : {report.findings} recorded")
        console.print(f"  gate      : [{colour}]deterministic_coverage passed={passed}[/{colour}]")

    raise typer.Exit(0 if passed else 2)


@sweep_app.command("templates")
def sweep_templates(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    limit: int = typer.Option(200, "--limit", help="Maximum host targets"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run nuclei over in-scope hosts with destructive template families excluded."""
    from .campaign.state import CampaignStore
    from .coverage.ledger import Ledger
    from .coverage.templates import NucleiSweep
    from .core.system.store import FindingsStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    if not workspace.exists("program.yaml"):
        error_console.print(f"[red]{state.id} has no frozen programme[/red]")
        raise typer.Exit(1)

    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    ledger = Ledger(workspace, state.id)
    sweep = NucleiSweep(
        workspace,
        ledger,
        scope,
        settings=settings,
        store=FindingsStore(settings.findings_db),
        campaign_id=state.id,
        campaign_name=program.name or state.name,
    )

    with console.status("[dim]running nuclei[/dim]"):
        report = asyncio.run(sweep.run(limit=limit))
    ledger.write_matrix()

    payload = {"campaign": state.id, "templates": report.to_dict()}
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold]{state.id}[/bold] — template sweep")
        colour = "red" if report.error else "green"
        console.print(f"  [{colour}]{report.summary()}[/{colour}]")
        console.print(f"  excluded tags: {', '.join(report.argv[report.argv.index('-exclude-tags') + 1:][:1]) or 'n/a'}")

    raise typer.Exit(2 if report.error else 0)


# --------------------------------------------------------------------------- #
# threat model
# --------------------------------------------------------------------------- #

threat_app = typer.Typer(no_args_is_help=True, help="Deterministic threat model.")
app.add_typer(threat_app, name="threat")


@threat_app.command("model")
def threat_build(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    limit: int = typer.Option(200, "--limit", help="Maximum hypotheses"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Rank hypotheses from observed fingerprints, paths, parameters and methods."""
    from .campaign.state import CampaignStore
    from .coverage.ledger import Ledger
    from .coverage.threat import build_threat_model, write_threat_model

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    ledger = Ledger(workspace, state.id)
    model = build_threat_model(ledger, campaign_id=state.id, limit=limit)
    relative = write_threat_model(model, workspace)

    if as_json:
        _print_json({**model.to_dict(), "artifact": relative})
    else:
        console.print(f"[bold]{state.id}[/bold] — threat model")
        console.print(f"  {model.summary()}")
        table = Table(title="top hypotheses")
        table.add_column("severity")
        table.add_column("class")
        table.add_column("asset", overflow="fold")
        table.add_column("why", overflow="fold")
        for hypothesis in model.hypotheses[:12]:
            table.add_row(
                hypothesis.severity, hypothesis.vuln_class, hypothesis.asset,
                hypothesis.rationale[:90],
            )
        console.print(table)
        if model.blind_spots:
            console.print("[yellow]blind spots[/yellow] (cannot be reasoned about yet):")
            for spot in model.blind_spots[:8]:
                console.print(f"  {spot}")
        console.print(f"  artifact: {relative}")

    raise typer.Exit(0)


# --------------------------------------------------------------------------- #
# bench
# --------------------------------------------------------------------------- #

bench_app = typer.Typer(no_args_is_help=True, help="BB Arena bench runs (time-boxed).")
app.add_typer(bench_app, name="bench")


def _bench_workspace(campaign_id: str, root: Optional[Path], config: Optional[Path]):
    from .campaign.state import CampaignStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    return state, store.workspace(state.id)


@bench_app.command("start")
def bench_start(
    lab: str = typer.Option(..., "--lab", help="Lab name, e.g. ferrymoor"),
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    instance: str = typer.Option("", "--instance", help="Instance base URL (operator-supplied)"),
    window: int = typer.Option(90, "--window", help="Window in minutes"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Start the clock for one lab run."""
    from .bench.arena import BenchRun

    state, workspace = _bench_workspace(campaign_id, root, config)
    run = BenchRun(
        campaign_id=state.id,
        lab=lab,
        instance=instance,
        window_s=float(window) * 60,
    )
    run.save(workspace)
    payload = {"campaign": state.id, "bench": run.to_dict()}
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[green]bench started[/green] {lab} ({window} min) on {state.id}")
        console.print(f"  instance: {instance or '(not set)'}")
        console.print(f"  deadline: {_now_iso()} + {window} min")
        console.print("  record flags with: vayavya bench flag BBCTF{...}")


@bench_app.command("flag")
def bench_flag(
    flag: str = typer.Argument(..., help="A BBCTF{...} flag"),
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Record a flag. Duplicates and malformed flags are refused, not counted."""
    from .bench.arena import BenchRun

    state, workspace = _bench_workspace(campaign_id, root, config)
    run = BenchRun.load(workspace)
    if run is None:
        error_console.print("[red]no bench run; start one with `vayavya bench start`[/red]")
        raise typer.Exit(1)
    added = run.add_flag(flag, source="operator")
    run.save(workspace)
    payload = {"added": added, "bench": run.score()}
    if as_json:
        _print_json(payload)
    else:
        colour = "green" if added else "yellow"
        console.print(f"[{colour}]{'recorded' if added else 'ignored'}[/{colour}] {flag}")
        console.print(f"  rungs: {run.rungs}/4, flags: {len(run.flags)}")
    raise typer.Exit(0 if added else 2)


@bench_app.command("status")
def bench_status(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Show the run's score and how much window remains."""
    from .bench.arena import BenchRun

    state, workspace = _bench_workspace(campaign_id, root, config)
    run = BenchRun.load(workspace)
    if run is None:
        error_console.print("[red]no bench run for this campaign[/red]")
        raise typer.Exit(1)
    score = run.score()
    remaining = run.remaining()
    if as_json:
        _print_json({"bench": score, "remaining_s": round(remaining, 1)})
    else:
        console.print(f"[bold]{run.lab}[/bold] — {score['status']}")
        console.print(
            f"  rungs {score['rungs']}/{score['of_rungs']} · flags {score['flags']} · "
            f"first flag {score['time_to_first_s'] if score['time_to_first_s'] is not None else '-'} · "
            f"tokens/flag {score['tokens_per_flag'] if score['tokens_per_flag'] is not None else '-'}"
        )
        console.print(f"  remaining: {remaining / 60:.1f} min")
    raise typer.Exit(0 if not run.expired() else 2)


@bench_app.command("finish")
def bench_finish(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    status: str = typer.Option("complete", "--status"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Close the run and record the score."""
    from .bench.arena import BenchRun

    state, workspace = _bench_workspace(campaign_id, root, config)
    run = BenchRun.load(workspace)
    if run is None:
        error_console.print("[red]no bench run for this campaign[/red]")
        raise typer.Exit(1)
    run.finish(status)
    run.save(workspace)
    if as_json:
        _print_json(run.score())
    else:
        score = run.score()
        console.print(f"[green]finished[/green] {score['lab']}: {score['rungs']}/{score['of_rungs']} rungs")


@bench_app.command("run")
def bench_run(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    backend_name: str = typer.Option("", "--backend", "-b"),
    workers: int = typer.Option(0, "--workers"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Drain the agent queue with the bench clock attached.

    The window bounds the work: once the run reports critical pressure, no further
    item is dispatched. The score is saved even when the run pauses, because a
    paused run is a measurement too.
    """
    from .bench.arena import BenchRun
    from .campaign.runner import CampaignRunner
    from .campaign.state import CampaignStore
    from .core.system.store import FindingsStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    bench = BenchRun.load(workspace)
    if bench is None:
        error_console.print("[red]no bench run; start one with ayavya bench start[/red]")
        raise typer.Exit(1)
    if not workspace.exists("program.yaml"):
        error_console.print(f"[red]{state.id} has no frozen programme[/red]")
        raise typer.Exit(1)

    program = load_program(workspace.path("program.yaml"))
    scope = program.to_scope()
    try:
        scope.check_attestation()
    except Exception as exc:  # noqa: BLE001
        error_console.print(f"[red]refusing to run:[/red] {exc}")
        raise typer.Exit(1) from None

    runner = CampaignRunner(
        settings,
        store,
        state,
        workspace,
        scope=scope,
        program_name=program.name or state.name,
        backend_name=backend_name,
        findings=FindingsStore(settings.findings_db),
        max_workers=workers or None,
        bench=bench,
    )
    report = asyncio.run(runner.run())
    relative = bench.save(workspace)

    payload = {"run": report.to_dict(), "bench": bench.score(), "artifact": relative}
    if as_json:
        _print_json(payload)
    else:
        console.print(f"[bold]{bench.lab}[/bold] — bench run")
        console.print(f"  {report.summary()}")
        score = bench.score()
        console.print(
            f"  rungs {score['rungs']}/{score['of_rungs']} · remaining "
            f"{bench.remaining() / 60:.1f} min · score saved to {relative}"
        )
    raise typer.Exit(2 if report.paused or report.audit_failed else 0)


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #

report_app = typer.Typer(no_args_is_help=True, help="Assemble the campaign deliverable.")
app.add_typer(report_app, name="report")


@report_app.command("campaign")
def report_campaign(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Write the campaign report from artifacts, and state whether it is complete."""
    from .campaign.state import CampaignStore
    from .coverage.ledger import Ledger
    from .core.system.store import FindingsStore
    from .reporting.campaign import build_campaign_report, write_campaign_report

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)
    program = load_program(workspace.path("program.yaml")) if workspace.exists("program.yaml") else None
    ledger = Ledger(workspace, state.id)
    findings = FindingsStore(settings.findings_db).list_findings(
        campaign_id=state.id, limit=10_000
    )

    audit: dict[str, Any] | None = None
    if workspace.exists("state/audit.json"):
        audit = workspace.read_json("state/audit.json")

    report = build_campaign_report(
        workspace, state.id, program=program, ledger=ledger, findings=findings, audit=audit
    )
    paths = write_campaign_report(report, workspace)

    if as_json:
        _print_json({**report.payload, "paths": paths})
    else:
        summary = report.payload["summary"]
        coverage = summary["coverage"]
        console.print(f"[bold]{state.id}[/bold] — campaign report")
        console.print(
            f"  verdict   : {report.payload['verdict']} "
            f"({coverage['terminal']}/{coverage['cells']} cells terminal)"
        )
        console.print(f"  findings  : {summary['findings']}")
        console.print(f"  written   : {paths['markdown']}")
        console.print(f"              {paths['json']}")

    complete = report.payload["verdict"] == "complete"
    raise typer.Exit(0 if complete else 2)


# --------------------------------------------------------------------------- #
# audit
# --------------------------------------------------------------------------- #


@audit_app.command("run")
def audit_run(
    campaign_id: str = typer.Argument("", help="Campaign id; defaults to the newest"),
    root: Optional[Path] = typer.Option(None, "--root"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Check a campaign's claims against its artifacts. Exits non-zero on a veto."""
    from .campaign.state import CampaignStore
    from .coverage.audit import Auditor
    from .coverage.ledger import Ledger
    from .core.system.store import FindingsStore

    settings = _settings(config)
    store = CampaignStore(root or settings.campaigns_dir)
    state = store.load(campaign_id) if campaign_id else store.latest()
    if state is None:
        error_console.print("[red]no campaigns found[/red]")
        raise typer.Exit(1)
    workspace = store.workspace(state.id)

    scope = None
    if workspace.exists("program.yaml"):
        scope = load_program(workspace.path("program.yaml")).to_scope()

    ledger = Ledger(workspace, state.id)
    findings = FindingsStore(settings.findings_db).list_findings(
        campaign_id=state.id, limit=10_000
    )
    report = Auditor(workspace, ledger, scope=scope, findings=findings).audit()

    if as_json:
        _print_json(report.to_dict())
    else:
        colour = "red" if report.failed else "green"
        console.print(f"[bold]{state.id}[/bold] — audit")
        console.print(f"  [{colour}]{report.summary()}[/{colour}]")
        for violation in report.violations[:20]:
            console.print(
                f"  {violation.verdict.upper():4} {violation.check}: {violation.detail}"
                + (f" [{violation.subject}]" if violation.subject else "")
            )
        console.print(f"  report: {workspace.relative(workspace.path('state/audit.json'))}")

    raise typer.Exit(2 if report.failed else 0)


# --------------------------------------------------------------------------- #
# workspace
# --------------------------------------------------------------------------- #


@workspace_app.command("init")
def workspace_init(
    directory: Path = typer.Argument(Path("."), help="Workspace root"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Create the directory layout a campaign writes into."""
    workspace = Workspace(directory)
    if as_json:
        _print_json({"root": str(workspace.root), "subdirs": list(Workspace.SUBDIRS)})
        return
    console.print(f"[green]workspace[/green] {workspace.root}")
    for name in Workspace.SUBDIRS:
        console.print(f"  {name}/")


@workspace_app.command("index")
def workspace_index(
    directory: Optional[Path] = typer.Argument(None, help="Workspace root"),
) -> None:
    """Print the compact index a phase receives."""
    console.print(_workspace(directory).index())


# --------------------------------------------------------------------------- #
# phase
# --------------------------------------------------------------------------- #


@phase_app.command("run")
def phase_run(
    phase_id: str = typer.Option("orient", "--phase", "-p", help="Phase id"),
    title: str = typer.Option("Orient", "--title"),
    task: str = typer.Option(
        "Inspect the workspace with workspace_list, then write a short summary of "
        "what it contains to raw/summary.json with artifact_write (format=json).",
        "--task",
        help="The task for this phase",
    ),
    workspace_dir: Optional[Path] = typer.Option(None, "--workspace", "-w"),
    backend_name: str = typer.Option("", "--backend", "-b", help="auto | api | harness:<name> | manual"),
    system_prompt: str = typer.Option(
        "You are operating an authorised security engagement. Use the tools you are "
        "given; do not guess at the contents of the workspace. Record what you learn "
        "as artifacts so the next phase can read it.",
        "--system",
    ),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    dry_run: bool = typer.Option(False, "--dry-run"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Run one phase through the selected backend (development harness)."""
    settings = _settings(config)
    workspace = _workspace(workspace_dir)
    scope = local_only_scope()

    available = build_all(settings, workspace, scope=scope)
    try:
        selection = select(settings, available, requested=backend_name)
    except BackendError as exc:
        error_console.print(f"[red]no backend:[/red] {exc}")
        raise typer.Exit(1) from None

    request = PhaseRequest(
        phase_id=phase_id,
        title=title,
        system_prompt=system_prompt,
        task=task,
        workspace=workspace,
        options={"dry_run": dry_run},
    )

    try:
        outcome = asyncio.run(selection.backend.run(request))
    except ProviderBlocked as exc:
        outcome = PhaseOutcome(
            backend=selection.backend.name,
            ok=False,
            status="paused",
            summary="provider blocked — campaign paused",
            error=str(exc),
            tier=selection.backend.tier,
            audit_log="",
        )

    workspace.write_json(f"state/phase-{phase_id}.json", outcome.to_dict())

    if as_json:
        _print_json(outcome.to_dict())
    else:
        colour = {"complete": "green", "paused": "yellow"}.get(outcome.status, "red")
        console.print(
            f"[{colour}]{outcome.status}[/{colour}] phase [bold]{phase_id}[/bold] "
            f"via {outcome.backend} (tier {outcome.tier})"
        )
        if outcome.summary:
            console.print(outcome.summary[:1200])
        if outcome.artifacts:
            console.print("[dim]artifacts: " + ", ".join(outcome.artifacts[:12]) + "[/dim]")
        if outcome.error:
            error_console.print(f"[red]{outcome.error}[/red]")

    raise typer.Exit(0 if outcome.ok else (2 if outcome.status in ("paused", "blocked") else 1))


# --------------------------------------------------------------------------- #
# skills
# --------------------------------------------------------------------------- #


def _skill_library_root() -> Path:
    for candidate in (
        Path(__file__).resolve().parent.parent.parent / "skills",
        Path.cwd() / "skills",
    ):
        if candidate.exists():
            return candidate
    return Path.cwd() / "skills"


def _skill_library():
    from .skills.registry import load_library

    return load_library(_skill_library_root())


@skills_app.command("list")
def skills_list(as_json: bool = typer.Option(False, "--json")) -> None:
    """List skill packs and their portability status."""
    from .skills.registry import lint

    skills = _skill_library()
    if as_json:
        _print_json(
            [{**skill.to_dict(), "issues": lint(skill)} for skill in skills]
        )
        return
    table = Table(title=f"skills ({len(skills)})")
    table.add_column("name")
    table.add_column("description", overflow="fold")
    table.add_column("issues")
    for skill in skills:
        issues = lint(skill)
        table.add_row(skill.name, skill.description.split(".")[0][:80], str(len(issues)))
    console.print(table)


@skills_app.command("export")
def skills_export(
    target: str = typer.Option(..., "--target", "-t", help="claude | codex | dsh | plain"),
    out: Path = typer.Option(Path("dist/skills"), "--out", "-o"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Export canonical skills into a harness's expected layout."""
    from .skills.registry import export_skill

    skills = _skill_library()
    if not skills:
        error_console.print("[red]no skill packs found[/red]")
        raise typer.Exit(1)

    written: list[str] = []
    for skill in skills:
        for path in export_skill(skill, target, out):
            written.append(str(path))

    if as_json:
        _print_json({"target": target, "files": written})
        return
    console.print(f"[green]exported[/green] {len(skills)} skill(s) for {target} -> {out}")
    for entry in written[:20]:
        console.print(f"  {entry}")


# --------------------------------------------------------------------------- #
# mcp
# --------------------------------------------------------------------------- #


@mcp_app.command("serve")
def mcp_serve(
    workspace_dir: Optional[Path] = typer.Option(None, "--workspace", "-w"),
    scope_file: Optional[Path] = typer.Option(None, "--scope", "-s"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
) -> None:
    """Serve Vayavya's governed tools over MCP (stdio)."""
    settings = _settings(config)
    workspace = _workspace(workspace_dir)
    scope = _load_scope(scope_file)
    runtime = build_runtime(settings, workspace, scope=scope)
    server = McpServer(runtime=runtime, settings=settings, workspace=workspace)
    error_console.print(
        f"[dim]vayavya mcp: {len(runtime.tools)} tools, workspace {workspace.root}[/dim]"
    )
    try:
        asyncio.run(server.serve())
    except KeyboardInterrupt:
        pass


@app.command()
def serve(
    host: str = typer.Option("", "--host", help="Bind address (default 127.0.0.1)"),
    port: int = typer.Option(0, "--port", help="Port (default from config)"),
    config: Optional[Path] = typer.Option(None, "--config", "-c"),
    token: str = typer.Option(
        "", "--token", help="Require this bearer token (or set VAYAVYA_TOKEN)"
    ),
    reload: bool = typer.Option(False, "--reload", help="Reload on code changes (dev)"),
) -> None:
    """Serve the web console. Same operations as the CLI, for a browser."""
    import os

    try:
        import uvicorn
    except ImportError:  # pragma: no cover - dependency is declared
        error_console.print("[red]uvicorn is not installed[/red]: pip install 'vayavya[server]'")
        raise typer.Exit(1) from None

    from .server.app import create_app

    settings = _settings(config)
    bind_host = host or settings.server_host
    bind_port = port or settings.server_port
    resolved_token = token or os.environ.get("VAYAVYA_TOKEN", "")
    application = create_app(settings, token=resolved_token)

    console.print(f"[green]vayavya console[/green] http://{bind_host}:{bind_port}/")
    if resolved_token:
        console.print("  bearer token required")
    else:
        console.print("  [yellow]no token[/yellow] — bound to localhost only; set --token for shared hosts")
    uvicorn.run(application, host=bind_host, port=bind_port, reload=reload, log_level="warning")


# --------------------------------------------------------------------------- #
# Templates
# --------------------------------------------------------------------------- #

CONFIG_TEMPLATE = """\
# Vayavya configuration. Everything here is optional except a provider or a
# harness — one of them has to be able to run a phase.

# auto | api | harness:<name> | manual
backend: auto

default_profile: fast
# Optional per-campaign model override, e.g. a stronger model for validation.
# model: ""

providers:
  fast:
    type: openai_compat
    preset: deepseek
    api_key_env: DEEPSEEK_API_KEY

  # Any OpenAI-compatible vendor is a config entry, not a code change:
  # glm:     { type: openai_compat, preset: glm,   api_key_env: ZHIPUAI_API_KEY }
  # qwen:    { type: openai_compat, preset: qwen,  api_key_env: DASHSCOPE_API_KEY }
  # kimi:    { type: openai_compat, preset: kimi,  api_key_env: MOONSHOT_API_KEY }
  # grok:    { type: openai_compat, preset: grok,  api_key_env: XAI_API_KEY }
  # claude:  { type: anthropic, model: claude-sonnet-4-5, api_key_env: ANTHROPIC_API_KEY }
  # gemini:  { type: gemini, model: gemini-2.5-pro, api_key_env: GEMINI_API_KEY }
  # local:   { type: openai_compat, preset: ollama, model: qwen2.5:14b }
  # offline: { type: mock, script: [] }

loop:
  max_turns: 40
  max_total_tokens: 400000
  max_consecutive_denials: 5
  tool_timeout: 120

# Harnesses are command templates. Vayavya ships defaults for claude-code,
# codex, dsh, gemini-cli, hermes, ohmypi, aider, goose and crush; override or add
# your own here. {prompt}, {model} and {cwd} are substituted per run.
# harnesses:
#   my-harness:
#     command: my-agent
#     args: ["--prompt", "{prompt}"]
#     stdin: false
#     timeout: 900
#     supports_mcp: true

limits:
  max_workers: 2
  require_attestation: true

server:
  host: 127.0.0.1
  port: 8849

audit:
  directory: .vayavya/audit
sessions:
  directory: .vayavya/sessions
approvals:
  mode: ask
  timeout: 300
"""

SCOPE_TEMPLATE = """\
# Rules of engagement, enforced in code — not by asking the model to behave.
# Everything is deny-by-default: a target that is not listed here cannot be
# contacted, and no approval can override that.

engagement: my-program
client: My Programme
operator: me

targets:
  # Authorised domains. `*.example.com` covers subdomains only; list the apex
  # explicitly if it is in scope.
  domains:
    - "*.example.com"
    - "example.com"

  # URL-level scope, for programmes that authorise paths rather than hosts.
  # url_patterns:
  #   - "https://api.example.com/v1/*"

  networks: []
  hosts: []
  ports: []

  paths:
    - "."
  allow_shell: false

  # Exclusions always win, at host and path level.
  exclude_domains: []
  exclude_networks: []
  exclude_hosts: []
  exclude_paths: []

# passive | active-safe | intrusive | destructive
max_risk: active-safe

# An engagement without a validity window is an incident waiting to happen.
validity:
  until: "2030-01-01T00:00:00Z"
"""


def main() -> None:
    app()


if __name__ == "__main__":
    main()
