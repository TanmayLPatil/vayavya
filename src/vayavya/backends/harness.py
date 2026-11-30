"""Harness backend: run a phase through any external agent CLI.

This is what makes Vayavya usable by someone who pays for Claude Code, Codex, DSH,
Gemini CLI, Hermes or Ohmypi rather than per-token API access — and equally usable
by someone with no subscription at all, because a harness is just a command
template in a config file.

The honest limitation, stated in the architecture rather than discovered later:
when a harness runs a phase, *its own* tool calls are not Vayavya's. It can read
files and run shell commands with whatever permissions it was launched with. So a
harness run is Tier B: Vayavya authorises the phase, constrains the working
directory, gives it no credentials it does not already have, and audits the exact
argv and exit code — but only the artifacts the harness leaves behind are
verifiable. Every artifact is then re-validated by the engine before it can become
a finding, which is why Tier B is a caveat and not a hole.
"""

from __future__ import annotations

import asyncio
import os
import shutil
import time
from pathlib import Path

from ..settings import HarnessSpec, Settings
from .base import Backend, PhaseOutcome, PhaseRequest

MAX_OUTPUT_CHARS = 200_000

#: Environment variables a harness may inherit. Deliberately small: a harness is
#: a separate program, and handing it every credential the operator's shell holds
#: would make the scope engine pointless. Anything else must be declared with
#: `env_passthrough` in the harness spec.
BASE_ENV_KEYS = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "TMP",
    "TEMP",
    "SYSTEMROOT",
    "COMSPEC",
    "LANG",
    "LC_ALL",
    "APPDATA",
    "LOCALAPPDATA",
)


class HarnessBackend(Backend):
    name = "harness"
    tier = "B"

    def __init__(self, settings: Settings, spec: HarnessSpec) -> None:
        self.settings = settings
        self.spec = spec
        self.name = f"harness:{spec.name}"

    # -- availability ------------------------------------------------------ #

    def resolved_command(self) -> str | None:
        command = self.spec.command
        found = shutil.which(command)
        if found:
            return found
        if Path(command).exists():
            return str(Path(command).resolve())
        return None

    def available(self) -> tuple[bool, str]:
        found = self.resolved_command()
        if not found:
            return False, f"{self.spec.command!r} not found on PATH"
        if self.spec.supports_mcp:
            return True, f"{found} (Tier B in prompt mode; MCP mode arrives with M4)"
        return True, f"{found} (Tier B: harness acts with its own tools)"

    # -- execution --------------------------------------------------------- #

    async def run(self, request: PhaseRequest) -> PhaseOutcome:
        found = self.resolved_command()
        if not found:
            return PhaseOutcome.failure(
                self.name, f"harness {self.spec.command!r} is not installed", status="blocked"
            )

        prompt = request.prompt_text()
        argv = self.spec.template(prompt=prompt, cwd=str(request.workspace.root))
        if argv and argv[0] == self.spec.command and found != self.spec.command:
            argv[0] = found

        if request.options.get("dry_run"):
            return PhaseOutcome(
                backend=self.name,
                ok=True,
                status="complete",
                summary="dry run: command not executed",
                detail=" ".join(argv[:8]),
                tier=self.tier,
            )

        # Output goes to files rather than pipes, for three reasons that all
        # bit the upstream project: a full pipe buffer deadlocks a chatty
        # scanner; asyncio's Windows transport needs named pipes, which
        # restricted sandboxes refuse (WinError 5); and a prompt written to disk
        # is exactly what an operator needs to inspect when a harness misbehaves.
        run_dir = _run_directory(request)
        prompt_path = run_dir / "prompt.md"
        prompt_path.write_text(prompt, encoding="utf-8")
        stdout_path = run_dir / "stdout.txt"
        stderr_path = run_dir / "stderr.txt"

        env = _environment(self.spec)
        started = time.monotonic()
        timed_out = False
        try:
            with open(prompt_path if self.spec.stdin else os.devnull, "rb") as stdin_handle:
                with open(stdout_path, "wb") as out_handle, open(stderr_path, "wb") as err_handle:
                    process = await asyncio.create_subprocess_exec(
                        *argv,
                        cwd=str(request.workspace.root),
                        env=env,
                        stdin=stdin_handle,
                        stdout=out_handle,
                        stderr=err_handle,
                    )
                    try:
                        # same reason as the process runner: wait_for cancels the
                        # wait, which on Windows never settles after a kill
                        wait_task = asyncio.ensure_future(process.wait())
                        _, pending = await asyncio.wait(
                            {wait_task}, timeout=self.spec.timeout
                        )
                        if pending:
                            timed_out = True
                            process.kill()
                        await wait_task
                    except asyncio.CancelledError:  # pragma: no cover
                        process.kill()
                        await process.wait()
                        raise
        except OSError as exc:
            return PhaseOutcome.failure(
                self.name,
                f"cannot start harness: {exc} "
                f"(command {found!r}; if this is a sandbox restriction, run the "
                f"harness outside it or use the api backend)",
            )

        elapsed = time.monotonic() - started
        out = _read(stdout_path, MAX_OUTPUT_CHARS)
        err = _read(stderr_path, 4000)
        code = process.returncode or 0

        if timed_out:
            self._record(request, argv, -1, elapsed, out, run_dir)
            return PhaseOutcome(
                backend=self.name,
                ok=False,
                status="paused",
                summary=f"harness timed out after {self.spec.timeout:.0f}s",
                error=f"timeout after {self.spec.timeout:.0f}s",
                final_text=out,
                artifacts=_artifacts(request),
                tier=self.tier,
                detail=f"{_rel(request, run_dir)} (killed)",
            )

        result = PhaseOutcome(
            backend=self.name,
            ok=code == 0,
            status="complete" if code == 0 else "error",
            summary=out.strip()[:2000],
            final_text=out,
            artifacts=_artifacts(request),
            error="" if code == 0 else (err.strip() or f"exit code {code}"),
            tier=self.tier,
            detail=f"exit={code} elapsed={elapsed:.0f}s run={_rel(request, run_dir)}",
        )
        self._record(request, argv, code, elapsed, out, run_dir)
        return result

    def _record(
        self,
        request: PhaseRequest,
        argv: list[str],
        code: int,
        elapsed: float,
        output: str,
        run_dir: Path,
    ) -> None:
        """Record the invocation in the campaign's phase ledger.

        Not the hash-chained audit log: that is reserved for calls Vayavya made
        itself. This is the honest record of what was *delegated*, which the report
        cites as Tier B evidence.
        """
        try:
            request.workspace.append_jsonl(
                "logs/harness.jsonl",
                {
                    "phase": request.phase_id,
                    "harness": self.spec.name,
                    "command": argv[0],
                    "argv": argv[1:8],
                    "exit_code": code,
                    "elapsed_s": round(elapsed, 1),
                    "stdout_chars": len(output),
                    "prompt": _rel(request, run_dir / "prompt.md"),
                    "stdout": _rel(request, run_dir / "stdout.txt"),
                    "tier": self.tier,
                },
            )
        except Exception:  # noqa: BLE001 - never fail a phase for a log write
            pass


def _artifacts(request: PhaseRequest) -> list[str]:
    return [artifact.path for artifact in request.workspace.list_artifacts()]


def _run_directory(request: PhaseRequest) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    run_dir = request.workspace.path("logs", "harness", f"{request.phase_id}-{stamp}")
    run_dir.mkdir(parents=True, exist_ok=True)
    return run_dir


def _rel(request: PhaseRequest, path: Path) -> str:
    try:
        return request.workspace.relative(path)
    except ValueError:
        return str(path)


def _read(path: Path, limit: int) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data.decode("utf-8", "replace")[:limit]


def _environment(spec: HarnessSpec) -> dict[str, str]:
    env: dict[str, str] = {}
    for key in BASE_ENV_KEYS:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    for key in spec.env_passthrough:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env
