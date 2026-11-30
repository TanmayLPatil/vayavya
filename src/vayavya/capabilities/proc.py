"""Process runner: how Vayavya executes external scanners.

Three decisions here are the difference between a scanner wrapper that works and
one that quietly corrupts results:

1. **File-based stdio, not pipes.** asyncio's Windows transport needs named pipes,
   which restricted sandboxes refuse (`WinError 5`), and a chatty scanner filling a
   pipe buffer deadlocks. Output goes to files in the workspace, which also makes
   every scan reproducible and inspectable afterwards.
2. **argv arrays, never a shell.** A scanner argument built by string
   interpolation is a command-injection primitive, and the input (hostnames, URLs)
   is attacker-influenced by definition.
3. **A missing binary is a recorded capability gap, not an exception.** A phase
   that could not run a scanner must say so; it must never look like a phase that
   ran and found nothing.

The runner does not filter results. Scope filtering belongs to the capability that
understands what the output *means* — a hostname for subfinder, a URL for httpx —
so it happens in `recon.py`, where the semantics are known.
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..campaign.workspace import Workspace
from ..settings import Settings
from .binaries import Binary, resolve

MAX_OUTPUT_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT = 300.0

#: Only these environment variables reach a scanner. ProjectDiscovery tools read
#: config from the user profile, which is fine; they do not need API keys, and a
#: scanner that inherited `AWS_SECRET_ACCESS_KEY` could leak it into a request.
ENV_ALLOWLIST = (
    "PATH",
    "HOME",
    "USERPROFILE",
    "TMP",
    "TEMP",
    "SYSTEMROOT",
    "COMSPEC",
    "APPDATA",
    "LOCALAPPDATA",
    "LANG",
    "LC_ALL",
)


@dataclass(slots=True)
class ProcResult:
    """What happened when a binary ran. Never raises for an expected failure."""

    binary: str
    command: str
    argv: list[str]
    exit_code: int
    stdout: str
    stderr: str
    duration_ms: int
    stdout_sha256: str = ""
    run_dir: str = ""
    timed_out: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and not self.timed_out and self.exit_code == 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "binary": self.binary,
            "command": self.command,
            "argv": self.argv,
            "exit_code": self.exit_code,
            "duration_ms": self.duration_ms,
            "stdout_sha256": self.stdout_sha256,
            "stdout_chars": len(self.stdout),
            "run_dir": self.run_dir,
            "timed_out": self.timed_out,
            "error": self.error,
        }


class ProcRunner:
    """Runs allowlisted binaries inside a workspace."""

    def __init__(
        self,
        workspace: Workspace,
        settings: Settings | None = None,
        *,
        timeout: float = DEFAULT_TIMEOUT,
        max_output: int = MAX_OUTPUT_BYTES,
    ) -> None:
        self.workspace = workspace
        self.settings = settings
        self.timeout = timeout
        self.max_output = max_output

    def binary(self, name: str) -> Binary:
        return resolve(name, self.settings)

    async def run(
        self,
        name: str,
        args: list[str],
        *,
        stdin_text: str = "",
        timeout: float | None = None,
    ) -> ProcResult:
        binary = self.binary(name)
        if binary.path is None:
            return ProcResult(
                binary=name,
                command=name,
                argv=list(args),
                exit_code=-1,
                stdout="",
                stderr="",
                duration_ms=0,
                error=binary.note or f"{name} is not installed",
            )

        run_dir = _run_directory(self.workspace, name)
        stdin_path = run_dir / "stdin.txt"
        stdout_path = run_dir / "stdout.txt"
        stderr_path = run_dir / "stderr.txt"
        stdin_path.write_text(stdin_text, encoding="utf-8")

        argv = binary.argv(list(args))
        started = time.monotonic()
        timed_out = False
        try:
            with open(stdin_path, "rb") as stdin_handle, open(
                stdout_path, "wb"
            ) as out_handle, open(stderr_path, "wb") as err_handle:
                process = await asyncio.create_subprocess_exec(
                    *argv,
                    cwd=str(self.workspace.root),
                    env=_environment(),
                    stdin=stdin_handle,
                    stdout=out_handle,
                    stderr=err_handle,
                )
                try:
                    # `asyncio.wait_for(process.wait(), …)` looks equivalent and is
                    # not: on timeout it *cancels* the wait coroutine, and on Windows
                    # a cancelled Proactor wait never settles again — the follow-up
                    # `await process.wait()` hangs forever. `asyncio.wait` leaves the
                    # task running, so killing the process still completes it.
                    wait_task = asyncio.ensure_future(process.wait())
                    _, pending = await asyncio.wait(
                        {wait_task}, timeout=timeout or self.timeout
                    )
                    if pending:
                        timed_out = True
                        process.kill()
                    await wait_task
                except asyncio.CancelledError:  # pragma: no cover - shutdown path
                    process.kill()
                    await process.wait()
                    raise
        except OSError as exc:
            return ProcResult(
                binary=name,
                command=binary.command,
                argv=argv[1:],
                exit_code=-1,
                stdout="",
                stderr="",
                duration_ms=int((time.monotonic() - started) * 1000),
                run_dir=self.workspace.relative(run_dir),
                error=(
                    f"cannot start {name}: {exc}. If this is a sandbox restriction, "
                    "the capability is unavailable in this environment."
                ),
            )

        duration_ms = int((time.monotonic() - started) * 1000)
        stdout_text = _read(stdout_path, self.max_output)
        stderr_text = _read(stderr_path, 4000)
        result = ProcResult(
            binary=name,
            command=binary.command,
            argv=argv[1:],
            exit_code=process.returncode or 0,
            stdout=stdout_text,
            stderr=stderr_text,
            duration_ms=duration_ms,
            stdout_sha256=hashlib.sha256(stdout_text.encode("utf-8", "replace")).hexdigest(),
            run_dir=self.workspace.relative(run_dir),
            timed_out=timed_out,
            error=f"timed out after {timeout or self.timeout:.0f}s" if timed_out else "",
        )
        self._record(result)
        return result

    # -- ledger ------------------------------------------------------------ #

    def _record(self, result: ProcResult) -> None:
        """Append the invocation to the campaign's process ledger.

        Separate from the hash-chained audit log: that records calls Vayavya's own
        agent loop made. This records deterministic tooling, which the report cites
        as evidence of *how* a finding was reached.
        """
        try:
            self.workspace.append_jsonl("logs/proc.jsonl", result.to_dict())
        except Exception:  # noqa: BLE001 - never fail a scan for a log write
            pass


def _run_directory(workspace: Workspace, name: str) -> Path:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    directory = workspace.path("logs", "proc", f"{name}-{stamp}")
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def _environment() -> dict[str, str]:
    env: dict[str, str] = {}
    for key in ENV_ALLOWLIST:
        value = os.environ.get(key)
        if value is not None:
            env[key] = value
    return env


def _read(path: Path, limit: int) -> str:
    try:
        data = path.read_bytes()
    except OSError:
        return ""
    return data[:limit].decode("utf-8", "replace")
