"""One command that runs every gate. Use this before calling a milestone done.

Static analysis is here for the same reason it earns its place in the upstream
project: a lint rule found a `file://` read that bypassed the tool bus, scope and
policy gate entirely, while every unit test stayed green. That class of defect is
invisible from reading the diff, which is exactly what a gate is for.

    python scripts/check.py              # lint + types + tests
    python scripts/check.py --lint       # lint only
    python scripts/check.py --types      # types only
    python scripts/check.py --tests      # tests only
    python scripts/check.py --vendor     # verify the vendored core is unmodified
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _safe_print(message: str) -> None:
    """Print without ever failing on the console's encoding.

    A failing test can quote arbitrary bytes. On a legacy codepage, `print` of a
    mojibake marker raises and hides the real failure behind an encoding traceback.
    """
    try:
        print(message)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "utf-8"
        sys.stdout.write(
            message.encode(encoding, errors="backslashreplace").decode(encoding) + "\n"
        )


def _run(label: str, argv: list[str], *, env: dict | None = None) -> bool:
    _safe_print(f"\n=== {label} ===")
    completed = subprocess.run(
        argv, cwd=REPO, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env,
    )
    output = (completed.stdout + completed.stderr).strip()
    if completed.returncode == 0:
        tail = output.splitlines()[-1] if output else "ok"
        _safe_print(f"PASS  {tail}")
        return True
    _safe_print("FAIL")
    _safe_print(output[-6000:])
    return False


def main() -> int:
    import os

    args = set(sys.argv[1:])
    run_all = not args
    run_lint = run_all or "--lint" in args
    run_types = run_all or "--types" in args
    run_tests = run_all or "--tests" in args
    run_vendor = run_all or "--vendor" in args

    env = {**os.environ, "PYTHONPATH": str(REPO / "src")}
    failures: list[str] = []

    def tool_path(name: str) -> Path | None:
        for venv_root in (REPO / ".venv", REPO.parent / ".venv"):
            for candidate in (
                venv_root / "Scripts" / f"{name}.exe",
                venv_root / "bin" / name,
            ):
                if candidate.exists():
                    return candidate
        for candidate in (
            Path(sys.executable).parent / f"{name}.exe",
            Path(sys.executable).parent / name,
        ):
            if candidate.exists():
                return candidate
        return None

    def project_python() -> str:
        """Prefer a project venv over whichever Python invoked this script.

        A user who runs `python scripts/check.py` from the system interpreter should
        not have to remember to activate .venv first; the gate is supposed to be one
        command, not a setup ritual. Both the repo's own .venv and a shared
        workspace-level .venv (where this checkout lives) are accepted.
        """
        for venv_root in (REPO / ".venv", REPO.parent / ".venv"):
            for candidate in (
                venv_root / "Scripts" / "python.exe",
                venv_root / "bin" / "python",
            ):
                if candidate.exists():
                    return str(candidate)
        return sys.executable

    python = project_python()

    if run_vendor:
        if not _run("vendor", [python, str(REPO / "scripts" / "vendor_core.py"), "--check"]):
            failures.append("vendor")

    if run_lint:
        ruff = tool_path("ruff")
        if ruff:
            if not _run("lint (ruff)", [str(ruff), "check", "src", "tests"]):
                failures.append("lint")
        else:
            _safe_print("\n=== lint ===\nSKIP  ruff not installed (pip install ruff)")

    if run_types:
        mypy = tool_path("mypy")
        if mypy:
            if not _run("types (mypy)", [str(mypy), "--no-error-summary"], env=env):
                failures.append("types")
        else:
            _safe_print("\n=== types ===\nSKIP  mypy not installed (pip install mypy)")

    if run_tests:
        if not _run("tests", [python, "-m", "pytest", "tests", "-q"], env=env):
            failures.append("tests")

    _safe_print("")
    if failures:
        _safe_print(f"FAILED: {', '.join(failures)}")
        return 1
    _safe_print("All gates passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
