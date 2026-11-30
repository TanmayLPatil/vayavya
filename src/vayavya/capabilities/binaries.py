"""Binary discovery, with the one collision that matters handled explicitly.

`httpx` is both a Python HTTP client and ProjectDiscovery's HTTP prober. On a
machine with a virtualenv on PATH, `shutil.which("httpx")` returns the Python
package's console script, which then gets called with prober flags and fails in a
way that looks like the target is broken. So resolution is by explicit
preference order, and every result carries where it came from.

A missing binary is never fatal here. It becomes a recorded capability gap, which
is the difference between "this phase tested less than it claimed" and a stack
trace.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

from ..settings import Settings


@dataclass(slots=True)
class Binary:
    name: str
    path: Path | None
    source: str
    note: str = ""
    #: What to prepend to the tool's arguments. Usually one executable path, but a
    #: config-declared override may be a command *prefix* — e.g. an interpreter
    #: plus a wrapper script — which is how a test can stand in for a real scanner
    #: and how an operator can run a scanner behind a launcher.
    prefix: list[str] = field(default_factory=list)

    @property
    def found(self) -> bool:
        return self.path is not None

    @property
    def command(self) -> str:
        return self.prefix[0] if self.prefix else self.name

    def argv(self, args: list[str]) -> list[str]:
        return [*self.prefix, *args]

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "found": self.found,
            "path": str(self.path) if self.path else "",
            "source": self.source,
            "prefix": self.prefix,
            "note": self.note,
        }


#: Binaries a campaign can use. Names are Vayavya's vocabulary; `candidates`
#: are the executables that may provide them.
CATALOGUE: dict[str, tuple[str, ...]] = {
    "subfinder": ("subfinder",),
    "assetfinder": ("assetfinder",),
    "alterx": ("alterx",),
    "dnsx": ("dnsx",),
    "httpx": ("httpx",),
    "nuclei": ("nuclei",),
    "naabu": ("naabu",),
    "katana": ("katana",),
    "gau": ("gau",),
    "waybackurls": ("waybackurls",),
    "ffuf": ("ffuf",),
    "feroxbuster": ("feroxbuster",),
    "tlsx": ("tlsx",),
    "dalfox": ("dalfox",),
    "waymore": ("waymore",),
}

#: Executables whose name collides with something else on a developer machine.
AMBIGUOUS = {"httpx"}

PYTHON_SCRIPT_MARKERS = ("site-packages", "\\scripts\\", "/scripts/", ".venv", "venv")


def resolve(name: str, settings: Settings | None = None) -> Binary:
    """Find one binary, preferring the paths that actually work.

    Two escape hatches matter more than they look:

    * An explicit `None` in `tools.binaries` **disables** the capability. Without
      it there was no way to say "do not run this scanner", and a test that meant
      "binary missing" silently executed the real ProjectDiscovery nuclei against
      a live URL because the tool happened to be installed.
    * `VAYAVYA_DISABLE_DISCOVERY=1` ignores PATH and the Go toolchain entirely, so
      a test suite can never reach a real scanner by accident.
    """
    overrides: dict[str, object] = {}
    if settings is not None:
        overrides = getattr(settings, "binaries", None) or {}

    if name in overrides and overrides[name] is None:
        return Binary(name, None, "config", f"{name} is disabled in vayavya.yaml")

    override = overrides.get(name)
    if override is not None:
        # A list is a command prefix (interpreter + wrapper script); a string is a
        # path. Both are operator-controlled config, so both are trusted at the
        # same level as the file itself.
        parts = [str(item) for item in override] if isinstance(override, (list, tuple)) else [str(override)]
        if not parts:
            return Binary(name, None, "config", f"empty binary override for {name}")
        first = Path(parts[0]).expanduser()
        if len(parts) == 1 and not first.exists():
            return Binary(name, None, "config", f"configured path does not exist: {first}")
        return Binary(name, first, "config", prefix=parts)

    if os.environ.get("VAYAVYA_DISABLE_DISCOVERY") == "1":
        return Binary(
            name, None, "disabled", f"discovery disabled by environment; {name} not available"
        )

    candidates = CATALOGUE.get(name, (name,))
    home = Path(os.environ.get("USERPROFILE") or os.environ.get("HOME") or "~")

    # Local Go toolchains first: that is where the ProjectDiscovery suite lives and
    # it never collides with a Python console script.
    for candidate in candidates:
        for suffix in (".exe", ""):
            local = home / "go" / "bin" / f"{candidate}{suffix}"
            if local.exists():
                return Binary(name, local, "go/bin", prefix=[str(local)])

    for candidate in candidates:
        found = shutil.which(candidate)
        if not found:
            continue
        lowered = found.lower().replace("/", "\\")
        if name in AMBIGUOUS and any(marker in lowered for marker in PYTHON_SCRIPT_MARKERS):
            return Binary(
                name,
                None,
                "path",
                f"refusing {found}: it is a Python console script, not the "
                f"ProjectDiscovery prober. Install it with `go install` or set "
                f"tools.binaries.{name} in vayavya.yaml",
            )
        return Binary(name, Path(found), "PATH", prefix=[found])

    return Binary(name, None, "none", f"{name} is not installed")


def resolve_all(settings: Settings | None = None) -> dict[str, Binary]:
    return {name: resolve(name, settings) for name in CATALOGUE}


def chrome() -> Path | None:
    candidates = [
        Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
        Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        Path("/usr/bin/google-chrome"),
        Path("/usr/bin/chromium"),
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None
