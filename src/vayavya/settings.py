"""Settings: one YAML file, layered over the vendored core config.

Two things live here that the core config does not know about:

* **Backends.** Which agent runtime drives a phase (`api`, `harness`, `manual`,
  or `auto`), and how each external harness CLI is invoked.
* **Vayavya's own state root.** `.vayavya/` next to the config file, so a run
  never writes into the directory it happens to be launched from out of habit.

Precedence, highest first: explicit CLI argument, environment variable, config
file, built-in default. The same rule as the core config, deliberately — a user
should not have to learn two precedence systems.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .core.config import Config
from .core.kernel.errors import ConfigError

CONFIG_NAME = "vayavya.yaml"
CONFIG_ENV = "VAYAVYA_CONFIG"
HOME_ENV = "VAYAVYA_HOME"

BACKEND_MODES = ("auto", "api", "harness", "manual")


# --------------------------------------------------------------------------- #
# Harness specs
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class HarnessSpec:
    """How to invoke one external agent CLI.

    `args` is a template: `{prompt}`, `{model}`, `{cwd}` are substituted per run.
    The prompt goes through `stdin` when that is set, which avoids every quoting
    problem a long multi-line prompt would otherwise create in an argv.
    """

    name: str
    command: str
    args: list[str] = field(default_factory=list)
    stdin: bool = False
    timeout: float = 900.0
    model: str = ""
    supports_mcp: bool = False
    env_passthrough: list[str] = field(default_factory=list)
    output: str = "text"          # "text" | "json" (single JSON object on stdout)

    @classmethod
    def from_dict(cls, name: str, raw: dict[str, Any]) -> HarnessSpec:
        if not raw.get("command"):
            raise ConfigError(f"harness {name!r} needs a `command`")
        args = raw.get("args") or []
        if not isinstance(args, list):
            raise ConfigError(f"harness {name!r}: `args` must be a list")
        return cls(
            name=name,
            command=str(raw["command"]),
            args=[str(item) for item in args],
            stdin=bool(raw.get("stdin", False)),
            timeout=float(raw.get("timeout", 900)),
            model=str(raw.get("model", "")),
            supports_mcp=bool(raw.get("supports_mcp", False)),
            env_passthrough=[str(item) for item in raw.get("env_passthrough") or []],
            output=str(raw.get("output", "text")),
        )

    def template(self, *, prompt: str, cwd: str) -> list[str]:
        """Substitute placeholders. The prompt is only ever passed as one argv
        element or via stdin — never concatenated into a string that a shell
        could re-split, since there is no shell involved at any point."""
        values = {"{prompt}": prompt, "{model}": self.model, "{cwd}": cwd}
        out = [self.command]
        for arg in self.args:
            rendered = arg
            for placeholder, value in values.items():
                rendered = rendered.replace(placeholder, value)
            out.append(rendered)
        return out


#: Harnesses Vayavya knows how to drive out of the box. Every one is a template,
#: not code, so a new harness is a config entry. These are *starting points*; the
#: CLI flags of these tools change, which is why `vayavya doctor` reports the
#: detected version rather than promising a specific flag set works forever.
DEFAULT_HARNESSES: dict[str, HarnessSpec] = {
    "claude-code": HarnessSpec(
        name="claude-code",
        command="claude",
        args=["-p", "--output-format", "text"],
        stdin=True,
        supports_mcp=True,
    ),
    "codex": HarnessSpec(
        name="codex",
        command="codex",
        args=["exec", "-"],
        stdin=True,
        supports_mcp=True,
    ),
    "dsh": HarnessSpec(
        name="dsh",
        command="dsh",
        args=["run", "{prompt}"],
        supports_mcp=True,
    ),
    "gemini-cli": HarnessSpec(
        name="gemini-cli",
        command="gemini",
        args=["-p", "{prompt}"],
        supports_mcp=True,
    ),
    "hermes": HarnessSpec(
        name="hermes",
        command="hermes",
        args=["{prompt}"],
    ),
    "ohmypi": HarnessSpec(
        name="ohmypi",
        command="ohmypi",
        args=["{prompt}"],
    ),
    "aider": HarnessSpec(
        name="aider",
        command="aider",
        args=["--message", "{prompt}", "--yes-always", "--no-auto-commits"],
    ),
    "goose": HarnessSpec(
        name="goose",
        command="goose",
        args=["run", "-t", "{prompt}"],
        supports_mcp=True,
    ),
    "crush": HarnessSpec(
        name="crush",
        command="crush",
        args=["run", "{prompt}"],
        supports_mcp=True,
    ),
}


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class Settings:
    """Resolved configuration for one invocation."""

    core: Config
    path: Path | None = None
    backend: str = "auto"
    provider_profile: str = ""
    model: str = ""
    harness_name: str = ""
    harnesses: dict[str, HarnessSpec] = field(default_factory=dict)
    max_workers: int = 2
    auditor_backend: str = ""
    server_host: str = "127.0.0.1"
    server_port: int = 8849
    #: Refuse network-capable tools unless the scope carries an attestation.
    require_attestation: bool = True
    #: Explicit binary paths, by Vayavya name (`httpx: C:\...\go\bin\httpx.exe`).
    #: A value may also be a list, which is treated as a command prefix (an
    #: interpreter plus a wrapper script). Config wins over PATH because one of
    #: these names collides with a Python console script on most developer machines.
    binaries: dict[str, object] = field(default_factory=dict)

    # -- derived paths ----------------------------------------------------- #

    @property
    def root(self) -> Path:
        return self.core.root

    @property
    def home(self) -> Path:
        override = os.environ.get(HOME_ENV)
        if override:
            return Path(override).expanduser()
        return self.core.audit_dir.parent

    @property
    def campaigns_dir(self) -> Path:
        return self.home / "campaigns"

    @property
    def audit_dir(self) -> Path:
        return self.core.audit_dir

    @property
    def findings_db(self) -> Path:
        return self.core.findings_db

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def load(cls, path: str | Path | None = None) -> Settings:
        explicit = Path(path) if path else None
        if explicit is None and os.environ.get(CONFIG_ENV):
            explicit = Path(os.environ[CONFIG_ENV])

        found = explicit or _discover()

        if found is not None and not found.exists():
            raise ConfigError(f"config file not found: {found}")

        if found is None:
            return cls(core=Config())

        raw = _read_yaml(found)
        # Resolve the config path before the core loader derives directories from
        # it: a relative `--config .tmp/demo/vayavya.yaml` otherwise produced a
        # relative state root, so the console and the CLI could disagree about
        # where a campaign lived depending on the working directory.
        core = Config.load(found.resolve())

        backend = str(raw.get("backend", "auto")).strip().lower()
        if backend not in BACKEND_MODES:
            raise ConfigError(
                f"unknown backend {backend!r}; choose one of {', '.join(BACKEND_MODES)}"
            )

        harnesses = dict(DEFAULT_HARNESSES)
        for name, spec in (raw.get("harnesses") or {}).items():
            harnesses[str(name)] = HarnessSpec.from_dict(str(name), spec or {})

        server = raw.get("server") or {}
        limits = raw.get("limits") or {}
        tool_section = raw.get("tools") or {}
        binaries: dict[str, object] = {}
        for name, path in (tool_section.get("binaries") or {}).items():
            if path is None:
                # Explicit null disables the capability.
                binaries[str(name)] = None
            elif isinstance(path, (list, tuple)):
                binaries[str(name)] = [str(item) for item in path]
            else:
                binaries[str(name)] = str(path)

        return cls(
            core=core,
            path=found,
            backend=backend,
            provider_profile=str(raw.get("default_profile", core.default_profile)),
            model=str(raw.get("model", "")),
            harness_name=str(raw.get("harness", "")),
            harnesses=harnesses,
            max_workers=max(1, min(int(limits.get("max_workers", 2)), 4)),
            auditor_backend=str(raw.get("auditor", {}).get("backend", "")),
            server_host=str(server.get("host", "127.0.0.1")),
            server_port=int(server.get("port", 8849)),
            require_attestation=bool(limits.get("require_attestation", True)),
            binaries=binaries,
        )

    # -- helpers ----------------------------------------------------------- #

    def profile(self, name: str | None = None):
        profile = name or self.provider_profile or self.core.default_profile
        return self.core.profile(profile)

    def harness(self, name: str | None = None) -> HarnessSpec | None:
        chosen = name or self.harness_name
        if chosen:
            return self.harnesses.get(chosen)
        return None


def _discover() -> Path | None:
    """Walk up from the current directory looking for `vayavya.yaml`.

    Same behaviour as a `.git` lookup: running a command in a subdirectory of an
    engagement should pick up that engagement's configuration, not silently fall
    back to defaults.
    """
    current = Path.cwd().resolve()
    for candidate in [current, *current.parents]:
        target = candidate / CONFIG_NAME
        if target.exists():
            return target
    return None


def _read_yaml(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"config root must be a mapping, got {type(data).__name__}")
    return data
