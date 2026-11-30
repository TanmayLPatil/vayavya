"""Configuration.

One YAML file plus environment variables, with a strict precedence:

    explicit argument  >  environment variable  >  config file  >  default

Providers are declared by type, so adding a vendor is a config edit. The
`profiles` map lets a single config express "fast", "deep", and "local" without
duplicating the rest of the file.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .kernel.errors import ConfigError


DEFAULT_CONFIG_NAME = "vayavya.yaml"

DEFAULT_CONFIG_TEMPLATE = """\
# Vayavya configuration
# Everything here is optional; sensible defaults apply.

default_profile: fast

providers:
  fast:
    type: openai_compat
    preset: deepseek            # deepseek | openai | groq | openrouter | ollama ...
    # Checked against api-docs.deepseek.com this release: the documented models are
    # deepseek-flash and deepseek-v4-pro. Model ids change without notice, so if
    # this one 404s, run `vayavya doctor --live` and read the provider's error.
    model: deepseek-flash
    api_key_env: DEEPSEEK_API_KEY

  # A second profile proves the point: same kernel, different vendor.
  # claude:
  #   type: anthropic
  #   model: claude-sonnet-4-20250514
  #   api_key_env: ANTHROPIC_API_KEY

  # Anything that only does text completion. Wraps another provider.
  # local-text:
  #   type: text_protocol
  #   base_profile: fast

loop:
  max_turns: 40
  max_total_tokens: 400000
  max_consecutive_denials: 5
  tool_timeout: 120

audit:
  directory: .vayavya/audit

sessions:
  directory: .vayavya/sessions

approvals:
  # deny | ask | allow  — "deny" is the safe default for unattended runs
  mode: ask
  timeout: 300
"""


@dataclass(slots=True)
class ProviderConfig:
    name: str
    type: str = "openai_compat"
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    api_key_env: str = ""
    preset: str = ""
    base_profile: str = ""       # for text_protocol wrappers
    max_tokens: int = 8192
    timeout: float = 120.0
    extra: dict[str, Any] = field(default_factory=dict)

    #: Scripted turns for `type: mock` only.
    #:
    #: Each entry is an assistant text string, or a dict like
    #: ``{"text": "...", "tool_calls": [{"name": "tcp_scan", "arguments": {...}}]}``.
    #: This exists so the *server* can be exercised end to end — approval prompts,
    #: tool execution, findings — without a provider key. The mock provider is
    #: already the offline path; leaving it unscriptable meant the interactive loop
    #: could not be tested through HTTP at all.
    #:
    #: It grants no authority: a scripted tool call still passes through scope,
    #: policy, and approval exactly like a model's.
    script: list[Any] = field(default_factory=list)

    def resolve_api_key(self) -> str:
        if self.api_key:
            return self.api_key
        if self.api_key_env:
            return os.environ.get(self.api_key_env, "")
        return ""

    @classmethod
    def from_dict(cls, name: str, raw: dict[str, Any]) -> ProviderConfig:
        script = raw.get("script") or []
        if not isinstance(script, list):
            raise ConfigError(
                f"provider {name!r}: `script` must be a list of turns, got "
                f"{type(script).__name__}"
            )
        return cls(
            name=name,
            type=raw.get("type", "openai_compat"),
            model=raw.get("model", ""),
            base_url=raw.get("base_url", ""),
            api_key=raw.get("api_key", ""),
            api_key_env=raw.get("api_key_env", ""),
            preset=raw.get("preset", ""),
            base_profile=raw.get("base_profile", ""),
            max_tokens=int(raw.get("max_tokens", 8192)),
            timeout=float(raw.get("timeout", 120.0)),
            script=list(script),
            extra={
                k: v
                for k, v in raw.items()
                if k
                not in {
                    "type", "model", "base_url", "api_key", "api_key_env",
                    "preset", "base_profile", "max_tokens", "timeout", "script",
                }
            },
        )


@dataclass(slots=True)
class LoopSettings:
    max_turns: int = 40
    max_total_tokens: int = 400_000
    max_consecutive_denials: int = 5
    tool_timeout: float = 120.0

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LoopSettings:
        return cls(
            max_turns=int(raw.get("max_turns", 40)),
            max_total_tokens=int(raw.get("max_total_tokens", 400_000)),
            max_consecutive_denials=int(raw.get("max_consecutive_denials", 5)),
            tool_timeout=float(raw.get("tool_timeout", 120.0)),
        )


@dataclass(slots=True)
class Config:
    default_profile: str = "fast"
    providers: dict[str, ProviderConfig] = field(default_factory=dict)
    loop: LoopSettings = field(default_factory=LoopSettings)
    audit_dir: Path = field(default_factory=lambda: Path(".vayavya/audit"))
    sessions_dir: Path = field(default_factory=lambda: Path(".vayavya/sessions"))
    approval_mode: str = "ask"
    approval_timeout: float = 300.0
    root: Path = field(default_factory=Path.cwd)

    #: Treat tool output as untrusted data before it reaches the model.
    #:
    #: On by default and should stay on. This is an agent whose job is to read
    #: documents written by attackers — every tool result is an injection channel
    #: into its own context. Turning it off is a deliberate downgrade, useful only
    #: when comparing raw against sanitised output.
    ingress_enabled: bool = True
    #: Remove Unicode tag characters, zero-width joiners and bidi overrides.
    ingress_strip_invisible: bool = True
    #: Flag instruction-shaped text in tool output. Heuristic; the wrapper is the
    #: real defence, this only raises the operator's attention.
    ingress_detect: bool = True

    # -- loading ----------------------------------------------------------- #

    @classmethod
    def load(cls, path: str | Path | None = None) -> Config:
        """Load config, falling back to defaults when no file exists.

        A missing config is not an error: `vayavya` should start, explain what
        is unconfigured, and let the operator fix it interactively.
        """
        if path is None:
            candidate = Path.cwd() / DEFAULT_CONFIG_NAME
            if not candidate.exists():
                return cls()
            path = candidate

        path = Path(path)
        if not path.exists():
            raise ConfigError(f"config file not found: {path}")

        try:
            raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"invalid YAML in {path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise ConfigError(f"config root must be a mapping, got {type(raw).__name__}")

        providers = {
            name: ProviderConfig.from_dict(name, spec or {})
            for name, spec in (raw.get("providers") or {}).items()
        }

        audit = raw.get("audit") or {}
        sessions = raw.get("sessions") or {}
        approvals = raw.get("approvals") or {}

        root = path.parent

        return cls(
            default_profile=raw.get("default_profile", "fast"),
            providers=providers,
            loop=LoopSettings.from_dict(raw.get("loop") or {}),
            audit_dir=root / audit.get("directory", ".vayavya/audit"),
            sessions_dir=root / sessions.get("directory", ".vayavya/sessions"),
            approval_mode=approvals.get("mode", "ask"),
            approval_timeout=float(approvals.get("timeout", 300)),
            root=root,
        )

    # -- helpers ----------------------------------------------------------- #

    @property
    def findings_db(self) -> Path:
        """Path to the findings database.

        Derived here rather than at each call site. Three modules previously
        computed `audit_dir.parent / "findings.db"` independently, which meant a
        config whose audit directory was customised could produce a report
        reading a different database than the one the agent wrote to. One
        definition prevents that class of bug entirely.
        """
        return self.audit_dir.parent / "findings.db"

    def profile(self, name: str | None = None) -> ProviderConfig:
        target = name or self.default_profile
        if target not in self.providers:
            available = ", ".join(sorted(self.providers)) or "<none>"
            raise ConfigError(
                f"unknown provider profile {target!r}; available: {available}. "
                f"Create one with 'vayavya init'."
            )
        return self.providers[target]

    def has_providers(self) -> bool:
        return bool(self.providers)


def write_default_config(directory: str | Path) -> Path:
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / DEFAULT_CONFIG_NAME
    if path.exists():
        raise ConfigError(f"config already exists: {path}")
    path.write_text(DEFAULT_CONFIG_TEMPLATE, encoding="utf-8")
    return path
