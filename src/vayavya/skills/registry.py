"""Skill packs: one source of truth, many harness formats.

A skill here is a plain Markdown document with a small front-matter block. What
makes it portable is not the format — it is a rule: **a skill calls the `vayavya`
CLI, never a harness-native tool.** `Bash(...)`, `subagent_type:`, `$ARGUMENTS`
and friends are Claude-Code-specific; a skill that uses them is unusable in Codex,
DSH, Hermes or a bare terminal. The loader therefore rejects those constructs
instead of quietly producing a pack that only works in one place — which is
exactly the portability debt visible in the source material this system learned
from.

The canonical layout is also deliberately strict about naming: the declared `name`
must equal the directory name. Three-way name drift (directory, declared name,
invocation string) is a silent-failure generator, and it costs one line to prevent.
"""

from __future__ import annotations

import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

import yaml

from ..core.kernel.errors import ConfigError

FRONT_MATTER = re.compile(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", re.DOTALL)

#: Constructs that tie a skill to one harness. Each entry is (pattern, why).
NON_PORTABLE_PATTERNS: list[tuple[str, str]] = [
    (r"\ballowed-tools\s*:", "Claude Code slash-command front matter"),
    (r"\bsubagent_type\s*:", "Claude Code subagent dispatch"),
    (r"\$ARGUMENTS\b", "Claude Code argument interpolation"),
    (r"\bBash\(", "Claude Code permission syntax"),
    (r"/opt/homebrew/", "macOS Homebrew path"),
    (r"\bC:\\\\Users\\\\", "hard-coded Windows user path"),
]


@dataclass(slots=True)
class Skill:
    name: str
    description: str
    body: str
    path: Path
    tools: list[str] = field(default_factory=list)
    args: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)

    @property
    def display_name(self) -> str:
        for line in self.body.splitlines():
            stripped = line.strip()
            if stripped.startswith("# "):
                return stripped[2:].strip()
        return self.name.replace("-", " ").title()

    def front_matter(self) -> dict[str, object]:
        data: dict[str, object] = {"name": self.name, "description": self.description}
        if self.tools:
            data["tools"] = self.tools
        return data

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "description": self.description,
            "display_name": self.display_name,
            "path": str(self.path),
            "references": self.references,
            "scripts": self.scripts,
        }


def load_skill(directory: Path) -> Skill:
    """Load one skill directory. Raises ConfigError with a precise reason."""
    candidates = [directory / "SKILL.md", directory / "skill.md"]
    source = next((path for path in candidates if path.exists()), None)
    if source is None:
        raise ConfigError(f"{directory}: no SKILL.md or skill.md")

    text = source.read_text(encoding="utf-8")
    match = FRONT_MATTER.match(text)
    if not match:
        raise ConfigError(f"{source}: missing front matter block")

    try:
        data = yaml.safe_load(match.group(1)) or {}
    except yaml.YAMLError as exc:
        raise ConfigError(f"{source}: invalid front matter: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"{source}: front matter must be a mapping")

    name = str(data.get("name") or "").strip()
    description = str(data.get("description") or "").strip()
    if not name:
        raise ConfigError(f"{source}: missing `name`")
    if not description:
        raise ConfigError(f"{source}: missing `description`")
    if name != directory.name:
        raise ConfigError(
            f"{source}: declared name {name!r} does not match directory "
            f"{directory.name!r}; rename one so lookups cannot drift"
        )

    tools = _as_list(data.get("tools"))
    args = _as_list(data.get("args"))
    references = _files_under(directory / "references")
    scripts = _files_under(directory / "scripts")

    return Skill(
        name=name,
        description=description,
        body=match.group(2).strip() + "\n",
        path=source,
        tools=tools,
        args=args,
        references=references,
        scripts=scripts,
    )


def load_library(root: Path) -> list[Skill]:
    """Load every skill directory under `root`, sorted by name."""
    if not root.exists():
        return []
    skills: list[Skill] = []
    for entry in sorted(root.iterdir()):
        if not entry.is_dir():
            continue
        if not any((entry / name).exists() for name in ("SKILL.md", "skill.md")):
            continue
        skills.append(load_skill(entry))
    return skills


def lint(skill: Skill) -> list[str]:
    """Portability problems that would make this skill harness-specific."""
    issues: list[str] = []
    blob = skill.body
    for pattern, why in NON_PORTABLE_PATTERNS:
        if re.search(pattern, blob):
            issues.append(f"{skill.name}: contains {why} ({pattern})")
    if "vayavya" not in blob:
        issues.append(
            f"{skill.name}: never mentions the `vayavya` CLI, so it cannot be "
            "portable across harnesses"
        )
    return issues


def export_skill(skill: Skill, target: str, out_dir: Path) -> list[Path]:
    """Write one skill in a harness's expected layout. Returns files written."""
    target = target.lower()
    if target == "claude":
        return _export(skill, out_dir, directory=skill.name, filename="skill.md",
                       front_matter=skill.front_matter())
    if target in ("codex", "dsh"):
        files = _export(
            skill, out_dir, directory=skill.name, filename="SKILL.md",
            front_matter=skill.front_matter(),
        )
        if target == "codex":
            agents = out_dir / skill.name / "agents"
            agents.mkdir(parents=True, exist_ok=True)
            manifest = agents / "openai.yaml"
            manifest.write_text(
                yaml.safe_dump(
                    {
                        "interface": {
                            "display_name": skill.display_name,
                            "short_description": skill.description[:120],
                            "default_prompt": (
                                f"Use ${skill.name} and follow its steps exactly, "
                                "calling the vayavya CLI for every action."
                            ),
                        }
                    },
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
            files.append(manifest)
        return files
    if target == "plain":
        out_dir.mkdir(parents=True, exist_ok=True)
        destination = out_dir / f"{skill.name}.md"
        destination.write_text(
            f"# {skill.display_name}\n\n{skill.description}\n\n{skill.body}",
            encoding="utf-8",
        )
        return [destination]
    raise ConfigError(
        f"unknown skill target {target!r}; use claude, codex, dsh, or plain"
    )


def _export(
    skill: Skill, out_dir: Path, *, directory: str, filename: str, front_matter: dict[str, object]
) -> list[Path]:
    target = out_dir / directory
    target.mkdir(parents=True, exist_ok=True)
    header = yaml.safe_dump(front_matter, sort_keys=False, allow_unicode=True)
    destination = target / filename
    destination.write_text(f"---\n{header}---\n\n{skill.body}", encoding="utf-8")
    written = [destination]

    for subdir in ("references", "scripts"):
        source_dir = skill.path.parent / subdir
        if source_dir.exists():
            shutil.copytree(source_dir, target / subdir, dirs_exist_ok=True)
            written.extend(sorted(path for path in (target / subdir).rglob("*") if path.is_file()))
    return written


def _as_list(value: object) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, Iterable):
        return [str(item) for item in value]
    return [str(value)]


def _files_under(directory: Path) -> list[str]:
    if not directory.exists():
        return []
    return sorted(
        str(path.relative_to(directory.parent)).replace("\\", "/")
        for path in directory.rglob("*")
        if path.is_file()
    )
