"""Skill packs: one canonical form, exported into harness-specific layouts.

The tests pin the two rules that make portability real: declared name must match
the directory (no three-way drift), and harness-specific constructs are rejected
rather than silently exported into a pack that only works in one place.
"""

from __future__ import annotations

import textwrap
from pathlib import Path

import pytest
import yaml

from vayavya.core.kernel.errors import ConfigError
from vayavya.skills.registry import export_skill, lint, load_library, load_skill

REPO = Path(__file__).resolve().parent.parent


def _skill_dir(root: Path, name: str, *, body: str = "# Recon\n\nRun `vayavya doctor`.\n",
               description: str = "A test skill.") -> Path:
    directory = root / name
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text(
        f"---\nname: {name}\ndescription: {description}\ntools:\n  - vayavya doctor\n---\n\n{body}",
        encoding="utf-8",
    )
    return directory


def test_repository_skill_library_loads_and_lints_clean():
    skills = load_library(REPO / "skills")
    assert skills, "expected at least one shipped skill"
    for skill in skills:
        assert skill.name == skill.path.parent.name
        assert lint(skill) == [], lint(skill)


def test_name_must_match_directory(tmp_path):
    directory = _skill_dir(tmp_path, "real-name")
    (directory / "SKILL.md").write_text(
        "---\nname: other-name\ndescription: x\n---\n\nvayavya doctor\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError) as captured:
        load_skill(directory)
    assert "does not match directory" in str(captured.value)


def test_missing_front_matter_is_a_clear_error(tmp_path):
    directory = tmp_path / "sloppy"
    directory.mkdir()
    (directory / "SKILL.md").write_text("# no front matter\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_skill(directory)


def test_missing_description_is_rejected(tmp_path):
    directory = tmp_path / "nodesc"
    directory.mkdir()
    (directory / "SKILL.md").write_text("---\nname: nodesc\n---\n\nvayavya doctor\n",
                                        encoding="utf-8")
    with pytest.raises(ConfigError):
        load_skill(directory)


def test_harness_specific_constructs_are_flagged(tmp_path):
    directory = _skill_dir(
        tmp_path,
        "claude-only",
        body="# Claude only\n\nallowed-tools: Bash\n\nRun with $ARGUMENTS here.\n",
    )
    issues = lint(load_skill(directory))
    assert any("Claude Code" in issue for issue in issues)
    assert any("$ARGUMENTS" in issue for issue in issues)


def test_skill_that_ignores_the_cli_is_flagged(tmp_path):
    directory = _skill_dir(tmp_path, "handwavy", body="# Do it\n\nJust figure it out.\n")
    issues = lint(load_skill(directory))
    assert any("never mentions the `vayavya` CLI" in issue for issue in issues)


def test_claude_export_layout(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    skill = load_skill(directory)
    files = export_skill(skill, "claude", tmp_path / "out")
    exported = tmp_path / "out" / "recon" / "skill.md"
    assert exported in files
    text = exported.read_text(encoding="utf-8")
    assert text.startswith("---\n")
    front = yaml.safe_load(text.split("---")[1])
    assert front["name"] == "recon"
    assert "description" in front
    # Claude skills carry no permission keys.
    assert "allowed-tools" not in front


def test_codex_export_layout_includes_agent_manifest(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    skill = load_skill(directory)
    files = export_skill(skill, "codex", tmp_path / "out")
    assert (tmp_path / "out" / "recon" / "SKILL.md").exists()
    manifest = tmp_path / "out" / "recon" / "agents" / "openai.yaml"
    assert manifest in files
    data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    assert data["interface"]["display_name"] == "Recon"
    assert "vayavya" in data["interface"]["default_prompt"]


def test_plain_export_is_a_single_markdown_file(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    skill = load_skill(directory)
    files = export_skill(skill, "plain", tmp_path / "out")
    assert files == [tmp_path / "out" / "recon.md"]
    text = files[0].read_text(encoding="utf-8")
    assert text.startswith("# Recon\n")
    assert "vayavya doctor" in text


def test_unknown_target_is_rejected(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    skill = load_skill(directory)
    with pytest.raises(ConfigError):
        export_skill(skill, "some-new-harness", tmp_path / "out")


def test_references_and_scripts_travel_with_the_skill(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    (directory / "references").mkdir()
    (directory / "references" / "notes.md").write_text("evidence", encoding="utf-8")
    skill = load_skill(directory)
    assert skill.references == ["references/notes.md"]
    export_skill(skill, "dsh", tmp_path / "out")
    assert (tmp_path / "out" / "recon" / "references" / "notes.md").exists()


def test_body_with_leading_front_matter_is_stripped(tmp_path):
    directory = _skill_dir(tmp_path / "src", "recon")
    skill = load_skill(directory)
    assert "name: recon" not in skill.body
    assert skill.body.startswith("# Recon")


def test_multiline_description_survives(tmp_path):
    directory = _skill_dir(
        tmp_path / "src",
        "recon",
        description="",
    )
    (directory / "SKILL.md").write_text(
        textwrap.dedent(
            """\
            ---
            name: recon
            description: >
              first line
              second line
            ---

            # Recon

            Run `vayavya doctor`.
            """
        ),
        encoding="utf-8",
    )
    skill = load_skill(directory)
    assert "first line second line" in skill.description
