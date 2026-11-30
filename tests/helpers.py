"""Shared test helpers.

Kept out of `conftest.py` on purpose: that file is a vendored copy from the
upstream project and is regenerated, so local fixtures must not live there.
"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

from vayavya.campaign.workspace import Workspace
from vayavya.settings import CONFIG_NAME, Settings


def write_config(tmp_path: Path, body: str) -> Settings:
    """Write a vayavya.yaml and load Settings from it."""
    path = tmp_path / CONFIG_NAME
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return Settings.load(path)


MOCK_CONFIG = """
    backend: api
    default_profile: test
    providers:
      test:
        type: mock
        script:
          - tool_calls:
              - name: workspace_list
                arguments: {}
          - tool_calls:
              - name: artifact_write
                arguments:
                  path: raw/summary.json
                  content: '{"learned": true}'
                  format: json
          - "phase complete"
"""


def mock_settings(tmp_path: Path) -> Settings:
    return write_config(tmp_path, MOCK_CONFIG)


FAKE_HARNESS_SCRIPT = r'''
"""A stand-in for an external agent CLI.

Prints what it received so a test can prove the prompt arrived intact, and writes
an artifact into the workspace to stand in for a harness doing real work.
"""

import json
import os
import sys
from pathlib import Path

prompt = sys.stdin.read() if not sys.argv[1:] else " ".join(sys.argv[1:])
workspace = Path(os.getcwd())
(workspace / "raw").mkdir(exist_ok=True)
(workspace / "raw" / "from-harness.json").write_text(
    json.dumps({"saw_prompt": bool(prompt), "phase_marker": "phase:verify"}), encoding="utf-8"
)
print(json.dumps({"ok": True, "prompt_chars": len(prompt), "leaked": os.environ.get("VAYAVYA_TEST_SECRET", "")}))
'''


def fake_harness(tmp_path: Path, name: str = "fake") -> Path:
    script = tmp_path / "fake_harness.py"
    script.write_text(FAKE_HARNESS_SCRIPT, encoding="utf-8")
    return script


def harness_config(script: Path, *, extra: dict | None = None, timeout: float = 30) -> str:
    """Build harness config as real YAML.

    Written through `yaml.safe_dump` rather than an f-string: an interpreter path
    like `E:\\dsh\\.venv\\Scripts\\python.exe` inside a double-quoted YAML scalar
    is an invalid escape sequence, and hand-built YAML breaks on exactly that.
    """
    import yaml

    data: dict = {
        "backend": "harness",
        "default_profile": "test",
        "providers": {"test": {"type": "mock"}},
        "harnesses": {
            "fake": {
                "command": sys.executable,
                "args": [str(script)],
                "stdin": True,
                "timeout": timeout,
            }
        },
    }
    if extra:
        data.update(extra)
    return yaml.safe_dump(data, sort_keys=False)


def workspace(tmp_path: Path, name: str = "ws") -> Workspace:
    return Workspace(tmp_path / name)


def scanner_script(tmp_path: Path, name: str, body: str) -> Path:
    """Write a stand-in scanner and return its path.

    Real scanners are exercised behind `@pytest.mark.live`; everything else uses a
    script that reads stdin and prints canned output, so the *pipeline* — scope
    filtering, parsing, ledger writes — is what the test pins down.
    """
    script = tmp_path / f"fake_{name}.py"
    script.write_text(textwrap.dedent(body), encoding="utf-8")
    return script


def scanner_settings(tmp_path: Path, binaries: dict[str, list[str]]) -> Settings:
    """Settings whose scanner names resolve to explicit command prefixes."""
    import yaml

    data = {
        "backend": "manual",
        "providers": {"test": {"type": "mock"}},
        "tools": {"binaries": binaries},
    }
    path = tmp_path / CONFIG_NAME
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return Settings.load(path)
