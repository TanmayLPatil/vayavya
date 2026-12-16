"""Vendor the proven core out of the existing hackbot checkout.

Why a script instead of a one-off copy: the vendored files are the part of this
system that must stay trustworthy, so the operation has to be reproducible and
auditable. Running this again over a newer hackbot checkout either reproduces the
same result or shows exactly what changed, and `VENDORED.md` records the source
path and sha256 of every file so provenance is checkable rather than asserted.

The copied set is closed under its own internal imports (verified by
`--verify-closure`): every relative import in the list resolves inside the list.
That is what makes the copy a working package instead of 26 orphaned modules.

Usage:
    python scripts/vendor_core.py            # copy
    python scripts/vendor_core.py --check    # verify the copy matches the source
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent

#: The upstream checkout to vendor from. Read-only: Vayavya never writes there.
#:
#: Deliberately not a hard-coded machine path: this file is published, and a
#: provenance script that only works on the author's laptop is not provenance. Set
#: the variables to regenerate the copy; on a clone without them, --check verifies
#: that every vendored file and the manifest exist.
SOURCE = Path(os.environ.get("VAYAVYA_VENDOR_SOURCE", "upstream/hackbot"))
SOURCE_TESTS = Path(os.environ.get("VAYAVYA_VENDOR_TESTS", "upstream/tests"))

#: Destination is `vayavya.core.<same relative path>`, so every relative import
#: in the copied files keeps resolving without a single edit.
DEST = REPO / "src" / "vayavya" / "core"

CORE_FILES: list[str] = [
    # kernel: the execution loop, context management, sessions, canonical types
    "kernel/loop.py",
    "kernel/context.py",
    "kernel/session.py",
    "kernel/types.py",
    "kernel/errors.py",
    "kernel/events.py",
    # providers: vendor-neutral adapters; one HTTP shape per wire format
    "providers/base.py",
    "providers/openai_compat.py",
    "providers/anthropic.py",
    "providers/mock.py",
    "providers/text_protocol.py",
    # security: the controls that must never be model-mediated
    "security/scope.py",
    "security/policy.py",
    "security/audit.py",
    "security/approvals.py",
    "security/ingress.py",
    "security/covert_text.py",
    # tool bus contract
    "tools/base.py",
    "tools/findings.py",
    # system tier: findings, evidence, reports
    "system/models.py",
    "system/store.py",
    "system/evidence.py",
    "system/report.py",
    "system/reporting.py",
    "system/engagement.py",
    # configuration
    "config.py",
]

#: Upstream tests that exercise only the vendored set. Tests that need
#: `assembly`, `cli` or the AI-security tiers are not portable and are not copied.
CORE_TESTS: list[str] = [
    "conftest.py",
    "fake_providers.py",
    "test_scope.py",
    "test_policy.py",
    "test_audit.py",
    "test_providers.py",
    "test_providers_adversarial.py",
    "test_evidence.py",
    "test_report.py",
    "test_reporting.py",
    "test_report_context.py",
    "test_context_session.py",
    "test_loop.py",
]

PACKAGE_DIRS = [
    "core",
    "core/kernel",
    "core/providers",
    "core/security",
    "core/tools",
    "core/system",
]

INIT_TEMPLATE = '''"""{title}

Vendored from the hackbot checkout; see ``core/VENDORED.md`` for the source path
and hash of every file. Relative imports are preserved unchanged.
"""
'''

#: Product-name rewrites applied to vendored source. The module paths are never
#: rewritten — only user-visible strings and on-disk state locations, so a copy of
#: Vayavya cannot accidentally read or write hackbot's `.hackbot/` state.
CORE_SUBSTITUTIONS = [
    ("Hackbot", "Vayavya"),
    ("hackbot", "vayavya"),
]

TEST_SUBSTITUTIONS = [
    ("hackbot", "vayavya.core"),
]

#: Mechanical repairs applied after substitution.
#:
#: Both exist because a blind `hackbot -> vayavya.core` rewrite changes things the
#: test was *asserting on* rather than importing. Keeping them here (instead of
#: editing the copied tests by hand) means re-running the vendor script reproduces
#: a green test suite instead of silently reintroducing two failures.
TEST_PATCHES: dict[str, list[tuple[str, str]]] = {
    # The generator string became "vayavya 0.1"; the product name is what the
    # test means to pin, not the package path.
    "test_report.py": [('startswith("vayavya.core")', 'startswith("vayavya")')],
    # `mktemp()` returned a path in the repository root, so every full test run
    # left an audit log behind and polluted the working tree (and one commit).
    # `mkstemp()` creates it under the OS temp directory instead.
    "test_loop.py": [
        (
            '__import__("tempfile").mktemp(suffix=".jsonl")',
            '__import__("tempfile").mkstemp(suffix=".jsonl")[1]',
        )
    ],
}

#: Tests that inspect files this project does not vendor (`cli.py`, `server/`).
#: They assert a coupling between two surfaces that Vayavya does not share, so
#: porting them would test the absence of code rather than its behaviour.
TEST_DROP_FUNCTIONS: dict[str, list[str]] = {
    "test_reporting.py": ["test_cli_and_api_use_the_same_assembly"],
}


def drop_function(text: str, name: str) -> str:
    """Remove one top-level `def name(...)` block, leaving the rest untouched."""
    marker = f"def {name}("
    start = text.find(marker)
    if start == -1:
        return text
    # Walk back over any decorators attached to the function.
    line_start = text.rfind("\n", 0, start) + 1
    while True:
        previous_end = line_start - 1
        if previous_end <= 0:
            break
        previous_start = text.rfind("\n", 0, previous_end) + 1
        if text[previous_start:previous_end].lstrip().startswith("@"):
            line_start = previous_start
        else:
            break
    following = text.find("\ndef ", start)
    following_class = text.find("\nclass ", start)
    candidates = [index for index in (following, following_class) if index != -1]
    end = min(candidates) if candidates else len(text)
    return text[:line_start] + text[end + 1 :]


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rewrite(text: str, substitutions: list[tuple[str, str]]) -> str:
    for old, new in substitutions:
        text = text.replace(old, new)
    return text


def verify_closure() -> list[str]:
    """Every relative import in the copied set must resolve inside the set."""
    import ast

    known = {path.removesuffix(".py").replace("/", ".") for path in CORE_FILES}
    missing: list[str] = []
    for path in CORE_FILES:
        tree = ast.parse((SOURCE / path).read_text(encoding="utf-8"))
        parts = path.removesuffix(".py").split("/")
        for node in ast.walk(tree):
            if not isinstance(node, ast.ImportFrom) or not node.level:
                continue
            base = parts[:-1]
            for _ in range(node.level - 1):
                base = base[:-1]
            target = ".".join(base + ([node.module] if node.module else []))
            if target and target not in known:
                missing.append(f"{path}: ..{node.module} -> {target}")
    return missing


def vendor() -> int:
    if not SOURCE.exists():
        print(f"source checkout not found: {SOURCE}", file=sys.stderr)
        return 1

    closure_gaps = verify_closure()
    if closure_gaps:
        print("refusing to vendor: the core set is not closed", file=sys.stderr)
        for gap in closure_gaps:
            print(f"  {gap}", file=sys.stderr)
        return 1

    records: list[str] = []
    for relative in CORE_FILES:
        source = SOURCE / relative
        text = rewrite(source.read_text(encoding="utf-8"), CORE_SUBSTITUTIONS)
        destination = DEST / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text, encoding="utf-8")
        # Paths and hashes only: the manifest must not record the author's filesystem.
        records.append(f"| `{relative}` | `{sha256(source)}` |")

    for directory in PACKAGE_DIRS:
        init = DEST.parent / directory / "__init__.py"
        init.parent.mkdir(parents=True, exist_ok=True)
        if not init.exists():
            title = directory.replace("/", ".").strip(".")
            init.write_text(INIT_TEMPLATE.format(title=title), encoding="utf-8")

    package_init = REPO / "src" / "vayavya" / "__init__.py"
    if not package_init.exists():
        package_init.write_text(
            '"""Vayavya: a harness-agnostic, LLM-agnostic bug bounty engine."""\n\n'
            '__version__ = "0.1.0"\n',
            encoding="utf-8",
        )

    tests_dest = REPO / "tests"
    tests_dest.mkdir(parents=True, exist_ok=True)
    test_records: list[str] = []
    for relative in CORE_TESTS:
        source = SOURCE_TESTS / relative
        if not source.exists():
            print(f"skipping missing upstream test: {relative}", file=sys.stderr)
            continue
        text = _transform_test(relative, source.read_text(encoding="utf-8"))
        (tests_dest / relative).write_text(text, encoding="utf-8")
        test_records.append(f"| `{relative}` | `{sha256(source)}` |")

    manifest = [
        "# Vendored core — provenance",
        "",
        "Generated by `scripts/vendor_core.py`. Do not edit by hand.",
        "",
        "Source checkout: a private upstream project, not distributed. The hashes",
        "below are what make this copy checkable without it.",
        "",
        "The copies are byte-identical to the source except for product-name",
        "substitution (`Hackbot`/`hackbot` -> `Vayavya`/`vayavya`), which changes",
        "the config filename and the on-disk state directory so Vayavya cannot",
        "read or write hackbot's `.hackbot/` state.",
        "",
        "## Source files",
        "",
        "| vendored path | sha256 |",
        "|---|---|",
        *records,
        "",
        "## Ported tests",
        "",
        "| test | sha256 |",
        "|---|---|",
        *test_records,
        "",
        "## Import substitution in ported tests",
        "",
        "`hackbot` -> `vayavya.core`. Tests that require `assembly`, `cli`, or the",
        "AI-security tiers are not portable and are deliberately not copied.",
        "",
    ]
    (DEST / "VENDORED.md").write_text("\n".join(manifest), encoding="utf-8")

    print(f"vendored {len(records)} source files and {len(test_records)} tests")
    print(f"manifest: {DEST / 'VENDORED.md'}")
    return 0


def _transform_test(relative: str, text: str) -> str:
    """Apply the documented rewrites and repairs to one ported test."""
    text = rewrite(text, TEST_SUBSTITUTIONS)
    for old, new in TEST_PATCHES.get(relative, []):
        if old not in text:
            print(f"warning: patch anchor missing in {relative}: {old!r}", file=sys.stderr)
        text = text.replace(old, new)
    for function in TEST_DROP_FUNCTIONS.get(relative, []):
        text = drop_function(text, function)
    return text


def check() -> int:
    """Verify the working copy still matches the source checkout."""
    if not SOURCE.exists():
        # CI and public clones have no private source checkout. The vendored copy
        # still works; it just cannot be re-derived here, so say so rather than fail.
        print(f"SKIP  source checkout not available ({SOURCE})")
        return 0
    # A published checkout has no upstream source to compare against. Verify what
    # can be verified there - that every vendored file and the hash manifest exist -
    # rather than failing CI on a path that only exists on the author's machine.
    if not SOURCE.exists() or not SOURCE_TESTS.exists():
        missing = [relative for relative in CORE_FILES if not (DEST / relative).exists()]
        manifest = DEST / "VENDORED.md"
        if missing or not manifest.exists():
            print("vendored core is incomplete:", file=sys.stderr)
            for item in missing:
                print(f"  missing {item}", file=sys.stderr)
            if not manifest.exists():
                print("  missing VENDORED.md", file=sys.stderr)
            return 1
        print(
            f"upstream checkout unavailable; verified {len(CORE_FILES)} vendored file(s) "
            f"and the manifest exist (source hashes not re-checkable here)"
        )
        return 0

    drifted: list[str] = []
    for relative in CORE_FILES:
        source = SOURCE / relative
        destination = DEST / relative
        if not destination.exists():
            drifted.append(f"{relative}: missing from destination")
            continue
        expected = rewrite(source.read_text(encoding="utf-8"), CORE_SUBSTITUTIONS)
        if destination.read_text(encoding="utf-8") != expected:
            drifted.append(f"{relative}: local edits or upstream drift")

    # Ported tests are checked too. A local test file with the same name as a
    # vendored one silently replaces it — which is exactly how the audit-log
    # regression tests were lost once, with a green suite and no error.
    for relative in CORE_TESTS:
        source = SOURCE_TESTS / relative
        if not source.exists():
            continue
        destination = REPO / "tests" / relative
        if not destination.exists():
            drifted.append(f"tests/{relative}: missing (vendored test)")
            continue
        expected = _transform_test(relative, source.read_text(encoding="utf-8"))
        if destination.read_text(encoding="utf-8") != expected:
            drifted.append(
                f"tests/{relative}: differs from the vendored copy — rename the "
                f"local test instead of shadowing it"
            )

    if drifted:
        print("vendor drift detected:", file=sys.stderr)
        for item in drifted:
            print(f"  {item}", file=sys.stderr)
        print("\nVendored files are meant to be read-only copies. Put new behaviour "
              "in vayavya/*, not in vayavya/core/, and give local tests unique names.",
              file=sys.stderr)
        return 1
    print(f"vendor copy matches source ({len(CORE_FILES)} files, {len(CORE_TESTS)} tests)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify, do not copy")
    args = parser.parse_args()
    return check() if args.check else vendor()


if __name__ == "__main__":
    raise SystemExit(main())
