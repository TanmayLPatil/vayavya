# Vayavya

A bug-bounty engine that runs a programme from brief to submission-ready report,
and is deliberately independent of both the model and the harness driving it.


**Status: v0.1 — the deterministic pipeline and the agent tier are built; the
browser transport and external live validation remain.** 538 tests, ruff and mypy
clean, vendored core verified unmodified. Nothing runs without an attested scope;
every finding carries evidence that resolves in the request ledger; and a phase
cannot claim completion while coverage cells are open.

**Measured locally:** 9/9 graded findings across info→critical with 0 false
positives, and SQLi + debug exposure + BOLA on the proven VAmPI lab — see
[`labs/README.md`](labs/README.md).

---

## The design rule

> **Capability lives in the CLI, never in the harness.**

Everything that must be true - scope enforcement, rate limits, the audit chain,
evidence binding, coverage accounting, cost control - lives in deterministic
Python. A model or a harness can only *ask* Vayavya to act; Vayavya decides, acts,
and records. That is what makes both of these true at the same time:

- you can run a phase with any model: DeepSeek, GLM, Qwen, Kimi, Grok, Claude,
  Gemini, or a local Ollama model - a config entry, not a code change;
- you can run a phase through any harness: Claude Code, Codex, DSH, Gemini CLI,
  Hermes, Ohmypi, Aider, Goose, Crush, or a custom command template.

The guarantees do not change when you switch, because the guarantees are not in the
thing you switched.

## Three ways to run a phase

| Backend | What happens | Governance |
|---|---|---|
| `api` | Vayavya's own loop calls any OpenAI-compatible / Anthropic / Gemini endpoint and executes every tool call itself | **Tier A** - every call scope-checked, rate-limited, audited |
| `harness` | an external agent CLI is spawned with the phase prompt; it uses its own tools | **Tier B** - the argv and exit code are audited, only its artifacts are verifiable |
| `mcp` | `vayavya mcp serve` exposes the governed tool set over MCP; the harness plans, Vayavya executes | **Tier A** - an MCP-capable harness gets governed tools |
| `manual` | the phase prompt is written to the workspace for a human to run anywhere | artifacts + validation only |

`backend: auto` prefers an installed harness, then a funded provider, then manual.
The tier is recorded with every phase and stated in reports.

## Quickstart

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[dev]"
vayavya init                       # writes vayavya.yaml + scope.yaml
vayavya doctor                     # what works here, and the fix for what does not
vayavya serve                      # web console at http://127.0.0.1:8849/
```

With no API key and no harness, everything still works: `doctor` reports what is
missing, `scope check` works, and phases fall back to `manual`.

## The campaign flow

```bash
vayavya program import brief.md --platform yeswehack --handle acme -o program.yaml
vayavya program attest -f program.yaml -o <you> --confirm   # nothing runs without this
vayavya campaign new -p program.yaml --root campaigns
vayavya recon surface <id> --root campaigns          # deterministic, no model
vayavya sweep run <id> --root campaigns              # closes deterministic cells
vayavya sweep templates <id> --root campaigns        # nuclei, destructive tags excluded
vayavya campaign run <id> --root campaigns           # agent tier, max 2 workers
vayavya audit run <id> --root campaigns              # vetoes unsupported claims
```

Each step writes to the campaign workspace (`.vayavya/campaigns/<id>/`): frozen
`program.yaml` and `scope.yaml`, `state.json`, a SQLite coverage ledger at
`state/ledger.db`, request and process logs under `raw/` and `logs/`, and the
audit report at `state/audit.json`. The workspace is the campaign's memory - a
model's context window is only a cache.

## What the engine refuses to do

These are enforced in code, not requested in a prompt:

- **Contact an out-of-scope target.** Every discovery is scope-checked *before* it
  is stored; refusals are recorded with the rule that refused them.
- **Run destructive scanners.** Nuclei always excludes `dos`, `fuzz`, `bruteforce`
  and `intrusive`, whatever an operator or a model would prefer.
- **Exceed the programme's rate limits.** A per-host token bucket plus an hourly
  budget, taken from the brief.
- **Close a coverage cell it did not test.** A phase with pending deterministic
  cells cannot be marked complete; a "done" claim is checked against the ledger.
- **Accept a verdict it cannot parse.** Prose becomes a recorded `partial`, not a
  pass.
- **Report a finding without evidence.** The auditor resolves every cited
  reference against the request or process log and vetoes the phase if one does
  not resolve.
- **Continue after the provider refuses.** A 402/429 pauses the campaign with the
  provider's own message; the item stays leased for a later run.

## Architecture

```
programme brief -> program/  (parse, scope, attestation)
                        |
                        v
                 campaign/   workspace · state · runner
                        |
        +---------------+----------------+
        |                                |
  capabilities/                     coverage/
  proc · recon · http               ledger · checks · sweep
  js · ratelimit                    templates · queue · audit
        |                                |
        +---------------+----------------+
                        v
                   core/  (vendored: scope, policy, audit,
                          approvals, store, evidence)
```

`core/` is a vendored copy of the `hackbot` kernel. Each module there encodes an
invariant discovered by a real failure, and `scripts/vendor_core.py --check` fails
the build if the copies drift - including the ported tests, after a same-named
local test silently replaced the audit-log regression suite.

## Web console

`vayavya serve` starts a dependency-free console (no build step) over the same
library calls the CLI uses: paste a brief and review the parse, attest, then watch
phases, the coverage matrix, findings, background jobs and the audit verdict. It
binds `127.0.0.1` by default and takes an optional bearer token.

## Reporting

`reporting/` scores CVSS v3.1 from the specification equations (verified against
six published vectors), gates findings through triage - programme class
exclusions, evidence, submission floor, CVSS/severity consistency, dedupe by
fingerprint - and renders a submission whose structure is machine-validated:
bare uppercase severity, matching CVSS band, numbered reproduction, resolving
evidence.

## Portable skills

```bash
vayavya skills export --target claude   # <name>/skill.md
vayavya skills export --target codex    # <name>/SKILL.md + agents/openai.yaml
vayavya skills export --target dsh
vayavya skills export --target plain
```

One canonical `skills/<name>/SKILL.md` per capability, and every skill body calls
the `vayavya` CLI rather than a harness-native tool. The loader rejects
harness-specific constructs (`allowed-tools:`, `subagent_type:`, `$ARGUMENTS`,
macOS paths) and name/directory drift.

## Roadmap

| Milestone | Content |
|---|---|
| **M0 ✅** | repo, vendored core, four backends, MCP server, skills exporters, CLI, doctor |
| **M1 ✅** | programme brief → scope + attestation; programme-aware scope (URL patterns, exclusions, rate limits); durable campaign state |
| **M2 ✅** | process runner, scope-filtered recon, coverage ledger, JavaScript pack |
| **M3 ✅** | rate limiter, scope-checked probe, deterministic checkers, sweep gate, nuclei templates, auditor, work queue, watchdog |
| **M4 ◐** | ✅ campaign runner · ✅ web console · ✅ MCP configuration for harnesses · ⬜ per-phase model choice · ⬜ end-to-end harness launch |
| **M5 ✅** | sessions with health and refresh, identity ledger, cross-account IDOR comparison, declarative flow runner · ⬜ CDP browser transport |
| **M6 ✅** | CVSS v3.1 in code · triage gate · submission validator · threat model · CVE intel · campaign report |
| **M7 ◐** | ✅ bench bookkeeping, CLI and runner integration · ⬜ a measured run against a live lab |

## Authorised use

This is a tool for security testing you are **authorised** to perform: programmes you
are enrolled in, engagements with a signed scope, systems you own. The engine
enforces that in code - no network action runs without an attested scope, rate
limits come from the programme brief, and out-of-scope discoveries are recorded
rather than contacted - but those controls protect the target, they do not authorise
you. See [SECURITY.md](SECURITY.md).

## Testing

```bash
pip install -e ".[dev]"
python scripts/check.py          # ruff + mypy + vendored-core check + pytest
```

CI runs that same command on Linux and Windows, Python 3.11 and 3.12, so a green
pull request and a green laptop cannot mean different things.

## Benchmarks

Two local harnesses, chosen so a result is meaningful rather than self-congratulatory:

| Target | What it is | Result (2026-12-17) |
|---|---|---|
| Graded lab (`labs/graded/`) | our five-tier fixture (info→critical) with ground truth | **9/9 found, 0 false positives**, precision/recall 1.0, 58 requests |
| VAmPI (`erev0s/VAmPI`, OWASP API Top 10) | proven local Flask API lab, `vulnerable=1` | 2 SQLi findings (GET + DELETE), debug endpoint, 14 header findings; BOLA confirmed with two accounts |
| VAmPI `vulnerable=0` control | same lab with the switch off | 0 SQLi findings, BOLA `dead`; only debug + header findings remain (true positives) |

```bash
python scripts/benchmark_lab.py graded
# VAmPI: see labs/README.md for running it locally, then:
python scripts/benchmark_lab.py vampi
```

A lab you wrote to be found is an easy 100%; the VAmPI run is the external check.
Details, survey of other free labs (BB Arena CTF, Juice Shop, DVWA, WebGoat,
PortSwigger Academy, VulnHub, OWASP VWAD) and known gaps are in
[`labs/README.md`](labs/README.md).

## Licence

MIT - see [LICENSE](LICENSE). [NOTICE.md](NOTICE.md) records the vendored core and
third-party material.

## Provenance

See [NOTICE.md](NOTICE.md). The vendored core is recorded file-by-file with hashes in
`src/vayavya/core/VENDORED.md`; the upstream prompt corpus (MIT) is credited there.
