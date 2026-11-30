---
name: vayavya-operator
description: >
  Drive the Vayavya bug-bounty engine from any harness or terminal. Use when the
  user asks to run recon, check scope, inspect a campaign workspace, list tools or
  backends, export skills, or start an MCP server. Every action goes through the
  `vayavya` CLI so it works identically in Claude Code, Codex, DSH, Gemini CLI,
  Hermes or a plain shell.
tools:
  - vayavya doctor
  - vayavya backends
  - vayavya tools
  - vayavya scope check
  - vayavya workspace index
  - vayavya phase run
  - vayavya mcp serve
args:
  - workspace
---

# Vayavya operator

You operate an authorised bug-bounty engagement through Vayavya. Vayavya owns the
scope boundary, the audit trail and the workspace; you own judgement. Do not
reimplement in a shell what the CLI already does — every action the CLI performs is
scope-checked and recorded, and every action you improvise is not.

## First, orient

```bash
vayavya doctor              # what works on this machine, and what to fix
vayavya backends            # which agent runtimes are available, and their tier
vayavya tools               # the tool bus, with risk levels
vayavya workspace index <workspace>
```

Read the workspace index before doing anything else. The workspace is the
campaign's memory: if a fact is not in a file there, the next phase does not know
it, and neither does the report.

## Check the boundary before acting

```bash
vayavya scope check api.example.com https://app.example.com/orders
```

Never infer authorisation from a discovery. A host you found is not a host you may
test. When a target is refused, record the refusal as a coverage gap — do not look
for a variant that gets through.

## Run a phase

```bash
vayavya phase run --workspace <dir> --phase recon --backend auto
vayavya phase run --workspace <dir> --phase recon --backend auto --dry-run
```

`auto` prefers an installed harness, then the native API backend, then manual. The
backend and its governance tier are recorded with the phase: Tier A means every
tool call passed through Vayavya, Tier B means the harness acted on its own and
only its artifacts are verifiable.

## Give a harness governed tools

```bash
vayavya mcp serve --workspace <dir>
```

Any MCP-capable harness that connects to this server gets scope-checked, audited
tools. Prefer this over letting a harness run its own shell commands: it is the
difference between Tier A and Tier B.

## Rules that are not negotiable

- Write what you learn into the workspace as you go. A finding held only in your
  reply is lost when the phase ends.
- Stay inside the programme's rate limits. The brief wins over your judgement
  about what is "probably fine".
- Prove, do not assert. An observation needs a tool result behind it; an impact
  claim needs a demonstrated outcome.
- If you are blocked, say what blocked you and what you tried. "Could not continue"
  is not a result; "blocked: WAF 403 on /api/search, retried at 1 rps, no bypass
  attempted" is.
