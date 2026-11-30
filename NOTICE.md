# NOTICE

Vayavya stands on three bodies of prior work. Each is recorded here because a
security product that cannot say where its behaviour came from is asking for
trust it has not earned.

## 1. Vendored core (`src/vayavya/core/`)

Derived from a private `hackbot` codebase (proprietary, same
owner). The kernel, provider adapters, scope engine, policy engine, hash-chained
audit log, approval broker, findings store, evidence joiner and report writer are
copied rather than rewritten: those modules encode invariants that were each
discovered by a real failure (exclusion paths that failed open through junctions,
redirects that escaped scope, campaigns that shared a name and mixed client
evidence). `src/vayavya/core/VENDORED.md` records the exact source path and
sha256 of every vendored file, and `scripts/vendor_core.py` reproduces the copy.

The AI-security half of that codebase — HackingHub personas, prompt-injection and
exfiltration tooling, ATLAS/Sigma defence derivation — is deliberately not
vendored. Vayavya is a bug-bounty engine, not an LLM security bench.

## 2. Upstream prompt corpus

`mdpsec/bug-bounty-hunting-prompts` (MIT). Cloned to `reference/upstream/` and
adapted into Vayavya's phase playbooks and triage gates. The MIT licence text is
retained in `reference/upstream/LICENSE`. `docs/UPSTREAM-COVERAGE.md` maps every
phase file and rule to how Vayavya treats it — implemented, adapted, replaced,
rejected with a reason, or deferred. Two upstream clauses are deliberately
rejected: "no program-mandated rate limits" (it conflicts with most programme
rules and with the same document's bounded-non-destructive standard) and the
account-signup ladder (proxy rotation, captcha solving, SMS pools). Vayavya
consumes operator-supplied accounts instead.

## 3. Third-party technique material

Some capabilities were implemented after studying third-party security tooling and
training material. Nothing from those sources is redistributed here: the techniques
are reimplemented natively against this project's own interfaces, and the original
material stays private. Functionality that other tools expose as macOS-only or
closed binaries — traffic interception, JavaScript chunk reconstruction, API
fingerprinting — is implemented from scratch against portable interfaces.
