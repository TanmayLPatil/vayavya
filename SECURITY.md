# Security policy

## Authorised use only

Vayavya is a tool for **authorised** security testing: bug-bounty programmes you are
enrolled in, penetration tests you have a signed scope for, and systems you own.
It enforces that boundary in code — no network action runs without an attested
scope, rate limits come from the programme brief, and out-of-scope discoveries are
recorded rather than contacted. Those controls protect the target; they do not
authorise you.

Do not use this software against systems you do not have permission to test.

## What this repository will never contain

- real engagement data, findings, screenshots or session cookies;
- API keys, credentials or captured secrets;
- target-specific scope files from a live programme.

Every run writes to a local `.vayavya/` state directory which is git-ignored. If you
believe private data has been committed anyway, treat it as a disclosure: rotate the
credential, then open an issue or contact the maintainer.

## Reporting a vulnerability in Vayavya itself

If you find a security defect in this code — a scope-escape, a sandbox bypass, an
audit-log weakness — please report it privately rather than in a public issue:

1. Open a GitHub security advisory on this repository ("Report a vulnerability"), or
2. Email the maintainer address listed in the repository profile.

Include the version, a minimal reproduction, and what the engine did versus what it
should have done. Please give a reasonable window to fix before publishing.

## Supported versions

This is pre-1.0 software. Security fixes land on the default branch only; run from
`main` or a tagged pre-release.
