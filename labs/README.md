# Labs and benchmarks

Vayavya is measured two ways, deliberately:

1. **Our own graded lab** (`labs/graded/`) — a local fixture with a known ground
   truth across info / low / medium / high / critical. Gives precision, recall and
   severity accuracy.
2. **Proven labs** — independently designed vulnerable applications run locally:
   **VAmPI** (OWASP API Top 10; MIT, commit `9d79f9d`) and **BB Arena CTF** for a
   timed external check. Proves the pipeline against bugs we did not write.

## Free black-box labs surveyed

| Lab | Shape / constraints | Free? | Best for |
|---|---|---|---|
| **BB Arena CTF** — `ctf.blackboxarena.ai` | 8 web labs, 4 ordered flags each, 90 min per instance (extend to 4 h), 12 instance-hours/day, 20 req/s, GitHub account ≥30 days | yes | timed, external, objective black-box benchmark — **agents/scanners allowed on your own instance only** |
| **VAmPI** — `github.com/erev0s/VAmPI` | Flask API with OWASP API Top 10, `/openapi.json`, switch `vulnerable=0/1`, self-host | yes (MIT) | API scanning, precision/FP control, authenticated IDOR |
| **OWASP Juice Shop** — `owasp.org/projects/juice-shop/` | Node/Express/Angular modern SPA, OWASP Top Ten, 100+ challenges, Docker or npm | yes (MIT) | realistic JS-heavy web app |
| **DVWA / bWAPP / OWASP WebGoat** | classic training apps (PHP / Java) | yes | broad vulnerability classes and auth flows |
| **PortSwigger Web Security Academy** | interactive hosted labs, per-topic | yes (account) | manual learning; not a bulk automated target |
| **VulnHub** | downloadable VMs | yes | network/service recon and full-host labs |
| **OWASP VWAD** — `vwad.owasp.org` | registry of vulnerable apps | yes | discovery |

**Recommendation: use both.** Proven labs are better for external validity;
an own graded lab is better for *honest numbers* (a ground truth you control, and
no chance of overfitting to another tool's challenge list). Do not rely on a single
score — an app you wrote to be found is an easy 100% by construction.

## Results (2026-12-17)

### Graded lab — local, 5 tiers

| metric | value |
|---|---:|
| expected findings | 9 |
| detected | **9/9** |
| false positives | 0 |
| precision / recall / F1 | **1.0 / 1.0 / 1.0** |
| severity matches | 9/9 |
| endpoint shapes / cells | 11 / 91 |
| requests | 58 |
| elapsed | 0.9 s |

Expected classes: `headers` (info), `cookies` (low), `redirect` / `cors` /
`hostheader` (medium), `xss` / `lfi` / `ssti` (high), `sqli` (critical).
Raw output: [`labs/results/graded.json`](results/graded.json).

### VAmPI — proven lab, local (`vulnerable=1`)

| metric | value |
|---|---:|
| endpoint shapes / cells | 14 / 109 |
| requests | 67 |
| elapsed | 1.3 s |
| unique findings | 17 |
| critical | **2 — SQL injection** in `/users/v1/{username}`, on **GET and DELETE** (quote injection → SQLite error, verified) |
| medium | 1 — **debug endpoint** `/users/v1/_debug` exposes password/secret fields |
| info | 14 — missing security headers on API responses |
| BOLA (authenticated) | **confirmed** — two registered accounts; account B reads account A's book (same body hash) via Vayavya's `prove_idor` |

**Dedupe rule:** findings are deduplicated per `(class, method, path_shape)`, not per
path shape. A GET and a DELETE on the same path can enforce different access control
(BAC), so collapsing methods would hide a real bug; the two GET/DELETE SQLi findings
above are kept separately for that reason.

### VAmPI `vulnerable=0` — false-positive control

| metric | value |
|---|---:|
| findings | 15 — 1 debug endpoint, 14 missing-header findings |
| SQLi findings | **0** (both GET and DELETE SQLi cells are `dead`) |
| BOLA verdict | **`dead`** (second account refused) |
| dead cells | 66 (negative checks) |
| blocked | 0 |

The debug endpoint and missing headers remain on the secure build — VAmPI's own
README notes some issues (notably debug exposure) persist even with `vulnerable=0`.
So those are true positives/real hygiene findings, not false positives. No security
class that should be fixed produced a finding in secure mode.

### Confusion matrix for what this build tests

| target / mode | TP | FP | FN | TN |
|---|---:|---:|---:|---:|
| graded lab | 9 | 0 | 0 | 61 dead negative cells |
| VAmPI vulnerable | 4 (2 SQLi + debug + BOLA) | 0 | 5 known gaps below | 64 dead cells |
| VAmPI secure | 1 debug (+14 header hygiene) | 0 | 0 for SQLi/BOLA | 66 dead cells |

True negatives in the secure run are the meaningful ones: the SQLi checks and the
BOLA comparison both return negative when the vulnerability is switched off.

Not detected by the deterministic sweep (known gaps to close): mass assignment
(`admin` on register), JWT weak signing key, user/password enumeration, rate
limiting/RegexDoS, unauthorized password change. These need the authenticated /
agent tier.
Raw outputs: [`labs/results/graded.json`](results/graded.json),
[`labs/results/vampi.json`](results/vampi.json),
[`labs/results/vampi_secure.json`](results/vampi_secure.json).

## Run it yourself

Graded lab (starts its own server):

```bash
python scripts/benchmark_lab.py graded --save labs/results/graded.json
```

VAmPI (clone and start; VAmPI is not redistributed in this repository):

```bash
git clone https://github.com/erev0s/VAmPI .tmp/VAmPI
# create a Python 3.11 venv, pip install -r .tmp/VAmPI/requirements.txt
# in .tmp/VAmPI:  port=5055 vulnerable=1 python app.py
python scripts/benchmark_lab.py vampi --save labs/results/vampi.json
# secure control (start VAmPI with vulnerable=0 on another port):
python scripts/benchmark_lab.py vampi --base-url http://127.0.0.1:5056 --save labs/results/vampi_secure.json
```

BB Arena CTF: sign in, start **one** lab instance and use only the address shown on
its card. The platform allows agents and scanners on your own instance and sets
20 req/s; keep Vayavya's scope host-limited to that instance and set its rate limit
accordingly.
