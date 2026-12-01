# Deploy-dash Lab

A deliberately vulnerable internal deployment dashboard and the security
project built around it: a complete kill chain ("poisoned artifact") mapped to
all ten OWASP Top 10 (2021) categories, with per-finding proofs of concept, a
remediation phase, and detection controls verified before and after.

## Project and lane

- **Lane**: Cybersecurity ("An authorized security lab with findings, fixes,
  and verification").
- **Problem**: internal deploy platforms hold the keys to production, yet the
  path from a low-privilege developer account to cloud credentials is rarely
  mapped end to end. This lab builds that path, proves each step, then closes
  each step.
- **Intended user**: security engineers and platform teams who want a
  reproducible lab demonstrating how a plugin/supply-chain compromise
  escalates inside a deploy pipeline.
- **Main workflow**: run the lab → replay benign traffic → run the 10-step
  kill chain (vulnerable build) → apply remediation per finding → re-run and
  show every step blocked while benign traffic still works.

## Requirements and status

Acceptance criteria with per-criterion evidence links live in
[`docs/acceptance.md`](docs/acceptance.md). Summary:

| Criterion | Status |
| --- | --- |
| 10 OWASP categories seeded as documented weaknesses | ✅ (`docs/findings.md`) |
| Every PoC succeeds on the vulnerable build | ✅ (`evidence/before/verify_output.txt`) |
| Kill chain produces no audit trail on the vulnerable build (detection gap) | ✅ (`poc/poc_a09_logging.py`) |
| Remediations for all 10 findings | ✅ (`docs/remediation.md`, `HARDENED=1` gates) |
| All PoCs blocked after hardening, benign flow intact | ✅ (`evidence/after/verify_output.txt`) |
| Detection controls (D-1..D-4) with FP/FN analysis and runbook | ✅ (`scripts/detect.py`, `docs/detection.md`, `docs/runbook.md`) |
| Reviewer can reproduce from scratch | ✅ this README |

## Setup and run

Requirements: Docker Engine ≥ 24 with compose v2, GNU make, Python 3.11+ on
the host, `curl`.

```bash
# Build and start the lab (first run builds four images).
make lab-up

# Confirm health.
python3 tests/smoke.py

# Run benign traffic + all 10 PoCs against the vulnerable build.
make verify              # expects: every PoC succeeds

# Same scenario on the hardened build (HARDENED=1 + infra overrides).
make lab-reset-hardened
make verify-hardened     # expects: every PoC blocked, benign still green

# Before/after scoreboard (resets the lab twice, prints one table).
make demo

# Capture evidence.
make evidence            # writes evidence/before/  (run on vulnerable build)
make evidence-after      # writes evidence/after/   (run on hardened build)

# Tear down (removes volumes: fresh state next time).
make lab-down
```

Expected results on the vulnerable build: all 10 PoCs print `SUCCESS`, the
benign replay completes, and `evidence/before/` contains the captured logs,
audit dump and verify output. On the hardened build the same PoCs exit
non-zero (blocked) while the benign replay still succeeds.

> **Warning**: the *vulnerable* profile mounts the host Docker socket into
> the `runner` container (this is finding F-06). Run it only inside a VM or
> on a machine where you accept that a container escape path exists by
> design; the hardened profile removes the mount.

## Demo and access

- **One-command demo**: `make demo` - resets the lab twice and prints the
  full before/after scoreboard (10 findings, EXPLOITED → BLOCKED), followed
  by the detection engine's output on the hardened audit trail.
- **Walkthrough**: start with `docs/threat-model.md` (chain diagram), then run
  `make lab-up && make verify` and watch each PoC output - it is the demo,
  scripted. `evidence/before/` and `evidence/after/` hold captured runs.
- **Services** (while the lab is up):
  - dashboard API: http://127.0.0.1:8080 (e.g. `/healthz`, `/api/deploys`)
  - artifact mirror: http://127.0.0.1:8081/fetch?path=deploy-runner-utils.tar.gz
- **Seed identities** (lab-only, fake by design):
  `alice/dev-alice-key-7734` (dev), `bob/lead-bob-key-9121` (lead),
  runner token `svc-ci-static-token-0001` - the token itself is finding F-01.
- **CI**: GitHub Actions runs both verify profiles on every push
  (`.github/workflows/verify.yml`).

## Architecture and decisions

```
┌─────────┐   edge    ┌────────────┐   internal   ┌────────┐
│attacker │──────────►│ dashboard  ├─────────────►│ mirror │
└─────────┘           │  (Flask)   │              └────────┘
                      └─────┬──────┘        ▲            ▲
                            │ proposes/     │            │ pulls tarballs
                            │ approves      │            │ (plain HTTP)
                      ┌─────▼──────┐   ┌────┴─────┐      │
                      │  runner    │   │ metadata │◄─────┘ (flat net = F-09)
                      │ (docker    │   │ (cloud   │
                      │  socket =  │   │  creds)  │
                      │  F-05)     │   └──────────┘
                      └────────────┘
```

- `lab/dashboard` - Flask app: auth, plugin registry, deploy state machine,
  vault, audit log. SQLite on a volume.
- `lab/runner` - build executor: downloads plugin tarballs, extracts, runs
  `hook.sh`, reports back. Holds the Docker socket (F-05) and the static
  token (F-01).
- `lab/mirror` - unauthenticated internal artifact store (F-04).
- `lab/metadata` - cloud-metadata stand-in, crown-jewel credential (F-09).
- `poc/` - one PoC per OWASP category, each printing `SUCCESS` when the
  weakness is exploitable.
- `benign/replay.sh` - the legitimate workflows that must survive hardening.
- `tests/verify.py` - the before/after harness (`--profile vulnerable|hardened`).

Key decisions and their tradeoffs are recorded in `docs/findings.md` (per
finding: weakness, conditions, evidence, impact, limitations) and
`docs/remediation.md` (per fix: control, verification). Each fix is a
`hardened("A0x")`-gated code path, so the before/after diff for any finding
is the code under that gate, and fixes can be individually isolated with
`HARDENED_SKIP` for defence-in-depth analysis.

## Verification and limitations

- **Before/after harness**: `make verify` (vulnerable) and
  `make verify-hardened` (hardened) run the *same* PoC suite and assert
  opposite outcomes, plus the benign replay in both profiles - this is the
  "expected legitimate behaviour" check.
- **Evidence**: `evidence/before/` (vulnerable run), `evidence/after/`
  (hardened run, includes the audit trail showing `plugin.registered` /
  `plugin.digest_changed` events and a D-2 alert).
- **Scoreboard**: `make demo` reproduces the full comparison in one screen.
- **Limitations** (full list in `docs/acceptance.md`): simulated lab only; the
  Zip-Slip helper models a CVE class rather than a specific CVE; the metadata
  stand-in simplifies real IMDS; detection covers the chain's observable
  moments, not host-level persistence.

## Credits and contribution

- All lab code, PoCs, docs and detection design: authored for this project.
- Runtime dependencies: Flask, Docker, sqlite3 (standard library).
- AI assistance: used for scaffolding, doc drafting and remediation
  implementation under direction; the threat model, PoC design, verification
  methodology and findings analysis were specified and reviewed by the
  project author.
