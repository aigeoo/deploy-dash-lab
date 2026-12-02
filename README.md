# Deploy-dash Lab

A self-contained security lab built around an internal deployment dashboard.
It includes:

- a "poisoned artifact" kill chain from a developer account to the cloud
  credential, with one weakness per OWASP Top 10 (2021) category;
- a proof of concept for every step;
- a fix for every step, each shown to block its own step on its own;
- four detection rules with measured precision and recall.

> **Submission details (to complete before submitting)**
> - Author: *TODO*
> - Repository URL and commit or tag to review: *TODO*
> - Walkthrough recording: *TODO*
> - Time spent: *TODO*

## Project and lane

- **Lane**: Cybersecurity: "an authorized security lab with findings, fixes,
  and verification".
- **Problem**: internal deploy platforms hold the keys to production. The
  path from a low-privilege developer to cloud credentials (plugin
  registries, artifact mirrors, approvals, runner isolation) is rarely tested
  end to end.
- **Intended user**: security and platform engineers who want a reproducible
  example of a supply-chain compromise inside a deploy pipeline, and of
  controls that measurably stop it.
- **Main workflow**:
  1. Start the vulnerable build.
  2. Show the legitimate deploy flow and the 10-step chain succeeding.
  3. Start the hardened build.
  4. Show the same flow green and every step blocked.
  5. Prove each fix on its own (isolation).
  6. Show detection catching the attempts.

## Requirements and status

Full criteria, with evidence links and post-implementation amendments, are
in [`docs/acceptance.md`](docs/acceptance.md). The captured results are in
[`evidence/SUMMARY.md`](evidence/SUMMARY.md).

| Criterion | Status |
| --- | --- |
| 10 OWASP categories seeded and documented | ✅ |
| Every PoC succeeds on the vulnerable build, benign replay green | ✅ |
| Every PoC blocked on the hardened build, benign replay green | ✅ |
| Every PoC blocked by **its own** fix alone (isolation), benign replay green | ✅ |
| Detection gap proven on the vulnerable build | ✅ |
| Four detection rules, with measured precision and recall, false positives and negatives, and a runbook | ✅ |
| No hardened-profile secret in Git | ✅ |
| One remediation commit per finding (AC-3) | ⚠️ partial: one gate per fix, grouped commits |

## Setup and run

**Requirements**:

- Linux or macOS with Docker Engine ≥ 24 and **Docker Compose ≥ 2.24** (the
  infrastructure overlays use `!override`);
- Python ≥ 3.11 on the host (standard library only);
- GNU make.

Tested with Docker 29.1, Compose 2.40 and Python 3.12 on Ubuntu 24.04.

> **Warning**: the *vulnerable* build mounts the host Docker socket into the
> runner container (finding F-06). The PoC only sends a read-only `_ping`,
> but run the lab in a VM if a container-to-host path is unacceptable on your
> machine. The hardened build removes the mount.

```bash
make help              # list all targets

make verify            # vulnerable build: benign green, 10/10 PoCs succeed
make verify-hardened   # hardened build: benign green, 10/10 PoCs blocked
make verify-isolation  # each PoC blocked with only its own fix (~4 min)
make metrics           # detection precision/recall on a detection-only lab
make demo              # all three profiles in one scoreboard (~5 min)
make evidence          # regenerate everything under evidence/ (~8 min)
make lab-down          # stop and delete volumes
```

Every `verify*` target starts the lab from a clean state, and the first run
generates `.env` with random secrets. For manual exploration:

```bash
python3 -m labkit.lab up none      # vulnerable; or: all, or a list such as A03,A07
make smoke                         # services answer
make benign                        # legitimate workflows
python3 poc/poc_a01_access_control.py  # any single PoC
make detect                        # current alerts
make audit                         # audit log as JSON lines
```

**Expected results**:

- each `verify*` target ends with `RESULT: <profile> verified (10 checks,
  benign replay green)` and exits with 0;
- `make metrics` prints a table in which every rule reaches recall 1.00 and
  precision 1.00. See `docs/detection.md` for why this is an upper bound.

## Demo and access

- **Scoreboard**: `make demo`, or `python3 -m scripts.demo --from evidence`
  to render the captured run instantly.
- **Walkthrough order**:
  1. `docs/threat-model.md` (scope and chain);
  2. `make verify` and `make verify-hardened`;
  3. `make verify-isolation`;
  4. `make metrics`;
  5. `docs/runbook.md`.
- **Services while the lab is up**:
  - dashboard API at `http://127.0.0.1:8080` (`/healthz` lists the active
    fixes);
  - mirror at `http://127.0.0.1:8081`.
- **Seed identities** (fake, lab only):
  - `alice` / `dev-alice-key-7734` (developer, `team-alpha`);
  - `bob` / `lead-bob-key-9121` (lead, `platform`);
  - runner token `svc-ci-static-token-0001` (this token *is* finding F-01).
- **CI**: `.github/workflows/verify.yml` runs lint and then the three profiles
  on every push.

## Architecture and decisions

See [`docs/architecture.md`](docs/architecture.md) for the topology diagrams
(vulnerable and hardened), component responsibilities, API table, data
model, deploy control flow, and eight recorded decisions with the
alternatives and trade-offs.

In short:

- there are four services: dashboard, runner, mirror and metadata;
- one code base serves both builds, and every fix sits behind
  `fixed("A0x")`, switched by `LAB_FIXES`;
- two infrastructure fixes are Compose overlays in `compose/`;
- `labkit/` holds the host-side tooling that every script shares.

| Path | Contents |
| --- | --- |
| `lab/` | Service code, Dockerfiles, seed plugin, shared `labconfig.py` |
| `compose/` | Infrastructure fix overlays (A05, A10) |
| `poc/` | One PoC per finding; exit 0 = exploited |
| `benign/replay.py` | Legitimate workflows that every profile must keep working |
| `tests/` | Smoke check and the verification harness |
| `scripts/` | Detection rules, detection metrics, demo, evidence capture |
| `docs/` | Threat model, findings, remediation, detection, runbook, architecture, acceptance |
| `evidence/` | Captured runs (see `evidence/SUMMARY.md`) |

## Verification and limitations

**Verification** is done by `tests/verify.py` in three profiles:

- **vulnerable**: every PoC must succeed;
- **hardened**: every PoC must be blocked;
- **isolation**: each PoC must be blocked with only its own fix.

The strict benign replay (`benign/replay.py`) runs in every profile and fails
on any non-2xx response. It includes a real runner deploy and a legitimate
plugin release. Detection is measured separately on a detection-only lab
(`docs/detection.md`).

**Failure handling and recovery**:

- the runner aborts on a digest mismatch (exit code 3) or an unsafe archive
  (exit code 4), and never reports such a deploy as executed;
- services refuse to start if a fix needs a secret that is missing;
- `docs/runbook.md` covers containment, eradication and recovery for each
  alert;
- `make lab-down` and `labkit.lab up` always rebuild from a clean state.

**Known limitations**:

- this is a simulated container lab, not a production system;
- detection results are an upper bound: the rules and the attack samples
  both come from this chain;
- the mirror token is a shared publishing credential; per-team artifact
  signing would be stronger;
- the audit log lives in the application database and is not tamper-evident;
- the runner bootstraps from a long-lived node key; production would use
  workload identity;
- the metadata service simplifies IMDS;
- Zip-Slip models a vulnerability class, not one specific CVE;
- AC-3 is only partly met (see `docs/acceptance.md`).

**Next improvement**: sign plugin tarballs per team (cosign) and have the
runner verify signatures. This would remove the shared mirror token from the
trust chain and close the compromised-owner blind spot in D-2.

## Credits and contribution

- **Dependencies**:
  - Flask 3.1 (BSD-3-Clause);
  - gunicorn 23 (MIT);
  - cryptography 44 (Apache-2.0 / BSD);
  - the Docker `python:3.12-slim` base image.

  No external code, datasets or assets are reused.
- **OWASP Top 10 (2021)** is used as the classification scheme.
- **AI assistance**: Claude (Anthropic) was used for:
  - drafting and refactoring code and documentation;
  - reviewing the lab against the challenge requirements;
  - the hardening and verification rework (isolation profile, strict benign
    replay, detection metrics).

  *TODO (author): describe your own contribution here: problem choice,
  threat model, the design of the chain and its fixes, review decisions, and
  what you changed or verified yourself.*
