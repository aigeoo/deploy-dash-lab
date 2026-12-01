# Measurable Security Objectives and Acceptance Criteria

Written **before** implementation, per the challenge requirement ("define
measurable success criteria before starting"). Status links to evidence.

## Lab scope (authorized targets only)

| Asset | Role | Authorization |
| --- | --- | --- |
| `dashboard` (Flask, 127.0.0.1:8080) | Internal deploy dashboard | Lab-owned container |
| `runner` | Build runner with Docker socket mount | Lab-owned container |
| `mirror` (127.0.0.1:8081) | Internal artifact mirror | Lab-owned container |
| `metadata` (`metadata.internal`) | Cloud metadata / secrets stand-in | Lab-owned container |
| `attacker` | Simulated external host | Lab-owned container |

All services run locally via `docker compose`; no third-party targets, real
credentials, or personal data are used. All tokens in the repository are
explicitly fake seed values.

## Trust boundaries

1. **Host workstation → dashboard** (`127.0.0.1:8080`): models an engineer on
   the internal network reaching the dashboard.
2. **Host workstation → mirror** (`127.0.0.1:8081`): models a developer
   workstation that can push plugin tarballs; the mirror is unauthenticated by
   design (this is finding A08).
3. **`internal` network**: flat segment shared by dashboard, runner, mirror and
   metadata in the vulnerable build; the hardened build separates `metadata`
   onto a `controlplane` network (F-09 fix) and removes the runner's Docker
   socket (F-06 fix).
4. **`edge` network**: models the internet; only the dashboard is exposed.

## Measurable acceptance criteria

| # | Criterion | Verified by | Status |
| --- | --- | --- | --- |
| AC-1 | Every one of the 10 OWASP Top 10 (2021) categories is present as a seeded, documented weakness | `docs/findings.md` catalogue | ✅ done |
| AC-2 | Each weakness has a PoC that succeeds on the vulnerable build | `evidence/before/verify_output.txt` | ✅ done |
| AC-3 | Each weakness has a remediation whose diff shows only that fix | `hardened("A0x")` gates in code; fix inventory in `docs/remediation.md` | ✅ done |
| AC-4 | After remediation, every PoC is blocked **and** the benign replay still succeeds | `evidence/after/verify_output.txt` | ✅ done |
| AC-5 | The full kill chain produces no audit events on the vulnerable build (detection gap proven) | `poc/poc_a09_logging.py` | ✅ done |
| AC-6 | At least one detection control with documented false positives/negatives and a runbook | `scripts/detect.py` (D-1..D-4), `docs/detection.md`, `docs/runbook.md` | ✅ done |
| AC-7 | A reviewer can reproduce the lab from scratch with documented commands | README → `make lab-up && make verify` | ✅ done |
| AC-8 | Kill chain reaches the crown-jewel credential end to end | `poc/poc_a10_ssrf.py` | ✅ done |

## Assumptions and limitations

- The lab models a **single internal deployment platform**; real environments
  add SSO, network micro-segmentation and MFA that are out of scope.
- The `metadata` stand-in simplifies IMDS to a bearer-token API.
- The runner's Zip-Slip helper models a class of real CVEs rather than
  reproducing one specific CVE; the equivalent real-world flaw is documented
  per-finding in `docs/findings.md`.
- Docker-in-Docker is out of scope; the Docker socket mount (A05) is the
  modelled container-escape equivalent.
