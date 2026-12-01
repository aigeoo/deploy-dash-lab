# Remediation

Status: **all ten fixes implemented and verified**. Each fix has three pieces
of evidence: blocked on the hardened build, blocked with *only its own fix*
active (isolation), and the benign replay green in every one of those runs.
The results are in `evidence/SUMMARY.md`.

## How a fix is switched on

- Application fixes: `fixed("A0x")` in the service code, active when the
  fix id is in `LAB_FIXES`.
- Infrastructure fixes: Compose overlays in `compose/`, added by
  `python3 -m labkit.lab up` when A05 or A10 is selected.
- Secrets used by fixes (node key, mirror token, vault key) come from the
  git-ignored `.env`. A service refuses to start if a fix needs a secret
  that is missing (`labconfig.secret`).

To see a single fix's code, search for its gate: `git grep -n 'fixed("A03")'`.

## Controls

| Finding | Control | Where | Isolation evidence (A0x only) |
| --- | --- | --- | --- |
| F-01 (A07) | Node key exchanged for a 5-minute random token; only its hash is stored; the static token is rejected | `issue_runner_token`, `runner_token_valid`, `runner.runner_token` | static token gets HTTP 403 |
| F-02 (A02) | AES-256-GCM, random nonce, key from `.env` | `seal` | offline decryption with the old key fails |
| F-03 (A01) | `team/name` namespaces, owner-only registration, curated aliases win resolution | `register_plugin`, `resolve_plugin` | bare-name registration gets HTTP 400; prod resolves to `platform/…` |
| F-04 (A08) | Mirror token for fetch and upload; server-computed digest pinned; runner re-verifies before extraction | `mirror.authenticate`, `register_plugin`, `runner.run_deploy` | upload refused; pinned digest is not the poisoned one |
| F-05 (A06) | Member validation plus `tarfile` `filter="data"` | `runner.extract_plugin`, `check_member` | `UnsafeArchive: path traversal …` |
| F-06 (A05) | Docker socket mount removed; `/admin/env` requires lead | `compose/fix-a05.yml`, `admin_env` | socket absent in the runner |
| F-07 (A03) | Allowlisted file name, read in-process without a shell | `tail_log` | HTTP 400 `invalid log path` |
| F-08 (A04) | Execute only `approved` records, once; denials audited | `runner_execute` | HTTP 409 `deploy not approved` |
| F-09 (A10) | Credential service on an isolated `controlplane` network | `compose/fix-a10.yml` | `metadata.internal` does not resolve from the runner |
| F-10 (A09) | Structured audit catalogue plus metadata sensor, consumed by D-1..D-4 | `catalogue_audit`, `metadata.authorized`, `scripts/detect.py` | chain visible as `plugin.registered` |

## Legitimate behaviour preserved

`benign/replay.py` fails on any non-2xx response and checks results, not only
status codes. It does the following:

1. A developer proposes a deploy, a lead approves it, and **the runner
   executes it end to end**: plugin resolution, download, digest
   verification, extraction, hook, execute.
2. The runner tails the build log.
3. The lead reads the vault.
4. The platform team publishes and registers a new version of its own plugin
   (`platform/build-notifier`). The test checks that the pinned digest equals
   the published bytes.
5. The prod plugin still resolves to `platform/deploy-runner-utils`.

These steps pass on the vulnerable build, the hardened build, and each of the
ten single-fix builds.

## Defence in depth

The hardened build stops the chain at several independent points. Every
control blocks its own step by itself (isolation runs), so removing any one
control still leaves the later steps blocked. For example, with F-03's
namespace check removed, the F-04 mirror token and digest verification still
prevent the poisoned plugin from executing. F-10 also makes the attempt
visible (D-1).

## Remaining risk

See the limitations in `docs/findings.md` and the "Known limitations"
section of the README. The most significant items are:

- the mirror token is a shared publishing credential (no per-team signing);
- the audit log is not tamper-evident;
- the runner bootstrap uses a long-lived node key.
