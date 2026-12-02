# Findings

One finding per OWASP Top 10 (2021) category, ordered along the kill chain
(see `docs/threat-model.md`). Each entry states the weakness, the conditions,
evidence, impact, the fix, how the fix is verified, and limitations.

Evidence:

- `evidence/before/`: vulnerable build;
- `evidence/after/`: hardened build;
- `evidence/isolation/`: each PoC run with **only its own fix** active, which
  proves that the named control is what blocks it.

The table in `evidence/SUMMARY.md` shows all three.

| Finding | OWASP | Weakness | Fix (gate) |
| --- | --- | --- | --- |
| F-01 | A07 | Static, committed runner token | `fixed("A07")` |
| F-02 | A02 | ECB-style vault blob, key in image | `fixed("A02")` |
| F-03 | A01 | Plugin name shadowing | `fixed("A01")` |
| F-04 | A08 | Unauthenticated mirror, no integrity check | `fixed("A08")` |
| F-05 | A06 | Zip-Slip in plugin extraction | `fixed("A06")` |
| F-06 | A05 | Docker socket mount, open debug endpoint | `compose/fix-a05.yml`, `fixed("A05")` |
| F-07 | A03 | Shell injection in log path | `fixed("A03")` |
| F-08 | A04 | Stale-approval rescue path | `fixed("A04")` |
| F-09 | A10 | Runner can reach the credential service | `compose/fix-a10.yml` |
| F-10 | A09 | The chain leaves no audit trail | `fixed("A09")` + detection D-1..D-4 |

---

## F-01 (A07) Identification and authentication failures: static runner token

- **Weakness**: the runner authenticates with one shared, non-expiring token
  committed in `lab/runner/seeds.env`.
- **Conditions**: read access to the repository, or to any log or script that
  contains the token.
- **Evidence**: `poc/poc_a07_auth.py`; the token is accepted by
  `/api/runner/logs` and `/api/runner/resolve`.
- **Impact**: a permanent runner identity, which is the pivot for F-07 and F-08.
- **Fix**: the runner exchanges a node key (from the git-ignored `.env`) at
  `POST /api/auth/token` for a random token that expires after 5 minutes. Only
  its SHA-256 is stored. The static token is rejected (`runner_token_valid`).
- **Verified by**: isolation run with A07 only, where the PoC gets HTTP 403.
  The benign replay obtains tokens through the new flow.
- **Limitations**: the node key is still a long-lived bootstrap secret;
  production would use workload identity (OIDC) instead.

## F-02 (A02) Cryptographic failures: ECB-style vault blob, key in the image

- **Weakness**: the credential is "encrypted" with a block-wise XOR under a
  key hard-coded in the dashboard source. Equal plaintext blocks give equal
  ciphertext blocks, and the key ships beside the data.
- **Conditions**: a lead account, or anyone who obtains the blob and the image.
- **Evidence**: `poc/poc_a02_crypto.py` recovers `AKIA-FAKE-123` offline.
- **Impact**: the "protected" credential is effectively plaintext.
- **Fix**: AES-256-GCM (`cryptography` library) with a random 96-bit nonce
  and associated data. The key is a 32-byte value from `.env` and is never in
  source (`seal`).
- **Verified by**: isolation run with A02 only, where decryption with the old
  key fails.
- **Limitations**: the key is in the dashboard's environment; a real
  deployment would use a KMS.

## F-03 (A01) Broken access control: plugin name shadowing

- **Weakness**: any user can register any plugin name. Resolution prefers an
  exact-name match over the curated alias, so registering the bare name
  `deploy-runner-utils` redirects the prod pipeline.
- **Conditions**: any developer account (`alice`).
- **Evidence**: `poc/poc_a01_access_control.py`; resolution returns a plugin
  owned by `team-alpha`.
- **Impact**: the attacker chooses the code the runner executes.
- **Fix**: names must be `team/name` in the caller's own namespace, and
  curated aliases always win (`register_plugin`, `resolve_plugin`).
  Rejections are audited as `plugin.register_denied`.
- **Verified by**: isolation run with A01 only, where registration gets 400
  and resolution still returns `platform/deploy-runner-utils`.
- **Limitations**: team membership is a static column; no group management.

## F-04 (A08) Software and data integrity failures: unauthenticated mirror, no integrity check

- **Weakness**: anyone on the network can overwrite tarballs on the mirror,
  and the runner executes whatever bytes it downloads.
- **Conditions**: network reach to the mirror.
- **Evidence**: `poc/poc_a08_integrity.py`; a poisoned tarball is uploaded
  and its digest becomes the pinned one.
- **Impact**: arbitrary code execution in the runner during deploys.
- **Fix**:
  1. The mirror requires `X-Mirror-Token` for fetch and upload.
  2. The dashboard computes the SHA-256 at registration from the mirror's
     bytes; it is never supplied by the caller.
  3. The runner re-verifies the digest before extraction and aborts with exit
     code 3 on a mismatch.
- **Verified by**: isolation run with A08 only, where the upload is refused
  and the registered digest is not the poisoned one. The benign replay
  publishes and registers a legitimate plugin.
- **Limitations**: any holder of the mirror token can publish. Per-team
  signing (for example cosign) would bind artifacts to their publisher.

## F-05 (A06) Vulnerable and outdated components: Zip-Slip extraction

- **Weakness**: the runner's extractor trusts member names, so
  `../../../pwned/host-pwned.txt` is written outside the plugin directory.
  This models the archive path-traversal class rather than one specific CVE.
- **Conditions**: control of a tarball's contents (F-04).
- **Evidence**: `poc/poc_a06_component.py`; the file appears at `/pwned/`.
- **Impact**: arbitrary file writes inside the runner, which combine with F-06.
- **Fix**: every member is validated (regular files and directories only,
  resolved path inside the destination), then extracted with tarfile's
  `filter="data"` (`extract_plugin`, `check_member`).
- **Verified by**: isolation run with A06 only, where
  `UnsafeArchive: path traversal in member '../../../pwned/host-pwned.txt'`
  is raised.
- **Limitations**: none beyond the modelled class.

## F-06 (A05) Security misconfiguration: Docker socket mount and open debug endpoint

- **Weakness**: the runner mounts the host's `/var/run/docker.sock`, and
  `/admin/env` is unauthenticated.
- **Conditions**: code execution in the runner (F-05, F-04).
- **Evidence**: `poc/poc_a05_misconfig.py`; the host daemon answers `_ping`
  from inside the runner.
- **Impact**: container escape becomes control of the host.
- **Fix**: `compose/fix-a05.yml` removes the mount, and `/admin/env` requires
  the lead role.
- **Verified by**: isolation run with A05 only, where the socket is absent.
- **Limitations**: the vulnerable profile uses the **real** host socket.
  Run it in a VM (see the README warning).

## F-07 (A03) Injection: shell command injection in the log path

- **Weakness**: `/api/runner/logs` interpolates `path` into a `tail` shell
  command.
- **Conditions**: a runner token (F-01).
- **Evidence**: `poc/poc_a03_injection.py`; `id` output appears in the
  response.
- **Impact**: code execution in the dashboard container.
- **Fix**: the name is allowlisted against `[A-Za-z0-9._-]+`, and the file is
  read in-process; no subprocess or shell (`tail_log`).
- **Verified by**: isolation run with A03 only, where the request gets HTTP 400.
- **Limitations**: none.

## F-08 (A04) Insecure design: stale-approval rescue path

- **Weakness**: an unapproved deploy executes if *any* deploy of the same
  artifact name was approved in the last 48 hours. Approval is keyed to a
  name, not a record.
- **Conditions**: a recently approved artifact name (seeded: deploy #1).
- **Evidence**: `poc/poc_a04_design.py`; a fresh proposal executes with
  HTTP 200.
- **Impact**: changes reach prod without a human decision.
- **Fix**: only a deploy in state `approved` executes. Approval is per
  record, and the `approved → executed` transition happens once. Denials are
  audited as `deploy.execute_denied`.
- **Verified by**: isolation run with A04 only, where the request gets HTTP 409.
- **Limitations**: there is no separation-of-duties rule (a lead could
  approve their own proposal); out of scope.

## F-09 (A10) Server-side request forgery: the runner can reach the credential service

- **Weakness**: one flat network holds the runner and `metadata.internal`, so
  any plugin code can request the cloud credential.
- **Conditions**: code execution in the runner.
- **Evidence**: `poc/poc_a10_ssrf.py` reads `AKIA-FAKE-9876543210`.
- **Impact**: theft of the crown-jewel credential, which is the chain's
  objective.
- **Fix**: `compose/fix-a10.yml` moves the metadata service to an isolated
  `controlplane` network (`internal: true`) that the runner does not join.
- **Verified by**: isolation run with A10 only, where `metadata.internal` does
  not resolve from the runner.
- **Limitations**: the metadata stand-in uses a static bearer token; real
  IMDSv2 adds hop limits and session tokens.

## F-10 (A09) Security logging and monitoring failures: the chain is silent

- **Weakness**: plugin registrations, digest changes, rejected attempts and
  inherited-approval executions produce no audit events; metadata access is
  not logged.
- **Conditions**: always (a missing control).
- **Evidence**: `poc/poc_a09_logging.py` runs the chain and finds none of the
  catalogue events.
- **Impact**: no detection and no forensic reconstruction.
- **Fix**: a mandatory audit catalogue with structured JSON detail:
  - `plugin.registered`, `plugin.register_denied` and `plugin.digest_changed`;
  - `deploy.execute_denied`, plus `approval_source` on `deploy.executed`;
  - `runner.token_issued` and `auth.runner_denied`;
  - metadata sensor events.

  Rules D-1..D-4 consume them (`docs/detection.md`).
- **Verified by**: isolation run with A09 only, where the same chain is
  visible as `plugin.registered`. Detection metrics are in
  `evidence/detection/`.
- **Limitations**: the audit log lives in the same SQLite database as the
  application, so it is not tamper-evident. A real system ships events off-box.

---

## Lane-level limitations

- All results come from a simulated container lab; there are no physical
  measurements.
- The chain is deterministic by design (no timing races), which trades
  realism for repeatability.
- The entry point is a compromised insider credential, so the PoCs run from
  the host, which plays the internal-workstation persona.
