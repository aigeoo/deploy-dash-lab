# Findings Catalogue

One finding per OWASP Top 10 (2021) category, ordered by the kill chain. Each
finding states the weakness, conditions, evidence, impact and limitations.

Evidence directory: `evidence/before/` (vulnerable build),
`evidence/after/` (hardened build, produced by the remediation phase).

---

## F-01 (A07) Authentication failures - static, non-expiring CI token

- **Weakness**: the build runner authenticates with a static token
  (`svc-ci-static-token-0001`) committed in `lab/runner/seeds.env`. No expiry,
  no revocation, shared by every script.
- **Conditions**: anyone with repository access, or anyone who reads one leaked
  log/script, holds a valid runner identity permanently.
- **Evidence**: `poc/poc_a07_auth.sh` - the repo-seeded token is accepted by
  two runner endpoints (200 responses).
- **Impact**: the entire chain starts here; runner identity is the pivot into
  plugin execution and deploy state.
- **Limitations**: models a shared service credential; real systems add per-node
  tokens with rotation, which is the recommended fix.

## F-02 (A02) Cryptographic failures - ECB-mode vault blob with baked-in key

- **Weakness**: `/api/vault` returns the cloud credential "encrypted" by
  XOR-ing each 8-byte block against the same half of a hard-coded key
  (`deploydash-static-key!!`, visible in image source). Identical plaintext
  blocks produce identical ciphertext blocks; the key ships beside the data.
- **Conditions**: read access to the vault endpoint (any lead account) or to
  the image source.
- **Evidence**: `poc/poc_a02_crypto.py` - ciphertext hexdump shows repeated
  blocks; credential `AKIA-FAKE-123` recovered offline using the image key.
- **Impact**: the crown jewel is recoverable by anyone who can read the blob;
  "encryption" provides no real protection.
- **Limitations**: the lab implements an ECB-equivalent transform manually to
  avoid crypto dependencies; real AES-ECB has the same block-equality property,
  so the demonstration is faithful to the class.

## F-03 (A01) Broken access control - plugin name shadowing

- **Weakness**: any authenticated user can register a plugin under any name,
  including `deploy-runner-utils`, the bare name prod pipelines resolve.
  There is no per-team namespace and no privilege distinction between
  registering for your own project and shadowing a prod dependency.
- **Why registration alone redirects prod**: pipelines resolve plugin
  references by bare name *at run time* (lazy resolution), not by a digest
  pinned in the pipeline config, so the newest registration under a name wins
  immediately.
- **Conditions**: any dev account (`alice`).
- **Evidence**: `poc/poc_a01_access_control.sh` - dev-registered plugin replaces
  the seed plugin as the resolution result.
- **Impact**: attacker chooses the code that later executes inside the runner.
- **Limitations**: the fix (namespacing) is enforced in the registry, not the
  mirror; the mirror itself stays unauthenticated (see F-04).

## F-04 (A08) Software and data integrity failures - unsigned tarball over HTTP

- **Weakness**: plugin tarballs are fetched over plain HTTP with no digest
  verification against a registry-published hash; the mirror accepts pushes
  from any container. Whoever can reach the mirror controls what the runner
  executes.
- **Conditions**: network reachability of the mirror (any internal container)
  and a registered plugin name (F-03).
- **Evidence**: `poc/poc_a08_integrity.sh` - poisoned tarball pushed, registered
  and confirmed as the canonical digest.
- **Impact**: arbitrary code execution inside the build runner during deploys.
- **Limitations**: HTTPS alone would not fix this (the mirror has no auth);
  the real fix is digest pinning at registration + fetch-time verification.

## F-05 (A06) Vulnerable and outdated components - Zip-Slip extraction

- **Weakness**: the runner's tarball extractor trusts archive member names
  (`../../../pwned/host-pwned.txt` escapes the plugin directory). This models
  the path-traversal class of real unpacker CVEs without reproducing one.
- **Conditions**: ability to control a tarball's contents (F-04).
- **Evidence**: `poc/poc_a06_component.sh` - file written to `/pwned/` inside
  the runner container, outside the plugin directory.
- **Impact**: writes anywhere the runner user can reach, including mounted
  paths; combined with F-06 this is a container escape primitive.
- **Limitations**: models the flaw class rather than a specific CVE; a real
  engagement would map to the actual pinned library's advisory.

## F-06 (A05) Security misconfiguration - Docker socket in the runner

- **Weakness**: the runner container mounts `/var/run/docker.sock` "for nested
  builds"; additionally, the dashboard ships an unauthenticated `/admin/env`
  debug endpoint that reveals image and environment layout.
- **Conditions**: command execution inside the runner container (F-05/F-08).
- **Evidence**: `poc/poc_a05_misconfig.sh` - Docker socket reachable from
  inside the runner; host daemon answers `_ping`; `/admin/env` open.
- **Impact**: the host Docker daemon is controllable from the runner, so
  container escape equals host compromise.
- **Limitations**: the lab uses the host's real socket; a production fix is a
  rootless sidecar or sysbox-style nested runtime.

## F-07 (A03) Injection - shell command injection via log path

- **Weakness**: `/api/runner/logs` interpolates the `path` query parameter into
  a `tail` shell command; `path=app.log; id` executes arbitrary commands in the
  runner's view of the dashboard API (here: on the dashboard host).
- **Conditions**: runner identity (F-01) or any injected plugin (F-04/F-05).
- **Evidence**: `poc/poc_a03_injection.py` - injected command output (`uid=...`)
  appears in the API response.
- **Impact**: remote code execution on the dashboard container; combined with
  F-06 the runner is the staging ground for host compromise.
- **Limitations**: demonstrated via the runner token rather than a session
  cookie; the class (shell interpolation) is identical either way.

## F-08 (A04) Insecure design - stale-approval rescue path

- **Weakness**: `/api/runner/execute` accepts a deploy whose *artifact name*
  was approved by anyone within 48h, even if this specific proposal was never
  approved and even if the earlier approval was already consumed by an
  execution. Approval is keyed to the artifact string, not to a specific
  deploy record, and approvals are effectively reusable.
- **Conditions**: knowledge of a recently approved artifact name.
- **Evidence**: `poc/poc_a04_design.py` - a fresh unapproved proposal is
  executed end-to-end (HTTP 200, status `executed`).
- **Impact**: the poisoned artifact ships to prod with no human decision.
- **Limitations**: single-user lab data; the design flaw (approval as a
  name-scoped, time-windowed, reusable token) is what a real fix must address.

## F-09 (A10) Server-side request forgery - flat network to metadata

- **Weakness**: the `internal` network is flat: the runner (and any plugin it
  executes) can reach `metadata.internal`, the cloud-metadata stand-in holding
  the production credential. No segmentation or egress control exists between
  the build plane and the control plane.
- **Conditions**: code execution in the runner (F-05/F-07).
- **Evidence**: `poc/poc_a10_ssrf.py` - credential `AKIA-FAKE-9876543210`
  fetched from `metadata.internal` from inside the runner container.
- **Impact**: crown-jewel credential exfiltration - the chain's objective.
- **Limitations**: models IMDS with a bearer token; a real cloud metadata
  service enforces hops+role scoping, which mitigates but does not eliminate
  the class (SSRF from a role-bearing workload is still a live risk).

## F-10 (A09) Security logging and monitoring failures - the chain is silent

- **Weakness**: plugin registration, artifact digest changes and the
  stale-approval rescue produce no audit events; deploy logs record the
  artifact *name* but not its digest, so poisoning is not just undetected but
  also unreconstructable.
- **Conditions**: always (this is the absence of a control).
- **Evidence**: `poc/poc_a09_logging.py` - the full chain runs and generates
  zero `plugin.*` audit events.
- **Impact**: no detection, no forensics, no alerting; attackers operate
  invisibly.
- **Limitations**: remediation here covers structured audit logging + a
  digest-change alert; a full SIEM pipeline with retention is out of scope.

---

## Limitations noted for the lane

- All results are **simulated** (container lab); no physical measurements.
- The chain is deterministic by design (no race conditions), which trades
  realism for repeatability.
- The `attacker` container is present for topology completeness but the chain
  entry is a *compromised insider credential*, so most PoCs run from the host
  workstation persona (also on the internal segment).
