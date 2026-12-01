# Detection

Detection is the second layer behind prevention. If a preventive control fails
or is bypassed, the attempt must still be visible. The rules are implemented
in `scripts/detect.py` and measured by `scripts/detection_metrics.py`.

## Data sources

| Source | Produced by | Read by |
| --- | --- | --- |
| Dashboard audit log (structured JSON detail) | `audit` / `catalogue_audit` in `lab/dashboard/app.py` | `labkit.client.audit_events` |
| Metadata sensor events (`metadata.credentials_request`) | `lab/metadata/metadata.py` | `labkit.client.metadata_events` |

Both sources only carry the needed events once **F-10 (A09)** is fixed. On
the vulnerable build every rule is blind; that is the detection gap shown by
`poc/poc_a09_logging.py`.

## Rules

| Rule | Fires on | Targets | Response |
| --- | --- | --- | --- |
| D-1 | `plugin.registered` or `plugin.register_denied` for a prod dependency name (`deploy-runner-utils`, any namespace) by a team other than its owner (`platform`) | F-03 shadowing, F-04 swap | Runbook R-1 |
| D-2 | `plugin.digest_changed`, except an owner release (namespaced plugin, namespace = actor's team = previous owner) | F-04 tarball swap | Runbook R-2 |
| D-3 | `deploy.execute_denied`, or `deploy.executed` whose `approval_source` is not `direct` | F-08 stale approval | Runbook R-3 |
| D-4 | Any `metadata.credentials_request` (no workload in this topology needs the credential) | F-09 metadata access | Runbook R-4 |

D-1 also fires on *denied* attempts. On the hardened build, a blocked
shadowing attempt is therefore still an alert. Prevention without visibility
was a gap in an earlier version of this lab.

## How it is measured

`make metrics` starts a **detection-only** lab (`LAB_FIXES=A09`): logging on,
all prevention off. Attacks really happen there, and each rule is judged on
its own rather than credited for what prevention already stopped.

- **Benign phase (false positives)**: N iterations of the legitimate
  workflows from `benign/replay.py`:
  - a real runner deploy;
  - a build-log tail;
  - a vault read;
  - a platform-team release of `platform/build-notifier` (a legitimate digest
    change after the first iteration).

  Any alert raised in this phase counts as a false positive.
- **Attack phase (true positives and false negatives)**: M rounds of the
  existing PoCs. Each PoC is labelled with the rules expected to fire:

  | PoC | Expected rules |
  | --- | --- |
  | `poc_a01` (shadowing) | D-1 |
  | `poc_a08` (swap) | D-1, D-2 |
  | `poc_a04` (stale approval) | D-3 |
  | `poc_a10` (metadata) | D-4 |

## Results

From `evidence/detection/metrics.txt` (20 benign iterations, 5 attack rounds):

| Rule | TP | FN | FP | Recall | Precision |
| --- | --- | --- | --- | --- | --- |
| D-1 | 10 | 0 | 0 | 1.00 | 1.00 |
| D-2 | 5 | 0 | 0 | 1.00 | 1.00 |
| D-3 | 5 | 0 | 0 | 1.00 | 1.00 |
| D-4 | 5 | 0 | 0 | 1.00 | 1.00 |

### D-2 tuning

D-2's first version alerted on every digest change. Measured on 10 benign
iterations and 3 attack rounds, it scored recall 1.00 but **precision 0.25**:
9 false positives, all of them the platform team's legitimate releases. The
rule now ignores owner releases (namespaced plugin, released by the team that
owns the namespace and already owned the plugin). After tuning, precision is
1.00 with recall unchanged. The cost is a new blind spot, listed below.

## False positives (expected in real use)

- **D-1**: the owning team re-homing a prod dependency under a new name, or a
  platform engineer acting from a non-platform account. Triage with R-1;
  allowlist via `PROD_DEPENDENCIES`.
- **D-2**: a legitimate release of an un-namespaced plugin (the hardened
  registry no longer accepts these, so it only applies to legacy records).
- **D-3**: a runner retrying an execution of a deploy that has already been
  executed (`status: executed`) produces `deploy.execute_denied`. This is
  low volume and worth a look anyway.
- **D-4**: a future workload with a legitimate need for the credential.
  Allowlist it by client address in the rule.

## False negatives (known blind spots)

- **Compromised owner account**: a `platform` account releasing a malicious
  update is an owner release, so D-1 and D-2 stay silent (the D-2 tuning
  trade-off). Mitigation: per-team signing and two-person review of
  releases.
- **Lead account compromise**: a malicious but *direct* approval looks
  legitimate to D-3.
- **Metadata access after A10 is fixed**: blocked traffic never reaches the
  sensor. A network-layer sensor (DNS or flow logs) would see the attempt.
- **Rejected runner credentials**: on the hardened build, the static-token
  attempts from the PoCs are logged as `auth.runner_denied`, but no rule
  alerts on them (see `evidence/after/audit_log.jsonl`). A rate-based rule
  (for example, ≥ 3 denials in 5 minutes) is the obvious next rule; it was
  not added because the detection-only profile cannot exercise it (A07 off
  means the static token is accepted).
- **Zip-Slip and shell injection (F-05, F-07)**: no dedicated rule. The
  hardened build blocks them, and the runner logs `refusing plugin` and the
  dashboard logs HTTP 400. A host-level sensor (auditd or Falco) would be
  needed for runtime detection.
- **Evaluation bias**: the rules were written knowing this chain, and the
  attack samples are the same PoCs, so these results are an upper bound.
  Variants such as a new prod dependency name or a different metadata path
  were not measured.

## Response

Each rule maps to a runbook entry in `docs/runbook.md`. `make detect` prints
current alerts, and `make audit` dumps the raw audit log.
