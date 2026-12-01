# Detection Design

This document specifies the detection controls added in the remediation phase,
including the benign activity they must not flag and the false-positive /
false-negative analysis the challenge requires.

## Detection philosophy

The kill chain (see `docs/threat-model.md`) has four naturally observable
moments. Each gets a control; each control is evaluated against the benign
replay (`benign/replay.sh`), which must remain alert-free.

## D-1: Plugin registration audit event (fixes the F-10 gap)

- **Event**: `plugin.registered` with actor, plugin name, digest, mirror path.
- **Rule**: alert when a registered plugin's name matches a name already used
  by a prod pipeline dependency (shadowing attempt, F-03).
- **Benign behaviour**: `deploy-runner-utils` is registered once by the seed;
  the replay does not register plugins, so no alert.
- **False positives**: a team legitimately re-registering a shared utility
  plugin after an update. Resolution: the rule fires only when the
  registering actor's team differs from the current owner team; same-team
  updates are logged but silent. Residual risk: a compromised account of the
  owning team is not flagged by this rule (compensating control: D-2).

## D-2: Artifact digest change alert (detects F-04 swap)

- **Event**: `plugin.digest_changed` emitted whenever a registration produces a
  digest different from the previous registration of the same name.
- **Rule**: always alert (low volume by design).
- **Benign behaviour**: legitimate plugin updates do trigger this alert; this
  is documented as an accepted FP with a runbook step to verify the change
  against the release calendar (see `docs/runbook.md` R-2).
- **False negatives**: an attacker who registers the poisoned tarball under a
  *new* name and repoints a pipeline config escapes this rule; covered by D-1
  and D-3 respectively.

## D-3: Stale-approval usage alert (detects F-08 abuse)

- **Event**: the deploy record's approval is inherited rather than direct
  (`approved_by IS NULL` at execute time but executed anyway).
- **Rule**: alert on every `deploy.executed` where `approved_by IS NULL` -
  i.e. the rescue path was used at all.
- **Benign behaviour**: the benign replay always approves explicitly, so no
  alert. 
- **False negatives**: an attacker who *does* compromise a lead account
  approves directly and bypasses this rule (compensating control: audit
  actor on `deploy.approved`, reviewed in the runbook).

## D-4: Egress and metadata-fetch alert (detects F-09 SSRF)

- **Event**: any request from the runner container to `metadata.internal` that
  does not originate from the dashboard's service account.
- **Rule**: alert on runner→metadata connections (the runner has no
  legitimate need to read cloud credentials directly; only the dashboard's
  vault flow does).
- **Benign behaviour**: the benign replay never touches metadata from the
  runner. 
- **False positives**: none in the current lab topology; if a future plugin
  legitimately needs metadata (e.g. cloud SDK auto-discovery), this rule
  would need an allowlist, documented as a tuning step.
- **False negatives**: an attacker who steals the *dashboard's* identity
  first and queries metadata as that identity (harder path, out of chain).

## Coverage summary

| Chain step | Detection |
| --- | --- |
| A07 token leak | Not directly detectable (static secret by design) - fixed by removal, detection is D-3/D-4 downstream |
| A01/A08 plugin shadow + swap | D-1, D-2 |
| A06 Zip-Slip | Side effect of D-2 (poisoned tarball) - direct detection would need runner syscall audit (out of scope) |
| A03 injection | Dashboard access log records the request; alert on `path` containing shell metacharacters (simple rule, listed for completeness) |
| A04 stale approval | D-3 |
| A05 socket mount | Configuration control (removed), not runtime detection |
| A10 SSRF | D-4 |
| A09 silence | All of the above exist *because* of the F-10 fix |

## What detection does not cover (documented gaps)

- Slow, low-volume chains that stay under any rate-based rule.
- Compromise of a lead account, which makes approvals "legitimate".
- Anything outside the dashboard/runner/mirror topology (e.g. host-level
  persistence via the Docker socket before D-4 fires).
