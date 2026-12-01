# Response Runbook

Operational procedures for the detection controls defined in
`docs/detection.md`. Each runbook entry assumes the on-call engineer has
access to the lab host and `docker compose` CLI.

## R-1: Alert "plugin registered under prod dependency name" (D-1)

**Trigger**: `plugin.registered` where the name matches a prod pipeline
dependency and the actor's team differs from the current owner.

1. Read the audit event: `docker compose exec dashboard sqlite3 /var/lib/dashboard/app.db "select * from audit_log where event_type='plugin.registered' order by id desc limit 5"`.
2. Compare the new digest with the previous registration's digest.
3. If the actor is not the owning team: **suspend the plugin registration**
   (hardened build: registration of namespaced names is rejected by design;
   investigate how it was accepted), then check the last 10 deploys for
   executions that resolved this name.
4. If any deploy executed with the shadowed plugin: treat as incident, go to
   R-4.

**Recovery**: re-register the legitimate tarball from a verified source;
rotate the runner service token (R-5) if the actor had runner access.

## R-2: Alert "artifact digest changed" (D-2)

**Trigger**: `plugin.digest_changed` for any plugin.

1. Verify the change against the release calendar / CHANGELOG: is this an
   expected plugin update?
2. Expected: mark the alert resolved with the release reference.
3. Unexpected: quarantine the plugin (remove the registration row and the
   mirror object), then diff the tarball contents against the previous
   version. Focus on `hook.sh` and any file paths traversing upward
   (`../`), which indicate the F-05 Zip-Slip payload.

**Recovery**: restore the previous tarball from the last known-good copy;
re-run the benign replay to confirm the pipeline is healthy.

## R-3: Alert "deploy executed without direct approval" (D-3)

**Trigger**: `deploy.executed` where `approved_by IS NULL` (rescue path used).

1. Identify the deploy and the artifact it executed.
2. Check who proposed it and whether the inherited approval was for the same
   artifact **and** a legitimate release.
3. If unauthorized: stop further deploys of this artifact (hardened build
   rejects them; vulnerable build: revoke the runner token, R-5).

**Recovery**: mark the deploy rolled back in the deploy table, re-run the
correct approval flow, and file the stale-approval finding for permanent
design fix tracking.

## R-4: Confirmed runner compromise

**Trigger**: evidence of plugin poisoning reaching execution (R-1/R-2/R-3
linked to an unauthorized actor), or the D-4 SSRF alert firing.

1. **Contain**: stop the runner container
   (`docker compose stop runner`); revoke the runner service token (R-5).
2. **Assess**: check `/pwned/` inside the runner image and any container the
   attacker's Docker-socket access may have created
   (`docker ps -a | grep -v deploy-dash-lab`).
3. **Eradicate**: remove the poisoned plugin registration + mirror object;
   rotate the cloud credential shown in the vault (the lab credential
   `AKIA-FAKE-9876543210` stands in for a real rotation).
4. **Recover**: rebuild the runner from the image (`docker compose up -d
   --build runner`), re-run `python3 tests/smoke.py` and the benign replay.
5. **Learn**: map the timeline from the audit log; file findings against the
   chain steps that were reachable.

## R-5: Rotate the runner service token

1. Generate a new token (hardened build: tokens are per-runner and expiring).
2. Update the runner's environment and restart it.
3. Confirm the benign replay passes with the new token.

## Alert tuning notes

- D-2 fires on every legitimate plugin update by design (low volume, high
  value). If this becomes noisy, the correct tuning is a release-calendar
  allowlist, **not** disabling the rule.
- D-3 fires on every rescue-path execution. After the design fix (approval
  keyed to a specific deploy record), the rescue path should be impossible
  and this alert becomes a critical-severity invariant check.
