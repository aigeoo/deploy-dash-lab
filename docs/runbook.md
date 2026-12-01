# Response Runbook

Procedures for the alerts in `docs/detection.md`. They assume shell access to
the lab host and the repository checked out.

Commands used throughout:

| Command | What it does |
| --- | --- |
| `make detect` | Current alerts with a one-line summary each |
| `make audit` | Full audit log as JSON lines (pipe to `grep` or `jq`) |
| `docker compose logs --no-color runner` | Runner activity, including digest checks |

## R-1: Prod dependency registered by a non-owning team (D-1)

1. Identify the actor and plugin name:
   `make audit | grep -E 'plugin\.(registered|register_denied)'`.
2. **If the event is `plugin.register_denied`**: prevention worked. Confirm
   the account's recent activity is otherwise normal (`make audit | grep
   '"actor": "<user>"'`), and treat a repeated attempt as account compromise
   (step 4).
3. **If the event is `plugin.registered`**, the registry accepted it. That
   means A01 is not enforced, which is itself an incident. Then:
   1. Check whether the name now resolves to the new record (`GET
      /api/runner/resolve/deploy-runner-utils` with a runner token).
   2. Suspend deploys.
   3. List deploys executed since the registration time (`GET /api/deploys`).
4. **Contain**: disable or rotate the actor's API key and remove the
   rogue plugin record. If any deploy executed with it, go to R-4.

**Recovery**: re-register the prod plugin from the platform team's verified
tarball, then run `make benign`.

## R-2: Plugin digest changed outside an owner release (D-2)

1. Read the `old_sha256`, `new_sha256` and actor from the alert.
2. Compare against the owning team's release record. An expected change is
   closed with the release reference.
3. Unexpected:
   1. Quarantine the plugin: remove the mirror object and the registry row.
   2. Diff the tarball against the last known-good one. Look at `hook.sh` and
      any member path containing `../` or an absolute path (F-05 pattern).
4. Check the runner log for `digest verified` or `digest mismatch` lines
   around the change.

**Recovery**: restore the last known-good tarball, re-register it, then run
`make benign`.

## R-3: Execution without direct approval (D-3)

1. Identify the deploy: `make audit | grep -E 'deploy\.(executed|execute_denied)'`.
2. `deploy.execute_denied`: prevention worked. Find who proposed the record
   and why the runner tried to execute it. Repeated denials for the same
   artifact suggest an attempt to reuse an approval.
3. `deploy.executed` with `approval_source: inherited:<id>`: an unapproved
   change reached its environment, so this is an incident:
   1. Roll the service back to its previous version.
   2. Confirm A04 is active (`GET /healthz` lists it).
   3. Re-run the approval flow properly.

## R-4: Credential request to the metadata service, or confirmed runner compromise (D-4)

1. **Contain**: `docker compose stop runner`.
2. **Revoke**:
   - rotate `RUNNER_NODE_KEY` and `MIRROR_TOKEN` in `.env`;
   - rotate the cloud credential (in this lab, the fake `AKIA-FAKE-…` stands
     in for a real rotation).
3. **Assess**:
   - inspect `/tmp/plugins` and `/pwned` in the runner container;
   - in the vulnerable profile, list containers the Docker socket may have
     created: `docker ps -a --filter "label!=com.docker.compose.project=deploy-dash-lab"`.
4. **Eradicate**: remove the poisoned plugin (R-2 step 3), and rebuild the
   runner: `python3 -m labkit.lab up all`.
5. **Recover**: run `make smoke` and `make benign`.
6. **Learn**: rebuild the timeline from `make audit` and the metadata sensor
   events (`docker compose logs --no-color metadata`).

## R-5: Rotate runner and mirror secrets

1. Delete `.env` and run `make secrets` to generate new random values.
2. Restart the lab: `python3 -m labkit.lab up all`. Existing runner tokens
   expire within 5 minutes anyway.
3. Verify with `make smoke` and `make benign`.

## Alert tuning notes

- D-2 owner-release suppression is a deliberate trade-off (see detection.md).
  If owner accounts are not trusted, remove `is_owner_release` and accept the
  measured false-positive rate instead.
- Never silence D-3 or D-4. Both should be near zero in normal operation, so
  any alert is worth a person's time.
