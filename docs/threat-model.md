# Threat Model

## System under test

An internal deployment dashboard ("deploy-dash") used by a 40-engineer company
to ship services to production. Developers propose deploys, a tech lead
approves them, and a shared build runner executes them using build plugins
fetched from an internal artifact mirror. The runner holds cloud credentials
so it can push artifacts to the company's cloud account.

## Assets and impact

| Asset | Owner | Impact if compromised |
| --- | --- | --- |
| Cloud credentials (`AKIA-FAKE-...`) in vault | Company | Full cloud account takeover - highest value target |
| Plugin registry + mirror | Platform team | Code execution inside the build runner |
| Deploy approval state | Tech leads | Unauthorized prod releases |
| Audit log | Security | Loss of forensic trail |

## Users / personas

- **alice** - developer (`role=dev`): proposes deploys, registers build plugins.
- **bob** - tech lead (`role=lead`): approves prod deploys.
- **svc-ci** - build runner service account (`role=svc`): executes deploys.
- **attacker** - threat actor (see below).

## Threat actors

1. **Malicious or compromised developer** (primary for this chain): a valid
   low-privilege account; models a phished colleague or malicious insider.
2. **External internet attacker**: can reach only what the dashboard exposes;
   in this chain they are out of scope for the entry step but relevant to the
   flat-network limitation.
3. **Malicious dependency author**: supplies a poisoned plugin tarball, either
   by name-shadowing a legitimate plugin or by directly pushing to the mirror.

## Attack chain under test ("poisoned artifact")

```
   developer account            build runner                crown jewels
  ┌───────────────┐   A07    ┌──────────────┐   A05    ┌──────────────┐
  │ 1. static CI  │◄─────────│ runner uses  │          │ 10. SSRF to  │
  │    token leak │          │ shared token │          │  metadata =  │
  └───────┬───────┘          └──────▲───────┘          │  cloud creds │
          │  A01/A08                │                  └──────▲───────┘
  ┌───────▼───────┐          ┌──────┴───────┐   A06   ┌──────┴───────┐
  │ 2. shadow     │─────────►│ 6. Zip-Slip  │────────►│ 9. runner-   │
  │  prod plugin  │  plain   │  escape from │ escape  │  side SSRF   │
  │ 3. unsigned   │  HTTP    │  plugin dir  │         │ (flat net)   │
  │    tarball    │          └──────┬───────┘         └──────────────┘
  └───────────────┘                 │ A03
                          ┌─────────▼────────┐
                          │ 7. shell inject  │
                          │ 8. A04 stale-    │
                          │    approval      │
                          └──────────────────┘
```

Entry (A07): the CI runner's static, non-expiring token is committed in
`lab/runner/seeds.env`; anyone with repo access holds a valid runner identity.
Escalation (A01/A08): a dev registers a plugin under the prod plugin's bare
name; the mirror serves it over plain HTTP with no digest check. Execution
(A06): the runner's tarball extraction trusts member paths (Zip-Slip). Pivot
(A03/A04): shell injection in the log-tail endpoint gives command execution in
the runner; the stale-approval design flaw pushes the poisoned artifact to
prod without any human approval. Impact (A05/A10): the runner's Docker socket
mount plus the flat internal network mean command execution becomes host
control and metadata access - the cloud credential. Cover (A09): none of the
plugin-registration, artifact-swap or stale-approval steps produce audit
events, so the chain is forensically invisible.

## Security objective (measurable)

> No path exists from a low-privilege developer credential to the cloud
> credential, and every attempted step of that path emits a detectable event.

Operationalized as:

- vulnerable build: `tests/verify.py --profile vulnerable` shows all 10 PoCs
  succeed and A09 shows zero audit events for the chain (detection gap).
- hardened build: `tests/verify.py --profile hardened` shows all 10 PoCs
  blocked while `benign/replay.sh` still succeeds.

## Trust boundaries

See `docs/acceptance.md` for the four boundaries (workstation→dashboard,
workstation→mirror, flat `internal` segment, `edge` segment).
