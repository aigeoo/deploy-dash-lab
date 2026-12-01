# Threat Model

## Authorized scope

Everything tested is a container this repository builds and runs on the
reviewer's own machine. There are no third-party targets, no real credentials
and no personal data. Every key and token in the repository is a fake seed
value; hardened-profile secrets are generated locally into the git-ignored
`.env`.

| Asset | Service | In scope |
| --- | --- | --- |
| Cloud credential (`AKIA-FAKE-…`) | `metadata` (and the vault blob in `dashboard`) | yes: crown jewel |
| Plugin registry and resolution | `dashboard` | yes |
| Plugin tarballs | `mirror` | yes |
| Deploy approval state | `dashboard` | yes |
| Build execution | `runner` | yes |
| Audit trail | `dashboard` audit log, metadata sensor | yes |
| Host Docker daemon | host (vulnerable profile only) | reached only by `poc_a05` with a read-only `_ping` |

## System under test

An internal deployment dashboard for a roughly 40-engineer company.
Developers propose deploys and a tech lead approves them. A shared runner
executes them, using the build plugin that the pipeline references by bare
name (`deploy-runner-utils`) and that is fetched from an internal mirror.
See `docs/architecture.md` for the topology and interfaces.

## Personas

- **alice**: developer (`dev`, team `team-alpha`). Proposes deploys and
  registers plugins.
- **bob**: tech lead (`lead`, team `platform`). Approves deploys, owns the
  prod plugin, reads the vault.
- **runner**: build service identity.
- **attacker**: holds alice's credentials (a phished or malicious insider).

## Threat actors

1. **Malicious or compromised developer** (the primary actor for the chain):
   a valid low-privilege account plus internal network access.
2. **Malicious dependency author**: supplies a poisoned plugin through name
   shadowing or by overwriting the mirror object.
3. **Repository reader**: anyone with read access to the source, who
   therefore holds every committed secret.

Out of scope: internet-facing attackers (nothing is published beyond
`127.0.0.1`), physical access, compromise of Docker itself, and compromised
lead accounts (listed as a residual risk).

## Trust boundaries

| # | Boundary | Vulnerable build | Hardened build |
| --- | --- | --- | --- |
| TB-1 | Workstation → dashboard API (`127.0.0.1:8080`) | API keys; runner identity is a committed static token | API keys; runner identity is a short-lived token issued for a node key |
| TB-2 | Workstation → mirror (`127.0.0.1:8081`) | No authentication | Mirror token required |
| TB-3 | Runner → executed plugin code | Bytes trusted as downloaded; extraction trusts member paths | Pinned digest verified; extraction validated |
| TB-4 | Runner → host | Host Docker socket mounted | No socket |
| TB-5 | Runner → credential service | Same flat network | Separate `controlplane` network |

## Attack chain ("poisoned artifact")

```mermaid
flowchart TD
    A["F-01 (A07): static runner token from the repo"] --> C
    B["F-03 (A01): register bare name 'deploy-runner-utils'"] --> C
    C["F-04 (A08): poisoned tarball on the open mirror"] --> D
    D["F-05 (A06): Zip-Slip write during extraction"] --> E
    E["F-07 (A03): shell injection via log path"] --> F
    F["F-08 (A04): execute under a stale approval"] --> G
    G["F-06 (A05): Docker socket = host control"] --> H
    G --> I["F-09 (A10): runner reads the cloud credential"]
    F -.-> J["F-10 (A09): no audit trail at any step"]
    H["host compromise"]
```

1. **Entry**: the attacker holds a developer key and the committed runner
   token (F-01).
2. **Plant**: they register the bare prod plugin name (F-03) and overwrite
   the mirror object with a poisoned tarball (F-04).
3. **Execute**: the runner extracts it, which allows writes outside the
   plugin directory (F-05). The log endpoint gives command execution (F-07),
   and a stale approval pushes the deploy through with no human decision
   (F-08).
4. **Impact**: the Docker socket turns runner code execution into host
   control (F-06), and the flat network exposes the cloud credential (F-09).
5. **Cover**: none of this is logged (F-10).

## Security objective (measurable)

> No step of the path from a developer credential to the cloud credential
> succeeds, each step is blocked by its own control, legitimate workflows
> keep working, and every attempted step that reaches the application is
> visible to detection.

Operationalized by `tests/verify.py` and `scripts/detection_metrics.py`:

| Profile | Command | Pass condition |
| --- | --- | --- |
| vulnerable | `make verify` | benign replay green; 10/10 PoCs succeed |
| hardened | `make verify-hardened` | benign replay green; 10/10 PoCs blocked |
| isolation | `make verify-isolation` | for each finding, benign green and its PoC blocked with only its own fix |
| detection | `make metrics` | every rule fires on its target attack; false positives measured and explained |
