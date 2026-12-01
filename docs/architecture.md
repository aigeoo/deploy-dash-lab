# Architecture

## System overview

Four lab services run under Docker Compose. One code base serves both builds:
every remediation sits behind `fixed("<OWASP id>")`, switched on by the
`LAB_FIXES` environment variable. Two fixes live in infrastructure and are
applied as Compose overlays.

### Vulnerable topology (`LAB_FIXES=` empty)

```mermaid
flowchart LR
    host["Host / reviewer<br/>(PoCs, benign replay, harness)"]
    subgraph internal["internal network (flat)"]
        dashboard["dashboard<br/>Flask + gunicorn<br/>SQLite"]
        runner["runner<br/>executes deploys"]
        mirror["mirror<br/>plugin tarballs"]
        metadata["metadata.internal<br/>cloud credential"]
    end
    sock[("host Docker socket")]
    host -- "127.0.0.1:8080" --> dashboard
    host -- "127.0.0.1:8081 (no auth)" --> mirror
    dashboard -- "fetch tarball" --> mirror
    runner -- "resolve / execute (static token)" --> dashboard
    runner -- "download (no digest check)" --> mirror
    runner -. "F-09: reachable" .-> metadata
    runner -. "F-06: mounted" .-> sock
```

### Hardened topology (`LAB_FIXES=all`)

```mermaid
flowchart LR
    host["Host / reviewer"]
    subgraph internal["internal network"]
        dashboard["dashboard<br/>audit catalogue"]
        runner["runner<br/>short-lived token<br/>digest check<br/>safe extraction"]
        mirror["mirror<br/>token required"]
    end
    subgraph controlplane["controlplane network (internal: true)"]
        metadata["metadata.internal"]
    end
    host -- "127.0.0.1:8080" --> dashboard
    host -- "127.0.0.1:8081 + X-Mirror-Token" --> mirror
    runner -- "node key -> 5-min token" --> dashboard
    runner -- "download + verify pinned SHA-256" --> mirror
    dashboard -- "fetch + compute digest" --> mirror
```

No service joins `controlplane`, so the credential service is unreachable from
the runner. The Docker socket mount is removed.

## Components

| Component | Code | Responsibility |
| --- | --- | --- |
| dashboard | `lab/dashboard/app.py` | Users, deploy state machine, plugin registry and resolution, runner auth, vault, audit log |
| runner | `lab/runner/runner.py` | Executes an approved deploy: resolve plugin, download, verify, extract, run `hook.sh`, report |
| mirror | `lab/mirror/mirror.py` | Stores plugin tarballs; publishes the seed plugin on first start |
| metadata | `lab/metadata/metadata.py` | IMDS stand-in holding the fake cloud credential; JSON sensor events when A09 is on |
| shared config | `lab/common/labconfig.py` | Parses `LAB_FIXES`, `fixed()`, fail-fast secret loading |
| labkit | `labkit/` | Host-side HTTP client, lab lifecycle (`python3 -m labkit.lab up <fixes>`) |
| benign replay | `benign/replay.py` | The legitimate workflows every profile must keep working |
| harness | `tests/verify.py` | Vulnerable, hardened and isolation profiles |
| detection | `scripts/detect.py`, `scripts/detection_metrics.py` | Rules D-1..D-4 and their measured precision and recall |

## Interfaces

Dashboard (`127.0.0.1:8080`). Authentication: `X-API-Key` (users) or
`X-Runner-Token` (runner).

| Method and path | Auth | Purpose |
| --- | --- | --- |
| `GET /healthz` | none | Liveness and the active fix list |
| `POST /api/auth/token` | node key in body | A07 only: issue a 5-minute runner token |
| `POST /api/deploys` | user | Propose a deploy `{artifact, environment}` |
| `GET /api/deploys`, `GET /api/deploys/<id>` | user | Read deploys |
| `POST /api/deploys/<id>/approve` | lead | Approve a proposed deploy |
| `POST /api/runner/execute` | runner | Mark an approved deploy executed |
| `GET /api/runner/resolve/<name>` | runner | Resolve a pipeline plugin reference |
| `GET /api/runner/logs?path=` | runner | Tail a build log |
| `POST /api/plugins` | user | Register a tarball already on the mirror `{name}` |
| `GET /api/plugins` | user | List plugins |
| `GET /api/vault` | lead | Encrypted credential blob |
| `GET /admin/env` | none / lead (A05) | Debug introspection |

Mirror (`127.0.0.1:8081`): `GET /fetch?path=`, `PUT /upload/<path>`,
`GET /healthz`. With A08 on, `X-Mirror-Token` is required for both.

## Data

SQLite at `/var/lib/dashboard/app.db` (volume `dashboard-db`). Tables:
`users`, `deploys`, `plugins` (pinned `sha256`, `mirror_path`, owner),
`plugin_aliases` (curated pipeline names), `runner_tokens` (SHA-256 of issued
tokens with expiry), `audit_log` (event type, actor, JSON detail).

## Control flow: one deploy

1. A developer proposes a deploy, and a lead approves it.
2. The runner obtains a token: a static token in the vulnerable build, or a
   node key exchanged for a 5-minute token when A07 is on.
3. The runner resolves the pipeline's bare plugin name `deploy-runner-utils`
   through the dashboard. With A01 on, the curated alias wins, giving
   `platform/deploy-runner-utils`.
4. It downloads the tarball from the mirror. With A08 on, it checks the
   digest against the one the dashboard pinned at registration.
5. It extracts the tarball. With A06 on, the members are validated and
   tarfile's `data` filter is used.
6. It runs `hook.sh` and reports to `/api/runner/execute`. With A04 on, only
   a directly approved deploy executes.

## Decisions

| # | Decision | Alternative considered | Trade-off accepted |
| --- | --- | --- | --- |
| AD-1 | One code base, fixes toggled at runtime by `LAB_FIXES` | Separate `vulnerable` and `hardened` branches | Both builds and every single-fix build run from one commit, so isolation testing is possible; the cost is that vulnerable and fixed paths sit side by side in the code |
| AD-2 | Isolation profile: each PoC run with only its own fix | Only the all-fixes run | Ten extra lab resets (~4 min) buy proof that each control, not a neighbouring one, blocks its PoC |
| AD-3 | Infrastructure fixes as Compose overlays using `!override` | Separate full compose files | Small, reviewable diffs; requires Docker Compose ≥ 2.24 |
| AD-4 | Secrets in a git-ignored `.env` generated by `make secrets` | Committed lab values | Hardened secrets never enter Git (the F-01 lesson); vulnerable seeds stay committed because they *are* finding F-01 |
| AD-5 | Digest computed server-side at registration, re-verified by the runner; mirror writes need a token | Signed artifacts (Sigstore/cosign) | No external key infrastructure needed; but a holder of the mirror token can still publish, which signing with per-team keys would prevent (see limitations) |
| AD-6 | AES-256-GCM via `cryptography` for the vault | Home-made cipher (earlier draft) | Adds one pinned dependency; uses a reviewed AEAD primitive |
| AD-7 | Detection as rules over the audit log plus a metadata sensor, measured on a detection-only profile (`LAB_FIXES=A09`) | Measuring on the hardened build | Prevention would hide attacks; detection-only shows each rule's real recall and precision |
| AD-8 | gunicorn instead of the Flask dev server | `app.run()` | Production-like server, clean logs without ANSI codes |
