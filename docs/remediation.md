# Remediation Plan

Status: **complete**. Each fix is gated by `hardened("A0x")` in the service
code, activated by `HARDENED=1` (via `docker-compose.hardened.yml`), and
individually isolable for defence-in-depth testing via
`HARDENED_SKIP=A0x,A0y`.

Verified with:

- `make lab-reset && python3 tests/verify.py --profile vulnerable`
  (10/10 PoCs exploit, benign green)
- `make lab-reset-hardened && python3 tests/verify.py --profile hardened`
  (10/10 PoCs blocked, benign green)
- `make demo` - prints the full before/after scoreboard

## Status

| Finding | Control | PoC blocked | Benign green |
| --- | --- | --- | --- |
| F-01 (A07) | Per-node short-TTL runner tokens (`/api/auth/token`, 5 min expiry, revocable by node-key rotation); static seed token rejected | ✅ | ✅ |
| F-02 (A02) | Vault re-encrypted with per-blob nonce + HMAC-SHA256 keystream (AEAD-equivalent), key injected via env (`VAULT_KEY`), never in source | ✅ | ✅ |
| F-03 (A01) | Team-namespaced registry (`team/name`), cross-team registration refused; prod resolves via pinned alias `platform/deploy-runner-utils` | ✅ | ✅ |
| F-04 (A08) | Mirror requires bearer token for fetch/upload; digest pinned at registration and re-verified at fetch time in the runner | ✅ | ✅ |
| F-05 (A06) | Extraction rejects members resolving outside the plugin dir (Zip-Slip guard) | ✅ | ✅ |
| F-06 (A05) | Docker socket mount removed in `docker-compose.hardened.yml`; `/admin/env` requires lead role | ✅ | ✅ |
| F-07 (A03) | Log path allowlist `[A-Za-z0-9._-]+`, `tail` invoked without a shell | ✅ | ✅ |
| F-08 (A04) | Stale-approval rescue path removed: only a direct `approved` state executes; denials audited | ✅ | ✅ |
| F-09 (A10) | Metadata service moved to isolated `controlplane` network unreachable from the runner | ✅ | ✅ |
| F-10 (A09) | Mandatory audit catalogue: `plugin.registered`, `plugin.digest_changed`, `deploy.execute_denied`; rules D-1..D-4 in `scripts/detect.py` | ✅ | ✅ |

## Defence-in-depth note

Fixes compose: on the hardened build the A09 PoC fails *at registration*
(F-03's namespace check), and the audit trail plus D-2 digest-change alerting
catch any swap that does occur. Isolating single fixes with `HARDENED_SKIP`
shows each control catching the chain independently.
