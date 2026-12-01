# Remediation Plan (hardening phase)

One commit per OWASP category. Each commit must:

1. change only the code that implements that control,
2. keep `benign/replay.sh` green,
3. flip the matching PoC from "succeeds" to "blocked",
4. be verified with `python3 tests/verify.py --profile hardened`.

This file is filled in as the remediation commits land; AC-3/AC-4 in
`docs/acceptance.md` track completion.

## Status

| Finding | Control | Commit | PoC blocked | Benign green |
| --- | --- | --- | --- | --- |
| F-01 (A07) | Per-identity expiring runner tokens with rotation | ⬜ | ⬜ | ⬜ |
| F-02 (A02) | Keyring-based vault; key separated from data; AEAD instead of ECB | ⬜ | ⬜ | ⬜ |
| F-03 (A01) | Team-namespaced plugin registry + role check | ⬜ | ⬜ | ⬜ |
| F-04 (A08) | Digest pinning at registration; mirror fetch verifies digest; HTTPS+token | ⬜ | ⬜ | ⬜ |
| F-05 (A06) | Member-path validation in extraction (reject `..` and absolute) | ⬜ | ⬜ | ⬜ |
| F-06 (A05) | Remove Docker socket mount; gate `/admin/env` behind lead auth | ⬜ | ⬜ | ⬜ |
| F-07 (A03) | Parameterized log path allowlist; no shell interpolation | ⬜ | ⬜ | ⬜ |
| F-08 (A04) | Approval keyed to deploy record, single-use, not name-scoped | ⬜ | ⬜ | ⬜ |
| F-09 (A10) | Egress allowlist: runner cannot reach `metadata.internal` | ⬜ | ⬜ | ⬜ |
| F-10 (A09) | Mandatory audit catalogue (`plugin.registered`, `plugin.digest_changed`, approval actor) + D-1..D-4 alerts | ⬜ | ⬜ | ⬜ |

## Order of work

Remediation follows detection-dependency order rather than chain order:

1. **F-10 (A09) first** - audit events are the substrate every other
   detection rule reads.
2. F-03 + F-04 - registry namespacing and digest pinning cut the chain's
   entry half.
3. F-05 + F-07 - extraction validation and shell-free log access cut the
   execution half.
4. F-08 - approval redesign closes the prod push.
5. F-06 + F-09 - infrastructure hardening (socket, egress).
6. F-01 + F-02 - credential hygiene last, since every earlier control
   reduces how much the token/vault keys can be abused in the interim.
