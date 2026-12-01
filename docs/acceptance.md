# Acceptance Criteria

AC-1 to AC-8 were written **before** implementation. Changes made afterwards
are listed under "Amendments" with the reason, and the original wording is
kept. Scope, assets and trust boundaries are in `docs/threat-model.md`.

## Criteria and status

| # | Criterion | Verified by | Status |
| --- | --- | --- | --- |
| AC-1 | Every OWASP Top 10 (2021) category is present as a seeded, documented weakness | `docs/findings.md` | ✅ met |
| AC-2 | Each weakness has a PoC that succeeds on the vulnerable build | `evidence/before/verify_output.txt` | ✅ met |
| AC-3 | Each weakness has a remediation commit whose diff shows only that fix | see note | ⚠️ partially met |
| AC-4 | After remediation, every PoC is blocked **and** the benign replay still succeeds | `evidence/after/verify_output.txt` | ✅ met |
| AC-5 | The full kill chain produces no audit events on the vulnerable build (detection gap proven) | `evidence/before/logs/vulnerable-F-10.txt` | ✅ met |
| AC-6 | At least one detection control with documented false positives and false negatives, and a runbook | `scripts/detect.py`, `docs/detection.md`, `docs/runbook.md` | ✅ met (four rules) |
| AC-7 | A reviewer can reproduce the lab from scratch with documented commands | README "Setup and run"; CI workflow | ✅ met |
| AC-8 | The kill chain reaches the crown-jewel credential end to end on the vulnerable build | `evidence/before/logs/vulnerable-F-09.txt` | ✅ met |
| AC-9 | Each PoC is blocked with only its own fix active, and the benign replay stays green | `evidence/isolation/verify_output.txt` | ✅ met (added, see amendments) |
| AC-10 | Detection precision and recall are measured, not only described | `evidence/detection/metrics.txt` | ✅ met (added, see amendments) |
| AC-11 | No hardened-profile secret is committed to Git | `.gitignore`, `.env.example`, `labkit/lab.py` | ✅ met (added, see amendments) |

**Note on AC-3**: every fix is a separate code path behind `fixed("A0x")`,
and an infrastructure fix is its own overlay file. `git grep -n 'fixed("A03")'`
shows exactly one fix. The fixes did not land as one commit per finding,
though. They arrived in grouped commits, because the shared runtime switch
(AD-1) changed every service at once. Per-fix diffs and isolation runs are
offered as equivalent evidence, but the criterion as written is not fully met.

## Amendments after implementation

| Date | Change | Reason |
| --- | --- | --- |
| 2026-12-02 | Added AC-9 (isolation) | A review found that the hardened run blocked several PoCs with a *different* fix (for example, A07's token check blocked the A03 and A04 PoCs). Blocking alone does not prove a fix works. |
| 2026-12-02 | Added AC-10 (measured detection) | The lane asks for false-positive and false-negative analysis; measured numbers replace a purely descriptive one. |
| 2026-12-02 | Added AC-11 (no committed secrets) | An earlier hardened configuration committed its own keys, repeating finding F-01. |
| 2026-12-02 | AC-4 evidence regenerated | The earlier benign replay ignored HTTP errors and passed while legitimate runner calls returned 403. The replay now fails on any non-2xx response. |

## Assumptions

- One internal deployment platform. Real environments add SSO, MFA and
  micro-segmentation, which are out of scope.
- The metadata service simplifies IMDS to a bearer-token API.
- Zip-Slip is modelled as a vulnerability class, not one specific CVE.
- The vulnerable profile uses the real host Docker socket; the PoC only sends
  a read-only `_ping`.
