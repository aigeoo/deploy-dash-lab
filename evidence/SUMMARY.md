# Evidence summary

Captured 2026-12-01 20:19 UTC from commit `91c1efd` with `make evidence`.

| Finding | Fix | Weakness | Vulnerable build | Hardened build | Own fix only |
| --- | --- | --- | --- | --- | --- |
| F-01 | A07 | static runner token | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-02 | A02 | ECB vault blob, key in image | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-03 | A01 | plugin name shadowing | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-04 | A08 | unsigned tarball swap | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-05 | A06 | Zip-Slip extraction | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-06 | A05 | Docker socket + debug endpoint | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-07 | A03 | shell injection in log path | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-08 | A04 | stale-approval rescue | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-09 | A10 | runner reaches metadata service | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |
| F-10 | A09 | chain leaves no audit trail | EXPLOITED ✅ | BLOCKED ✅ | BLOCKED ✅ |

Benign replay: vulnerable: green ✅ · hardened: green ✅ · isolation: green ✅

Overall: all profiles verified ✅

Detection metrics: see `detection/metrics.txt`.
