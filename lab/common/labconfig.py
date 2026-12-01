"""Shared lab configuration for every service image.

The lab ships one code base for both builds. Each remediation is guarded by
``fixed("<OWASP id>")`` and switched on through the ``LAB_FIXES`` environment
variable:

- ``LAB_FIXES=`` (empty): the deliberately vulnerable build.
- ``LAB_FIXES=all``: the hardened build.
- ``LAB_FIXES=A03,A07``: only the listed fixes (used for isolation tests).
"""

from __future__ import annotations

import os

FIX_IDS: tuple[str, ...] = tuple(f"A{n:02d}" for n in range(1, 11))


def parse_fixes(raw: str) -> frozenset[str]:
    value = raw.strip()
    if not value or value.lower() == "none":
        return frozenset()
    if value.lower() == "all":
        return frozenset(FIX_IDS)
    ids = {part.strip().upper() for part in value.split(",") if part.strip()}
    unknown = ids.difference(FIX_IDS)
    if unknown:
        raise SystemExit(f"LAB_FIXES contains unknown fix ids: {sorted(unknown)}")
    return frozenset(ids)


ACTIVE_FIXES: frozenset[str] = parse_fixes(os.environ.get("LAB_FIXES", ""))


def fixed(fix_id: str) -> bool:
    """Return True when the remediation for ``fix_id`` is active."""
    if fix_id not in FIX_IDS:
        raise ValueError(f"unknown fix id {fix_id!r}")
    return fix_id in ACTIVE_FIXES


def secret(name: str, *, required_by: str) -> str:
    """Read a secret from the environment, failing fast if a fix needs it."""
    value = os.environ.get(name, "")
    if fixed(required_by) and not value:
        raise SystemExit(
            f"{name} must be set when fix {required_by} is active "
            "(run `make secrets` to generate .env)"
        )
    return value
