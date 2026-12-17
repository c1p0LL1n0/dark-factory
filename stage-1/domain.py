"""Pure domain helpers for the Exposure stage-1 service (spec: stage-1.md).

No I/O, no state: version parsing/comparison, range coverage, package/id/name
validation, fix-by bands and risk weights. Every function here is deterministic
and side-effect free so the request handlers stay thin and testable.
"""
from __future__ import annotations

import re

# --- grammar (§3) -----------------------------------------------------------------------

# MAJOR.MINOR.PATCH: three non-negative integers of at most 9 digits, no leading
# zeros (0 allowed), nothing else. Mirrors the world's VERSION regex exactly.
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

# Package name: ^[a-z0-9][a-z0-9-]{0,63}$
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")

# Ids (team_id, deployment_id, advisory_id): ^[A-Za-z0-9_.:-]{1,64}$
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")

# Severity bands for fix-by (§9): (severity floor, days to fix), first match wins.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

# Risk multipliers (§11).
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


def is_version(text: object) -> bool:
    """Whether `text` is a well-formed version string (§3)."""
    return isinstance(text, str) and VERSION_RE.fullmatch(text) is not None


def version_tuple(text: str) -> tuple:
    """A version as a comparable numeric triple. Callers must validate first."""
    m = VERSION_RE.fullmatch(text)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def version_key(text: str) -> str:
    """A fixed-width string whose lexicographic order equals numeric version order."""
    a, b, c = version_tuple(text)
    return f"{a:010d}.{b:010d}.{c:010d}"


def version_lt(a: str, b: str) -> bool:
    """Whether version `a` is strictly older than `b` (component-wise, §3)."""
    return version_tuple(a) < version_tuple(b)


def version_le(a: str, b: str) -> bool:
    return version_tuple(a) <= version_tuple(b)


def inside(version: str, ranges: list) -> bool:
    """Whether `version` lies inside any of `ranges` (§3).

    A range is {"introduced": v|null, "fixed": v|null}. `version` is inside it when
    `introduced` is null or version >= introduced, and `fixed` is null or version <
    fixed. `ranges` is a list of such dicts (already validated).
    """
    at = version_tuple(version)
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        if intro is not None and at < version_tuple(intro):
            continue
        if fixed is not None and at >= version_tuple(fixed):
            continue
        return True
    return False


def fix_by(opened_day: int, severity: int) -> int:
    """The fix-by day of an exposure opened on `opened_day` (§9). Set once, never moves."""
    for floor, days in BANDS:
        if severity >= floor:
            return opened_day + days
    return opened_day + 180  # unreachable: BANDS covers severity >= 0


def weight(criticality: int, severity: int, exploited_day, day: int, due: int) -> int:
    """An open exposure's weight on `day` (§11).

    criticality x severity x (10 if exploited_day <= day else 1) x (5 if day > due else 1).
    `exploited_day` is None when the advisory was never flagged.
    """
    exploited = exploited_day is not None and exploited_day <= day
    late = day > due
    return (criticality * severity
            * (EXPLOITED_FACTOR if exploited else 1)
            * (OVERDUE_FACTOR if late else 1))


def is_package(name: object) -> bool:
    """Whether `name` is a well-formed package name (§3)."""
    return isinstance(name, str) and PACKAGE_RE.fullmatch(name) is not None


def is_id(value: object) -> bool:
    """Whether `value` is a well-formed id (§3)."""
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_int(value: object) -> bool:
    """A true integer (bools are NOT integers here, §3/§4)."""
    return isinstance(value, int) and not isinstance(value, bool)
