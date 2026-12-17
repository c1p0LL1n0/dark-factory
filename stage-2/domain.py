"""Pure domain helpers for the Exposure stage-2 service (spec: stage-1.md §3, §9, §11).

No I/O, no state: name/id validation, fix-by bands and risk weights. Version
parsing and ordering live in :mod:`versions` (each ecosystem has its own order),
and range coverage is :func:`versions.inside`. Every function here is
deterministic and side-effect free so the request handlers stay thin and testable.
"""
from __future__ import annotations

import re

# Package name: ^[a-z0-9][a-z0-9-]{0,63}$ (§3).
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")

# Ids (team_id, deployment_id, advisory_id): ^[A-Za-z0-9_.:-]{1,64}$ (§3).
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")

# Severity bands for fix-by (§9): (severity floor, days to fix), first match wins.
BANDS = ((90, 7), (70, 30), (40, 90), (0, 180))

# Risk multipliers (§11).
EXPLOITED_FACTOR = 10
OVERDUE_FACTOR = 5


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