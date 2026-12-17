"""Per-ecosystem version syntax and order for the Exposure stage-2 service.

A package belongs to an ecosystem — ``plain``, ``wren``, ``heron`` or ``crane`` — and
each ecosystem writes and orders its versions its own way (spec stage-2.md, Versions).
Two versions are **the same version** when neither is older than the other, however
they are written; every rule that compares versions uses the order below, and every
rule about a released version means the same version, not the same text.

The parsers here mirror the reference semantics exactly so the service and the test
worlds agree on every comparison. A **number** is a non-negative integer written in
decimal with at most 9 digits and no leading zero (``0`` allowed). Anything that is
not a version of the ecosystem, or is longer than 64 characters, is not a version.

No I/O, no state: every function is deterministic and side-effect free.
"""
from __future__ import annotations

import functools
import re

# --- ecosystems --------------------------------------------------------------------------

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT_ECOSYSTEM = "plain"
LONGEST = 64                                            # characters of a version

_N = r"(?:0|[1-9][0-9]{0,8})"                           # a number (§3 / stage-2)

# plain: MAJOR.MINOR.PATCH, three numbers, nothing else (stage-1 §3).
_PLAIN = re.compile(rf"{_N}\.{_N}\.{_N}")

# wren: MAJOR.MINOR.PATCH, optional -prerelease, optional +build (semver).
_WREN = re.compile(rf"({_N})\.({_N})\.({_N})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
                   r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\Z")

# heron: optional epoch!, one-to-five-part release, at most one suffix.
_HERON = re.compile(rf"(?:({_N})!)?({_N}(?:\.{_N}){{0,4}})"
                    rf"(?:(a|b|rc)({_N})|\.(post|dev)({_N}))?\Z")

# crane: optional epoch:, upstream part (starts with a digit), optional -revision.
_CRANE = re.compile(rf"(?:({_N}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?\Z")

# heron suffix rank: .dev < a < b < rc < (none) < .post (stage-2, heron rule 3).
_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}

# crane: the end of a part sorts as a run whose non-digit part is a single 0 weight.
_END = ((0,), 0)
# crane non-digit character weights: ~ < end-of-run < letters < . < + (stage-2, crane).
_CRANE_CHAR_WEIGHT = {"~": -1, ".": 300, "+": 301}


def _crane_weight(char: str) -> int:
    return _CRANE_CHAR_WEIGHT.get(char, ord(char))


# --- parsers (each returns a tuple comparable within its ecosystem) ----------------------

def _plain(text: str) -> tuple:
    if _PLAIN.fullmatch(text) is None:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(part) for part in text.split("."))


def _wren(text: str) -> tuple:
    found = _WREN.fullmatch(text)
    if found is None:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:                       # no pre-release: newer than any with one
        return core, 1, ()
    ids = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if re.fullmatch(_N, identifier) is None:   # a numeric id must be a number
                raise ValueError(f"not a wren version: {text!r}")
            ids.append((1, int(identifier)))   # numeric identifier
        else:
            ids.append((0, identifier))        # alphanumeric identifier
    return core, 0, tuple(ids)


def _heron(text: str) -> tuple:
    found = _HERON.fullmatch(text)
    if found is None:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:        # a shorter release is followed by zeros
        numbers.pop()
    kind, n = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), _RANK[kind], int(n or 0)


def _part(text: str) -> tuple:
    """Split a crane part into alternating non-digit/digit runs, then the end."""
    runs = [((*map(_crane_weight, letters), 0), int(digits or 0))
            for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
            if letters or digits]
    return (*runs, _END)


def _crane(text: str) -> tuple:
    found = _CRANE.fullmatch(text)
    if found is None or re.search(r"[0-9]{10}", text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _part(upstream), _part(revision or "0")


_ORDERS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}


# --- public surface ----------------------------------------------------------------------

def is_ecosystem(value: object) -> bool:
    return isinstance(value, str) and value in ECOSYSTEMS


@functools.lru_cache(maxsize=None)
def order(ecosystem: str, text: str) -> tuple:
    """What a version of ``ecosystem`` sorts by. Raises ValueError for anything else.

    A version is at most 64 characters, ASCII, and parses in its ecosystem's grammar.
    """
    if not is_ecosystem(ecosystem) or not isinstance(text, str) \
            or not text.isascii() or len(text) > LONGEST:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _ORDERS[ecosystem](text)


def valid(ecosystem: str, text: object) -> bool:
    """Whether ``text`` is a version of ``ecosystem`` (a 422 gate)."""
    if not isinstance(text, str):
        return False
    try:
        order(ecosystem, text)
    except ValueError:
        return False
    return True


def same(ecosystem: str, a: str, b: str) -> bool:
    """Whether ``a`` and ``b`` are the same version, however they are written."""
    return order(ecosystem, a) == order(ecosystem, b)


def older(ecosystem: str, a: str, b: str) -> bool:
    """Whether version ``a`` of ``ecosystem`` is strictly older than ``b``."""
    return order(ecosystem, a) < order(ecosystem, b)


def inside(ecosystem: str, v: str, ranges: list) -> bool:
    """Whether version ``v`` lies inside any of ``ranges``, in ``ecosystem``'s order.

    A range is {"introduced": v|null, "fixed": v|null}; bounds are in the package's
    ecosystem. ``v`` is inside when ``introduced`` is null or v >= introduced, and
    ``fixed`` is null or v < fixed.
    """
    at = order(ecosystem, v)
    for r in ranges:
        intro = r.get("introduced")
        fixed = r.get("fixed")
        if intro is not None and at < order(ecosystem, intro):
            continue
        if fixed is not None and at >= order(ecosystem, fixed):
            continue
        return True
    return False


def sort_key(ecosystem: str, text: str) -> tuple:
    """The comparable order of a version (alias of :func:`order` for callers that read
    better with a 'key' name)."""
    return order(ecosystem, text)