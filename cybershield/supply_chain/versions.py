"""
Cyber Shield 253 - Module Supply Chain Audit
Fichier : versions.py

Comparaison de versions tolerante (PEP 440 pour PyPI, semver simplifie sinon).
"""

from __future__ import annotations

import re
from functools import total_ordering

from packaging.version import InvalidVersion, Version


@total_ordering
class LooseVersion:
    """Version comparable meme quand elle ne respecte pas PEP 440 (ex. '1.2.3-beta.1')."""

    def __init__(self, raw: str):
        self.raw = str(raw).strip().lstrip("vV=")
        try:
            self._key = (0, Version(self.raw))
        except InvalidVersion:
            parts = re.split(r"[.\-+_]", self.raw)
            self._key = (1, tuple((0, int(p)) if p.isdigit() else (1, p) for p in parts))

    def __eq__(self, other):
        return self._cmp_key(other) == 0

    def __lt__(self, other):
        return self._cmp_key(other) < 0

    def _cmp_key(self, other: "LooseVersion") -> int:
        a, b = self._key, other._key
        if a[0] != b[0]:
            # types differents : on compare les chaines numeriques
            a = (1, _numeric_tuple(self.raw))
            b = (1, _numeric_tuple(other.raw))
        return (a > b) - (a < b)

    def __hash__(self):
        return hash(self.raw)

    def __repr__(self):
        return f"LooseVersion({self.raw!r})"


def _numeric_tuple(raw: str) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", raw)) or (0,)


def is_newer(candidate: str | None, current: str | None) -> bool:
    """Vrai si 'candidate' est strictement plus recent que 'current'."""
    if not candidate or not current:
        return False
    try:
        return LooseVersion(candidate) > LooseVersion(current)
    except TypeError:
        return False


def is_prerelease(raw: str) -> bool:
    try:
        return Version(raw).is_prerelease
    except InvalidVersion:
        return bool(re.search(r"(alpha|beta|rc|dev|pre|canary|next)", raw, re.I))


def major_of(raw: str | None) -> int | None:
    if not raw:
        return None
    nums = _numeric_tuple(raw)
    return nums[0] if nums else None
