"""Version parsing and OSV range evaluation for npm (SemVer 2.0) and PyPI (PEP 440)."""

from __future__ import annotations

import functools
import re
from collections.abc import Iterable
from typing import Any

from packaging.version import InvalidVersion, Version

_SEMVER = re.compile(
    r"^v?(?P<major>0|[1-9]\d*)(?:\.(?P<minor>\d+))?(?:\.(?P<patch>\d+))?"
    r"(?:-(?P<pre>[0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


@functools.total_ordering
class SemVer:
    """SemVer 2.0 with the leniency npm shows in practice (``v`` prefix, missing parts)."""

    __slots__ = ("major", "minor", "patch", "pre", "raw")

    def __init__(self, raw: str) -> None:
        match = _SEMVER.match(raw.strip())
        if not match:
            raise ValueError(f"not a semantic version: {raw!r}")
        self.raw = raw
        self.major = int(match["major"])
        self.minor = int(match["minor"] or 0)
        self.patch = int(match["patch"] or 0)
        pre = match["pre"]
        self.pre: tuple[int | str, ...] = (
            tuple(int(p) if p.isdigit() else p for p in pre.split(".")) if pre else ()
        )

    def _key(self) -> tuple[Any, ...]:
        # A release sorts after its pre-releases: 1.0.0-alpha < 1.0.0.
        pre_key: tuple[Any, ...]
        if not self.pre:
            pre_key = (1,)
        else:
            # Numeric identifiers sort before alphanumeric ones.
            pre_key = (0, tuple((0, p, "") if isinstance(p, int) else (1, 0, p) for p in self.pre))
        return (self.major, self.minor, self.patch, pre_key)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self._key() == other._key()

    def __lt__(self, other: SemVer) -> bool:
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __repr__(self) -> str:
        return f"SemVer({self.raw!r})"


def parse(ecosystem: str, version: str) -> Any:
    """Return a comparable version object, or raise ValueError."""
    if ecosystem == "PyPI":
        try:
            return Version(version)
        except InvalidVersion as exc:
            raise ValueError(str(exc)) from exc
    return SemVer(version)


def _lowest(ecosystem: str) -> Any:
    return parse(ecosystem, "0.0.0a0" if ecosystem == "PyPI" else "0.0.0-0")


def is_affected(ecosystem: str, version: str, affected: dict[str, Any]) -> bool:
    """Evaluate one OSV ``affected`` entry against a version, per the OSV schema rules."""
    if version in (affected.get("versions") or []):
        return True
    try:
        current = parse(ecosystem, version)
    except ValueError:
        return False
    for range_ in affected.get("ranges") or []:
        if range_.get("type") not in ("SEMVER", "ECOSYSTEM"):
            continue
        events = []
        for event in range_.get("events") or []:
            kind, value = next(iter(event.items()))
            try:
                point = _lowest(ecosystem) if value == "0" else parse(ecosystem, value)
            except ValueError:
                continue
            # At equal versions, apply "introduced" before "fixed"/"last_affected".
            events.append((point, 0 if kind == "introduced" else 1, kind))
        events.sort(key=lambda e: (e[0], e[1]))
        vulnerable = False
        for point, _, kind in events:
            if kind == "introduced" and current >= point:
                vulnerable = True
            elif kind == "fixed" and current >= point:
                vulnerable = False
            elif kind == "last_affected" and current > point:
                vulnerable = False
            elif kind == "limit" and current >= point:
                vulnerable = False
        if vulnerable:
            return True
    return False


def fixed_versions(affected_entries: Iterable[dict[str, Any]]) -> list[str]:
    fixed: list[str] = []
    for affected in affected_entries:
        for range_ in affected.get("ranges") or []:
            for event in range_.get("events") or []:
                if "fixed" in event and event["fixed"] not in fixed:
                    fixed.append(event["fixed"])
    return fixed


def normalize_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name
