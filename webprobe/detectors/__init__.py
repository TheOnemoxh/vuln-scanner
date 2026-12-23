"""Detector registry: built-in detectors plus any registered under the
``webprobe.detectors`` entry point group by other packages."""

from __future__ import annotations

import logging
from importlib.metadata import entry_points

from webprobe.detectors.base import Detector
from webprobe.detectors.cookies import CookiesDetector
from webprobe.detectors.cors import CorsDetector
from webprobe.detectors.csrf import CsrfDetector
from webprobe.detectors.disclosure import DisclosureDetector
from webprobe.detectors.dom_xss import DomXssDetector
from webprobe.detectors.exposure import ExposureDetector
from webprobe.detectors.headers import HeadersDetector
from webprobe.detectors.jslibs import JsLibrariesDetector
from webprobe.detectors.redirect import OpenRedirectDetector
from webprobe.detectors.sqli import SqliDetector
from webprobe.detectors.xss import ReflectedXssDetector

log = logging.getLogger(__name__)

BUILTIN: tuple[type[Detector], ...] = (
    HeadersDetector,
    CookiesDetector,
    DisclosureDetector,
    ExposureDetector,
    CorsDetector,
    CsrfDetector,
    ReflectedXssDetector,
    DomXssDetector,
    SqliDetector,
    OpenRedirectDetector,
    JsLibrariesDetector,
)


def available() -> dict[str, type[Detector]]:
    registry = {cls.id: cls for cls in BUILTIN}
    for entry in entry_points(group="webprobe.detectors"):
        try:
            cls = entry.load()
        except Exception as exc:  # a broken plugin must not break the scanner
            log.warning("could not load detector plugin %s: %s", entry.name, exc)
            continue
        if isinstance(cls, type) and issubclass(cls, Detector):
            registry.setdefault(cls.id, cls)
    return registry


def select(include: list[str] | None = None, exclude: list[str] | None = None) -> list[Detector]:
    registry = available()
    names = list(registry)
    if include:
        unknown = [n for n in include if not any(k == n or k.startswith(n + "-") for k in registry)]
        if unknown:
            raise ValueError(f"unknown checks: {', '.join(unknown)} (see `webprobe checks`)")
        names = [k for k in names if any(k == n or k.startswith(n + "-") for n in include)]
    if exclude:
        names = [k for k in names if not any(k == n or k.startswith(n + "-") for n in exclude)]
    return [registry[name]() for name in names]


__all__ = ["BUILTIN", "Detector", "available", "select"]
