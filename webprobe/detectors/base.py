"""Detector plugin interface and the context every detector receives."""

from __future__ import annotations

import asyncio
import re
import secrets
import string
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, ClassVar

from webprobe.crawler.html import CrawlResult
from webprobe.http import RequestErrors, Response, ScanClient
from webprobe.models import Finding, Page, RequestTemplate
from webprobe.rules import Rule, register
from webprobe.scope import Limits

RequestFailed = RequestErrors  # re-exported for detectors

if TYPE_CHECKING:
    from webprobe.browser import BrowserSession
    from webprobe.sca.osv import VulnerabilitySource

_WORD = re.compile(r"[A-Za-z0-9_]+")


def random_token(length: int = 8) -> str:
    alphabet = string.ascii_lowercase + string.digits
    return "wp" + "".join(secrets.choice(alphabet) for _ in range(length))


def similarity(a: str, b: str) -> float:
    """Similarity of two documents as the Jaccard index of their word multisets (0..1)."""
    if a == b:
        return 1.0
    words_a = _counts(a)
    words_b = _counts(b)
    if not words_a and not words_b:
        return 1.0
    shared = sum(min(c, words_b.get(w, 0)) for w, c in words_a.items())
    total = sum(words_a.values()) + sum(words_b.values()) - shared
    return shared / total if total else 1.0


def _counts(text: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for word in _WORD.findall(text[:200_000]):
        counts[word] = counts.get(word, 0) + 1
    return counts


@dataclass
class ScanOptions:
    time_based: bool = True
    time_delay: float = 2.0
    browser: bool = True
    redact: bool = True


@dataclass
class Soft404:
    status: int
    body: str

    def matches(self, response: Response) -> bool:
        return response.status == self.status and similarity(response.text, self.body) > 0.85


@dataclass
class ScanContext:
    client: ScanClient
    crawl: CrawlResult
    options: ScanOptions = field(default_factory=ScanOptions)
    browser: BrowserSession | None = None
    osv: VulnerabilitySource | None = None
    warnings: list[str] = field(default_factory=list)
    state: dict[str, Any] = field(default_factory=dict)  # per-scan state, keyed by detector id
    _soft404: dict[str, Soft404 | None] = field(default_factory=dict)
    _soft404_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    _cache: dict[str, Response | None] = field(default_factory=dict)

    async def baseline(self, template: RequestTemplate) -> Response | None:
        """The response to the unmodified request, fetched once per scan."""
        key = "baseline:" + template.model_dump_json()
        if key not in self._cache:
            try:
                self._cache[key] = await self.client.send(template)
            except RequestFailed:
                self._cache[key] = None
        return self._cache[key]

    async def get_cached(self, url: str) -> Response | None:
        """GET a URL once per scan (scripts are read by several detectors)."""
        if url not in self._cache:
            try:
                self._cache[url] = await self.client.request("GET", url, follow_redirects=True)
            except RequestFailed:
                self._cache[url] = None
        return self._cache[url]

    async def soft404(self, origin: str) -> Soft404 | None:
        """Fingerprint how the site answers a path that cannot exist (SPAs often answer 200)."""
        async with self._soft404_lock:
            if origin not in self._soft404:
                try:
                    probe = await self.client.request(
                        "GET", f"{origin}/{random_token(12)}/{random_token(6)}.html"
                    )
                    self._soft404[origin] = Soft404(probe.status, probe.text)
                except RequestFailed:  # network trouble: treat as no soft-404
                    self._soft404[origin] = None
            return self._soft404[origin]

    @property
    def limits(self) -> Limits:
        return self.client.scope.limits

    def truncated(self, what: str, total: int, limit: int, setting: str) -> None:
        """Record that a phase covered only part of what it found."""
        if total > limit:
            self.warnings.append(
                f"{what}: tested {limit} of {total} (raise limits.{setting} in the scope file)"
            )


class Detector:
    """Base class for checks. Override any of the ``scan_*`` hooks."""

    id: ClassVar[str]
    name: ClassVar[str]
    kind: ClassVar[str] = "passive"  # passive | active | browser | sca
    rules: ClassVar[tuple[Rule, ...]] = ()
    requires_browser: ClassVar[bool] = False

    def __init_subclass__(cls, **kwargs: object) -> None:
        super().__init_subclass__(**kwargs)
        if cls.rules:
            register(*cls.rules)

    def reset(self) -> None:
        """Forget state from an earlier scan. Called at the start of every scan."""
        return None

    def observe(self, response: Response) -> None:
        """Called for every response the scan receives, including detector traffic."""
        return None

    async def scan_origin(self, origin: str, ctx: ScanContext) -> Iterable[Finding]:
        return ()

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        return ()

    async def scan_endpoint(self, template: RequestTemplate, ctx: ScanContext) -> Iterable[Finding]:
        return ()

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        return ()
