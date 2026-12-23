"""HTTP client used by the crawler and every detector.

All traffic goes through :class:`ScanClient`, which enforces the scope, the request budget,
the rate limit and the concurrency limit in one place.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Callable, Mapping
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any

import httpx

from webprobe import __version__
from webprobe.models import HttpExchange, RequestTemplate
from webprobe.scope import OutOfScopeError, Scope, ScopeGuard

log = logging.getLogger(__name__)

USER_AGENT = f"webprobe/{__version__} (+https://github.com/TheOnemoxh/vuln-scanner)"
MAX_BODY = 2_000_000
MAX_REDIRECTS = 10


class BudgetExceededError(Exception):
    """The scan reached ``max_requests``."""


class MethodNotAllowedError(Exception):
    """The scan mode does not allow this HTTP method (see ``Scope.mode``)."""


# Request failures the crawler and detectors survive: the site did not answer, the URL is out
# of scope, or the scan mode does not send that method. Anything else is a bug.
RequestErrors = (httpx.HTTPError, OutOfScopeError, MethodNotAllowedError)

# Which detector is running, so requests and errors can be attributed to it.
current_detector: ContextVar[str] = ContextVar("current_detector", default="crawler")


@dataclass
class DetectorStats:
    requests: int = 0
    errors: int = 0


class TokenBucket:
    """Async token bucket: ``rate`` requests per second with bursts up to ``burst``."""

    def __init__(self, rate: float, burst: int | None = None) -> None:
        if rate <= 0:
            raise ValueError("rate must be positive")
        self.rate = rate
        self.capacity = float(burst if burst is not None else max(1, int(rate)))
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = time.monotonic()
                self.tokens = min(self.capacity, self.tokens + (now - self.updated) * self.rate)
                self.updated = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                await asyncio.sleep((1 - self.tokens) / self.rate)


class TrafficPolicy:
    """The single gate for outgoing traffic, shared by the HTTP client and the browser.

    It enforces the scope, the scan mode's allowed methods, the request budget and the
    rate limit, and counts requests per source and per detector.
    """

    def __init__(self, scope: Scope, guard: ScopeGuard | None = None) -> None:
        self.scope = scope
        self.guard = guard or ScopeGuard(scope)
        self.bucket = TokenBucket(scope.rate_limit, burst=max(1, int(scope.rate_limit)))
        self.requests = 0
        self.browser_requests = 0
        self.errors = 0
        self.per_detector: dict[str, DetectorStats] = {}

    @property
    def budget_left(self) -> int:
        return max(0, self.scope.max_requests - self.requests)

    def stats_for(self, name: str | None = None) -> DetectorStats:
        key = name or current_detector.get()
        stats = self.per_detector.get(key)
        if stats is None:
            stats = self.per_detector[key] = DetectorStats()
        return stats

    def admit(self, url: str, method: str, *, any_method: bool = False) -> None:
        """Raise if ``url``/``method`` may not be sent; does not count or wait."""
        self.guard.check(url)
        if not any_method and not self.guard.method_allowed(method):
            raise MethodNotAllowedError(f"{method} is not sent in {self.scope.mode!r} mode ({url})")

    async def acquire(
        self, url: str, method: str, *, source: str = "http", any_method: bool = False
    ) -> None:
        """Admit, charge the budget and wait for a rate-limit token."""
        self.admit(url, method, any_method=any_method)
        if self.requests >= self.scope.max_requests:
            raise BudgetExceededError(f"request budget of {self.scope.max_requests} reached")
        self.requests += 1
        if source == "browser":
            self.browser_requests += 1
        else:
            self.stats_for().requests += 1
        await self.bucket.acquire()

    def record_error(self) -> None:
        self.errors += 1
        self.stats_for().errors += 1


class Response:
    """The parts of an HTTP response the detectors need, decoded once."""

    def __init__(self, raw: httpx.Response, elapsed: float, content: bytes | None = None) -> None:
        self.status = raw.status_code
        self.headers = raw.headers
        self.url = str(raw.url)
        self.elapsed = elapsed
        if content is None:
            content = raw.content
        content = content[:MAX_BODY]
        self.truncated = len(content) >= MAX_BODY
        try:
            self.text = content.decode(raw.encoding or "utf-8", errors="replace")
        except LookupError:
            self.text = content.decode("utf-8", errors="replace")
        self.request_method = raw.request.method
        self.request_headers = raw.request.headers
        self.started = time.time() - elapsed
        body = raw.request.content
        self.request_body = body.decode("utf-8", errors="replace")[:2000] if body else None

    @property
    def content_type(self) -> str:
        return str(self.headers.get("content-type", "")).lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type

    def header_list(self) -> list[tuple[str, str]]:
        return list(self.headers.multi_items())

    def exchange(self, excerpt_around: str | None = None, width: int = 600) -> HttpExchange:
        return HttpExchange(
            method=self.request_method,
            url=self.url,
            request_body=self.request_body,
            status=self.status,
            response_headers=self.header_list()[:30],
            response_excerpt=excerpt(self.text, excerpt_around, width),
        )


def excerpt(text: str, needle: str | None, width: int = 600) -> str:
    if not text:
        return ""
    if needle:
        index = text.find(needle)
        if index >= 0:
            start = max(0, index - width // 2)
            end = min(len(text), index + len(needle) + width // 2)
            prefix = "..." if start > 0 else ""
            suffix = "..." if end < len(text) else ""
            return f"{prefix}{text[start:end]}{suffix}"
    return text[:width] + ("..." if len(text) > width else "")


class ScanClient:
    """Async HTTP client for the crawler and the detectors.

    Every request passes through :class:`TrafficPolicy` before it is sent, including each
    hop of a followed redirect.
    """

    def __init__(
        self,
        scope: Scope,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        policy: TrafficPolicy | None = None,
    ) -> None:
        self.scope = scope
        self.policy = policy or TrafficPolicy(scope)
        self.guard = self.policy.guard
        self.semaphore = asyncio.Semaphore(scope.concurrency)
        self.observers: list[Callable[[Response], None]] = []
        headers = {"User-Agent": USER_AGENT, **scope.auth.headers}
        verify: bool | str = True
        if scope.insecure:
            verify = False
        elif scope.ca_bundle:
            verify = scope.ca_bundle
        self._client = httpx.AsyncClient(
            headers=headers,
            cookies=scope.auth.cookies,
            timeout=httpx.Timeout(scope.timeout),
            follow_redirects=False,
            verify=verify,
            proxy=scope.proxy,
            transport=transport,
        )

    async def __aenter__(self) -> ScanClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    @property
    def requests(self) -> int:
        return self.policy.requests

    @property
    def errors(self) -> int:
        return self.policy.errors

    @property
    def budget_left(self) -> int:
        return self.policy.budget_left

    def set_header(self, name: str, value: str) -> None:
        self._client.headers[name] = value

    @property
    def headers(self) -> dict[str, str]:
        return dict(self._client.headers)

    def cookies_for_browser(self, base_url: str) -> list[dict[str, str]]:
        """Cookies in the client's jar, in the shape Playwright's ``add_cookies`` expects."""
        cookies: list[dict[str, str]] = []
        for cookie in self._client.cookies.jar:
            if cookie.value is None:
                continue
            entry = {"name": cookie.name, "value": cookie.value}
            if cookie.domain:
                entry |= {"domain": cookie.domain, "path": cookie.path or "/"}
            else:
                entry["url"] = base_url
            cookies.append(entry)
        return cookies

    async def _send_once(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str] | None,
        data: Mapping[str, str] | None,
        json: Any,
        headers: Mapping[str, str] | None,
        retries: int,
        any_method: bool,
    ) -> tuple[httpx.Response, bytes, float]:
        attempt = 0
        while True:
            await self.policy.acquire(url, method, any_method=any_method)
            async with self.semaphore:
                started = time.perf_counter()
                request = self._client.build_request(
                    method, url, params=params, data=data, json=json, headers=headers
                )
                try:
                    raw = await self._client.send(request, stream=True)
                    try:
                        content = await _read_limited(raw, MAX_BODY)
                    finally:
                        await raw.aclose()
                except httpx.TransportError:
                    self.policy.record_error()
                    attempt += 1
                    if attempt > retries:
                        raise
                    continue
                return raw, content, time.perf_counter() - started

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        data: Mapping[str, str] | None = None,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
        retries: int = 1,
        any_method: bool = False,
    ) -> Response:
        """Send a request. ``any_method`` lets an explicitly configured request (the login)
        through even when the scan mode would not send that method."""
        seen = {url}
        hops = 0
        while True:
            raw, content, elapsed = await self._send_once(
                method,
                url,
                params=params,
                data=data,
                json=json,
                headers=headers,
                retries=retries,
                any_method=any_method,
            )
            next_request = raw.next_request if follow_redirects and raw.is_redirect else None
            if next_request is None:
                break
            next_url = str(next_request.url)
            if next_url in seen or hops >= MAX_REDIRECTS:
                log.debug("redirect loop or too many redirects at %s", next_url)
                break
            if not self.guard.in_scope(next_url) or self.guard.excluded(next_url):
                break
            seen.add(next_url)
            hops += 1
            if raw.status_code not in (307, 308):  # 301/302/303: switch to GET, drop the body
                method, data, json = "GET", None, None
            url, params = next_url, None
        response = Response(raw, elapsed, content)
        for observer in self.observers:
            observer(response)
        return response

    async def send(
        self,
        template: RequestTemplate,
        *,
        headers: Mapping[str, str] | None = None,
        follow_redirects: bool = False,
    ) -> Response:
        return await self.request(
            template.method,
            template.url,
            params=template.query or None,
            data=template.form,
            json=template.json_body,
            headers=headers,
            follow_redirects=follow_redirects,
        )


async def _read_limited(raw: httpx.Response, limit: int) -> bytes:
    """Read at most ``limit`` bytes of the body, so a huge file is never downloaded whole."""
    chunks: list[bytes] = []
    size = 0
    async for chunk in raw.aiter_bytes():
        chunks.append(chunk)
        size += len(chunk)
        if size >= limit:
            break
    return b"".join(chunks)[:limit]
