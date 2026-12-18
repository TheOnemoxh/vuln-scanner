"""HTTP client used by the crawler and every detector.

All traffic goes through :class:`ScanClient`, which enforces the scope, the request budget,
the rate limit and the concurrency limit in one place.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx

from webprobe import __version__
from webprobe.models import HttpExchange, RequestTemplate
from webprobe.scope import Scope, ScopeGuard

USER_AGENT = f"webprobe/{__version__} (+https://github.com/TheOnemoxh/vuln-scanner)"
MAX_BODY = 2_000_000


class BudgetExceededError(Exception):
    """The scan reached ``max_requests``."""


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


class Response:
    """The parts of an HTTP response the detectors need, decoded once."""

    def __init__(self, raw: httpx.Response, elapsed: float) -> None:
        self.status = raw.status_code
        self.headers = raw.headers
        self.url = str(raw.url)
        self.elapsed = elapsed
        content = raw.content[:MAX_BODY]
        try:
            self.text = content.decode(raw.encoding or "utf-8", errors="replace")
        except LookupError:
            self.text = content.decode("utf-8", errors="replace")
        self.request_method = raw.request.method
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
    def __init__(
        self,
        scope: Scope,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.scope = scope
        self.guard = ScopeGuard(scope)
        self.bucket = TokenBucket(scope.rate_limit, burst=max(1, int(scope.rate_limit)))
        self.semaphore = asyncio.Semaphore(scope.concurrency)
        self.requests = 0
        self.errors = 0
        self.observers: list[Callable[[Response], None]] = []
        headers = {"User-Agent": USER_AGENT, **scope.auth.headers}
        self._client = httpx.AsyncClient(
            headers=headers,
            cookies=scope.auth.cookies,
            timeout=httpx.Timeout(scope.timeout),
            follow_redirects=False,
            verify=True,
            transport=transport,
        )

    async def __aenter__(self) -> ScanClient:
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    @property
    def budget_left(self) -> int:
        return max(0, self.scope.max_requests - self.requests)

    def set_header(self, name: str, value: str) -> None:
        self._client.headers[name] = value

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
    ) -> Response:
        self.guard.check(url)
        attempt = 0
        while True:
            if self.requests >= self.scope.max_requests:
                raise BudgetExceededError(f"request budget of {self.scope.max_requests} reached")
            self.requests += 1
            await self.bucket.acquire()
            async with self.semaphore:
                started = time.perf_counter()
                try:
                    raw = await self._client.request(
                        method,
                        url,
                        params=params,
                        data=data,
                        json=json,
                        headers=headers,
                        follow_redirects=False,
                    )
                except httpx.TransportError:
                    self.errors += 1
                    attempt += 1
                    if attempt > retries:
                        raise
                    continue
                elapsed = time.perf_counter() - started
            if follow_redirects and raw.is_redirect and raw.next_request is not None:
                next_url = str(raw.next_request.url)
                if self.guard.in_scope(next_url) and not self.guard.excluded(next_url):
                    return await self.request(
                        "GET", next_url, headers=headers, follow_redirects=True, retries=retries
                    )
            response = Response(raw, elapsed)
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
