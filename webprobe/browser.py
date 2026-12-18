"""Headless Chromium through Playwright: SPA crawling, DOM taint tracking and XSS confirmation.

The browser is optional (``pip install webprobe[browser]``). Every request the page makes
goes through a route handler that aborts anything outside the scan scope.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
from html import escape
from typing import Any
from urllib.parse import parse_qsl, urldefrag, urlsplit

from webprobe.crawler.html import INPUT_DEFAULTS, CrawlResult
from webprobe.models import Page, RequestTemplate
from webprobe.scope import ScopeGuard

log = logging.getLogger(__name__)

try:  # pragma: no cover - exercised when the extra is installed
    from playwright.async_api import Browser, BrowserContext, Playwright, Route, async_playwright
    from playwright.async_api import Error as PlaywrightError
    from playwright.async_api import Page as PwPage
    from playwright.async_api import Request as PwRequest
except ImportError:  # pragma: no cover
    async_playwright = None  # type: ignore[assignment]

BLOCKED_RESOURCES = {"image", "media", "font"}

SINK_HOOK = r"""
(() => {
  const canary = %CANARY%;
  const hits = [];
  Object.defineProperty(window, '__wpHits', { value: hits });
  const check = (sink, value) => {
    try {
      const text = String(value);
      if (text.includes(canary)) hits.push({ sink, value: text.slice(0, 400) });
    } catch (e) {}
  };
  const wrapSetter = (proto, prop, sink) => {
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || !desc.set) return;
    Object.defineProperty(proto, prop, {
      ...desc,
      set(value) { check(sink, value); return desc.set.call(this, value); },
    });
  };
  wrapSetter(Element.prototype, 'innerHTML', 'Element.innerHTML');
  wrapSetter(Element.prototype, 'outerHTML', 'Element.outerHTML');
  wrapSetter(HTMLIFrameElement.prototype, 'srcdoc', 'iframe.srcdoc');
  wrapSetter(HTMLScriptElement.prototype, 'src', 'script.src');
  wrapSetter(HTMLAnchorElement.prototype, 'href', 'a.href');
  wrapSetter(HTMLIFrameElement.prototype, 'src', 'iframe.src');
  const wrapMethod = (obj, name, sink) => {
    const original = obj[name];
    if (typeof original !== 'function') return;
    obj[name] = function (...args) { args.forEach(a => check(sink, a)); return original.apply(this, args); };
  };
  wrapMethod(Element.prototype, 'insertAdjacentHTML', 'insertAdjacentHTML');
  wrapMethod(Element.prototype, 'setAttribute', 'setAttribute');
  wrapMethod(document, 'write', 'document.write');
  wrapMethod(document, 'writeln', 'document.writeln');
  wrapMethod(Range.prototype, 'createContextualFragment', 'createContextualFragment');
  wrapMethod(window, 'eval', 'eval');
  const timeout = window.setTimeout;
  window.setTimeout = function (handler, ...rest) {
    if (typeof handler === 'string') check('setTimeout(string)', handler);
    return timeout.call(this, handler, ...rest);
  };
})();
"""

INTERACT = r"""
() => {
  const visible = el => !!(el.offsetWidth || el.offsetHeight || el.getClientRects().length);
  const inputs = [...document.querySelectorAll('input, textarea')].filter(visible)
    .filter(el => !['hidden', 'submit', 'button', 'checkbox', 'radio', 'file', 'image', 'reset'].includes((el.type || '').toLowerCase()));
  return inputs.map((el, i) => {
    el.setAttribute('data-wp-input', String(i));
    return { index: i, type: (el.type || 'text').toLowerCase(), name: el.name || el.id || el.getAttribute('aria-label') || '' };
  });
}
"""

DISMISS = r"""
() => {
  const words = /^(dismiss|accept|accept all|agree|i agree|got it|ok|okay|close|continue|me want it!?|allow all)$/i;
  const scopes = document.querySelectorAll('[role=dialog], [role=alertdialog], .cdk-overlay-container, [class*=cookie], [id*=cookie], [class*=consent], [id*=consent], [aria-label*=cookie i]');
  let clicked = 0;
  for (const scope of scopes) {
    for (const el of scope.querySelectorAll('button, a, [role=button]')) {
      const label = (el.innerText || el.getAttribute('aria-label') || '').trim();
      if (words.test(label)) { el.click(); clicked++; }
    }
  }
  return clicked;
}
"""

LINKS = r"""
() => [...document.querySelectorAll('a[href], [routerlink], [ng-reflect-router-link]')]
  .map(el => el.href || el.getAttribute('routerlink') || el.getAttribute('ng-reflect-router-link'))
  .filter(Boolean)
"""


def chromium_path() -> str | None:
    return os.environ.get("WEBPROBE_CHROMIUM") or None


def browser_available() -> bool:
    return async_playwright is not None


def hash_params(url: str) -> tuple[str, dict[str, str]]:
    """Split ``http://h/#/search?q=1`` into (``http://h/#/search``, {"q": "1"})."""
    base, fragment = urldefrag(url)
    route, _, query = fragment.partition("?")
    return f"{base}#{route}", dict(parse_qsl(query, keep_blank_values=True))


class BrowserSession:
    def __init__(self, guard: ScopeGuard, *, timeout: float = 15.0) -> None:
        self.guard = guard
        self.timeout_ms = timeout * 1000
        self._playwright: Playwright | None = None
        self._browser: Browser | None = None
        self._context: BrowserContext | None = None
        self._lock = asyncio.Semaphore(2)
        self.extra_headers: dict[str, str] = {}

    async def __aenter__(self) -> BrowserSession:
        await self.start()
        return self

    async def __aexit__(self, *exc: object) -> None:
        await self.close()

    async def start(self) -> None:
        if async_playwright is None:
            raise RuntimeError("Playwright is not installed: pip install 'webprobe[browser]'")
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(
            executable_path=chromium_path(), args=["--disable-dev-shm-usage"]
        )
        self._context = await self._browser.new_context(
            ignore_https_errors=False,
            user_agent="Mozilla/5.0 (X11; Linux x86_64) webprobe",
            service_workers="block",
        )
        await self._context.route("**/*", self._route)

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            if self._context is not None:
                await self._context.close()
            if self._browser is not None:
                await self._browser.close()
            if self._playwright is not None:
                await self._playwright.stop()

    async def set_headers(self, headers: dict[str, str]) -> None:
        self.extra_headers.update(headers)
        if self._context is not None:
            await self._context.set_extra_http_headers(self.extra_headers)

    async def _route(self, route: Route) -> None:
        request = route.request
        if request.url.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        if not self.guard.in_scope(request.url) or self.guard.excluded(request.url):
            await route.abort("blockedbyclient")
            return
        if request.resource_type in BLOCKED_RESOURCES:
            await route.abort("blockedbyclient")
            return
        await route.continue_()

    async def _new_page(self) -> PwPage:
        assert self._context is not None, "browser not started"
        page = await self._context.new_page()
        page.set_default_timeout(self.timeout_ms)
        return page

    # ------------------------------------------------------------------ crawling

    async def crawl(self, start_urls: list[str], *, max_pages: int = 40) -> CrawlResult:
        result = CrawlResult()
        queue = list(dict.fromkeys(start_urls))
        seen: set[str] = set()
        while queue and len(seen) < max_pages:
            url = queue.pop(0)
            if url in seen or not self.guard.in_scope(url) or self.guard.excluded(url):
                continue
            seen.add(url)
            async with self._lock:
                links = await self._visit(url, result)
            for link in links:
                if link not in seen and link not in queue:
                    queue.append(link)
        return result

    def _record(self, request: PwRequest, result: CrawlResult) -> None:
        if request.resource_type not in {"xhr", "fetch", "document"}:
            return
        url = request.url
        if not self.guard.in_scope(url) or self.guard.excluded(url):
            return
        method = request.method.upper()
        if method not in {"GET", "POST", "PUT", "PATCH"}:
            return
        template = RequestTemplate.from_url(url, method=method, source="browser")
        body = request.post_data
        if body and method != "GET":
            content_type = (request.headers.get("content-type") or "").lower()
            if "json" in content_type:
                with contextlib.suppress(ValueError):
                    data = json.loads(body)
                    if isinstance(data, dict):
                        template = template.model_copy(update={"json_body": data})
            elif "x-www-form-urlencoded" in content_type:
                template = template.model_copy(
                    update={"form": dict(parse_qsl(body, keep_blank_values=True))}
                )
        if template.injection_points() and (request.resource_type != "document" or template.query):
            result.add_template(template)

    async def _visit(self, url: str, result: CrawlResult) -> list[str]:
        page = await self._new_page()
        page.on("request", lambda request: self._record(request, result))
        links: list[str] = []
        try:
            response = await page.goto(url, wait_until="domcontentloaded")
            await self._settle(page)
            if response is not None and "#" not in url:
                with contextlib.suppress(PlaywrightError):
                    result.pages.append(
                        Page(
                            url=url,
                            status=response.status,
                            headers=list((await response.all_headers()).items()),
                            body=(await page.content())[:500_000],
                            content_type=(
                                await response.header_value("content-type") or ""
                            ).lower(),
                        )
                    )
            raw_links: list[str] = await page.evaluate(LINKS)
            for link in raw_links:
                absolute = (
                    await page.evaluate("href => new URL(href, location.href).href", link)
                    if not link.startswith("http")
                    else link
                )
                if absolute.startswith(("http://", "https://")) and self.guard.in_scope(absolute):
                    links.append(absolute)
                    if "#/" in absolute:
                        result.spa_routes.add(absolute)
            await self._interact(page, result)
            if "#/" in page.url:
                result.spa_routes.add(page.url)
        except PlaywrightError as exc:
            log.debug("browser visit %s failed: %s", url, exc)
        finally:
            await page.close()
        return links

    async def _settle(self, page: PwPage) -> None:
        with contextlib.suppress(PlaywrightError):
            await page.wait_for_load_state("networkidle", timeout=min(self.timeout_ms, 8000))
        await page.wait_for_timeout(300)

    async def _interact(self, page: PwPage, result: CrawlResult) -> None:
        """Fill visible inputs and submit, so requests made by forms in SPAs are discovered."""
        with contextlib.suppress(PlaywrightError):
            if await page.evaluate(DISMISS):
                await page.wait_for_timeout(400)
            await page.keyboard.press("Escape")
        inputs: list[dict[str, Any]] = await page.evaluate(INTERACT)
        if not inputs:
            return
        start_url = page.url
        for field in inputs[:8]:
            value = INPUT_DEFAULTS.get(field["type"])
            if value is None:
                value = INPUT_DEFAULTS["email"] if "mail" in field["name"].lower() else "test"
            with contextlib.suppress(PlaywrightError):
                await page.fill(f'[data-wp-input="{field["index"]}"]', value, timeout=2000)
        submitted = False
        for selector in (
            "button[type=submit]:visible",
            "input[type=submit]:visible",
            "form button:visible",
        ):
            with contextlib.suppress(PlaywrightError):
                button = page.locator(selector).first
                if await button.count() and await button.is_enabled(timeout=1000):
                    await button.click(timeout=2000)
                    submitted = True
                    break
        if not submitted:
            with contextlib.suppress(PlaywrightError):
                await page.press(f'[data-wp-input="{inputs[-1]["index"]}"]', "Enter", timeout=2000)
        await self._settle(page)
        if page.url != start_url and "#/" in page.url:
            result.spa_routes.add(page.url)

    # ------------------------------------------------------------------ XSS checks

    async def _load_and_wait_for_dialog(self, page: PwPage, marker: str, action: Any) -> bool:
        fired = asyncio.Event()

        async def on_dialog(dialog: Any) -> None:
            if marker in dialog.message:
                fired.set()
            with contextlib.suppress(PlaywrightError):
                await dialog.dismiss()

        page.on("dialog", on_dialog)
        with contextlib.suppress(PlaywrightError):
            await action()
        if not fired.is_set():
            with contextlib.suppress(PlaywrightError):
                await self._settle(page)
                await page.evaluate(
                    "() => document.querySelectorAll('[autofocus]').forEach(e => e.focus())"
                )
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(fired.wait(), timeout=1.5)
        return fired.is_set()

    async def triggers_alert(self, template: RequestTemplate, marker: str) -> bool:
        """Replay a request in Chromium and report whether ``alert(marker)`` ran."""
        if template.method == "GET":
            target = template.full_url

            async def action() -> None:
                await page.goto(target, wait_until="load")

        elif template.method == "POST" and template.form is not None:
            fields = "".join(
                f'<input type="hidden" name="{escape(k)}" value="{escape(v)}">'
                for k, v in template.form.items()
            )
            document = (
                f'<form id="f" method="post" action="{escape(template.full_url)}">{fields}</form>'
                '<script>document.getElementById("f").submit()</script>'
            )

            async def action() -> None:
                await page.set_content(document)
                await page.wait_for_load_state("load")

        else:
            return False
        async with self._lock:
            page = await self._new_page()
            try:
                return await self._load_and_wait_for_dialog(page, marker, action)
            finally:
                await page.close()

    async def sink_hits(self, url: str, canary: str) -> list[dict[str, str]]:
        """Load ``url`` with sink hooks installed and return sink calls that saw ``canary``."""
        async with self._lock:
            page = await self._new_page()
            try:
                await page.add_init_script(SINK_HOOK.replace("%CANARY%", json.dumps(canary)))
                page.on("dialog", lambda d: asyncio.ensure_future(d.dismiss()))
                with contextlib.suppress(PlaywrightError):
                    await page.goto(url, wait_until="load")
                    await self._settle(page)
                try:
                    hits: list[dict[str, str]] = await page.evaluate("() => window.__wpHits || []")
                except PlaywrightError:
                    return []
                return hits
            finally:
                await page.close()

    async def alert_on_url(self, url: str, marker: str) -> bool:
        async with self._lock:
            page = await self._new_page()
            try:

                async def action() -> None:
                    await page.goto(url, wait_until="load")

                return await self._load_and_wait_for_dialog(page, marker, action)
            finally:
                await page.close()


def same_origin(a: str, b: str) -> bool:
    return urlsplit(a).netloc == urlsplit(b).netloc
