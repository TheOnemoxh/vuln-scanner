"""Scan orchestration: scope check, login, crawl, detectors, deduplication."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from webprobe import __version__
from webprobe.browser import BrowserSession, browser_available
from webprobe.crawler.html import CrawlResult, HtmlCrawler
from webprobe.detectors import Detector
from webprobe.detectors.base import ScanContext, ScanOptions
from webprobe.http import BudgetExceededError, ScanClient
from webprobe.models import Confidence, Finding, ScanResult
from webprobe.sca.osv import VulnerabilitySource
from webprobe.scope import OutOfScopeError, Scope

log = logging.getLogger(__name__)

Progress = Callable[[str, str], None]


def _noop(stage: str, detail: str) -> None:
    return None


def dig(data: Any, path: str) -> Any:
    for key in path.split("."):
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def deduplicate(findings: Iterable[Finding]) -> list[Finding]:
    """Keep one finding per fingerprint: the firmest, most severe one."""
    best: dict[str, Finding] = {}
    for finding in findings:
        current = best.get(finding.fingerprint)
        if current is None or (
            (finding.confidence is Confidence.FIRM, finding.severity.rank)
            > (current.confidence is Confidence.FIRM, current.severity.rank)
        ):
            best[finding.fingerprint] = finding
    return sorted(
        best.values(), key=lambda f: (-f.severity.rank, f.rule_id, f.url, f.parameter or "")
    )


class Scanner:
    def __init__(
        self,
        scope: Scope,
        detectors: list[Detector],
        *,
        options: ScanOptions | None = None,
        osv: VulnerabilitySource | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        progress: Progress | None = None,
    ) -> None:
        self.scope = scope
        self.detectors = detectors
        self.options = options or ScanOptions()
        self.osv = osv
        self.transport = transport
        self.progress = progress or _noop

    async def _login(self, client: ScanClient, result: ScanResult) -> dict[str, str]:
        login = self.scope.auth.login
        if login is None:
            return {}
        response = await client.request(
            login.method, login.url, json=login.json_body, data=login.form
        )
        if response.status >= 400:
            result.warnings.append(f"login to {login.url} failed with status {response.status}")
            return {}
        if login.token_path:
            try:
                token = dig(httpx.Response(200, text=response.text).json(), login.token_path)
            except ValueError:
                token = None
            if not token:
                result.warnings.append(f"login response has no value at {login.token_path}")
                return {}
            header = {login.header: f"{login.prefix}{token}"}
            client.set_header(login.header, header[login.header])
            return header
        return {}

    async def run(self, target: str) -> ScanResult:
        target = target.rstrip("/") + "/" if urlsplit(target).path in ("", "/") else target
        result = ScanResult(scanner_version=__version__, target=target)
        started = asyncio.get_running_loop().time()
        async with ScanClient(self.scope, transport=self.transport) as client:
            client.guard.check(target)  # refuse before sending anything
            auth_headers = await self._login(client, result)
            browser: BrowserSession | None = None
            want_browser = self.options.browser
            if want_browser and browser_available():
                browser = BrowserSession(client.guard, timeout=self.scope.timeout)
                try:
                    await browser.start()
                    if auth_headers:
                        await browser.set_headers(auth_headers)
                except Exception as exc:
                    result.warnings.append(f"browser unavailable, continuing without it: {exc}")
                    browser = None
            elif want_browser:
                result.warnings.append(
                    "Playwright is not installed; SPA crawling, DOM XSS and XSS confirmation "
                    "are off (pip install 'webprobe[browser]')"
                )
            try:
                findings = await self._scan(target, client, browser, result)
            finally:
                if browser is not None:
                    await browser.close()
            result.findings = deduplicate(findings)
            result.stats.requests = client.requests
            result.stats.errors = client.errors
            result.stats.browser = browser is not None
        result.stats.duration_seconds = round(asyncio.get_running_loop().time() - started, 2)
        result.finished_at = datetime.now(UTC)
        return result

    async def _scan(
        self,
        target: str,
        client: ScanClient,
        browser: BrowserSession | None,
        result: ScanResult,
    ) -> list[Finding]:
        seeds = [target, *(urljoin(target, seed) for seed in self.scope.seeds)]
        self.progress("crawl", f"crawling {target}")
        crawl = await HtmlCrawler(
            client, max_depth=self.scope.max_depth, max_pages=self.scope.max_pages
        ).crawl(seeds)
        if browser is not None:
            self.progress("crawl", "rendering pages in Chromium")
            try:
                crawl.merge(await browser.crawl(seeds, max_pages=min(40, self.scope.max_pages)))
            except Exception as exc:
                result.warnings.append(f"browser crawl failed: {exc}")
        ctx = ScanContext(
            client=client, crawl=crawl, options=self.options, browser=browser, osv=self.osv
        )
        result.endpoints = sorted(crawl.templates.values(), key=lambda t: (t.url, t.method))
        result.stats.pages = len(crawl.pages)
        result.stats.endpoints = len(crawl.templates)
        result.stats.injection_points = sum(
            len(t.injection_points()) for t in crawl.templates.values()
        )

        for detector in self.detectors:
            client.observers.append(detector.observe)
        findings: list[Finding] = []
        origins = sorted({f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in seeds})
        active = [d for d in self.detectors if not d.requires_browser or browser is not None]
        try:
            self.progress("passive", "checking headers, cookies and exposed files")
            for detector in active:
                for origin in origins:
                    findings += await self._guarded(detector.scan_origin(origin, ctx), result)
                for page in crawl.pages:
                    findings += await self._guarded(detector.scan_page(page, ctx), result)
            self.progress("active", f"testing {result.stats.injection_points} injection points")
            findings += await self._scan_endpoints(crawl, active, ctx, result)
            self.progress("site", "running site-wide checks")
            for detector in active:
                findings += await self._guarded(detector.scan_site(ctx), result)
        except BudgetExceededError as exc:
            result.warnings.append(f"scan stopped early: {exc}")
        if client.budget_left == 0 and not any("budget" in w for w in result.warnings):
            result.warnings.append(
                f"request budget of {self.scope.max_requests} reached; results are incomplete"
            )
        result.warnings += ctx.warnings
        return findings

    async def _scan_endpoints(
        self,
        crawl: CrawlResult,
        detectors: list[Detector],
        ctx: ScanContext,
        result: ScanResult,
    ) -> list[Finding]:
        templates = [t for t in crawl.templates.values() if t.injection_points()]
        semaphore = asyncio.Semaphore(max(1, self.scope.concurrency // 2))
        done = 0

        async def scan_one(template: Any) -> list[Finding]:
            nonlocal done
            async with semaphore:
                found: list[Finding] = []
                for detector in detectors:
                    found += await self._guarded(detector.scan_endpoint(template, ctx), result)
                done += 1
                self.progress(
                    "active", f"{done}/{len(templates)} endpoints: {template.method} {template.url}"
                )
                return found

        batches = await asyncio.gather(*(scan_one(t) for t in templates))
        return [f for batch in batches for f in batch]

    async def _guarded(self, coroutine: Any, result: ScanResult) -> list[Finding]:
        try:
            return list(await coroutine)
        except BudgetExceededError:
            raise
        except (httpx.HTTPError, OutOfScopeError) as exc:
            log.debug("detector error: %s", exc)
            return []
        except Exception as exc:  # a detector bug must not end the scan
            log.exception("detector crashed")
            result.warnings.append(f"a detector failed: {type(exc).__name__}: {exc}")
            result.stats.errors += 1
            return []
