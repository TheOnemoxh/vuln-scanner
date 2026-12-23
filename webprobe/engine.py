"""Scan orchestration: scope check, login, crawl, detectors, deduplication."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable, Coroutine, Iterable
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx

from webprobe import __version__
from webprobe.browser import BrowserSession, browser_available
from webprobe.crawler.html import CrawlResult, HtmlCrawler
from webprobe.detectors import Detector
from webprobe.detectors.base import RequestFailed, ScanContext, ScanOptions
from webprobe.http import BudgetExceededError, Response, ScanClient, current_detector
from webprobe.models import Confidence, DetectorRun, Finding, RequestTemplate, ScanResult
from webprobe.redact import redaction_enabled
from webprobe.sca.osv import VulnerabilitySource
from webprobe.scope import Scope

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


class LoginFailedError(Exception):
    """The configured login failed and ``auth.required`` is set."""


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
        observers: list[Callable[[Response], None]] | None = None,
    ) -> None:
        self.scope = scope
        self.detectors = detectors
        self.options = options or ScanOptions()
        self.osv = osv
        self.transport = transport
        self.progress = progress or _noop
        self.extra_observers = observers or []

    async def _login(self, client: ScanClient, result: ScanResult, target: str) -> dict[str, str]:
        login = self.scope.auth.login
        if login is None:
            return {}
        url = urljoin(target, login.url)
        try:
            response = await client.request(
                login.method, url, json=login.json_body, data=login.form, any_method=True
            )
        except httpx.HTTPError as exc:
            return self._login_failed(result, f"login to {url} failed: {exc}")
        if response.status >= 400:
            return self._login_failed(
                result, f"login to {url} failed with status {response.status}"
            )
        if login.token_path:
            try:
                token = dig(json.loads(response.text), login.token_path)
            except ValueError:
                token = None
            if not token:
                return self._login_failed(
                    result, f"login response from {url} has no value at {login.token_path}"
                )
            header = {login.header: f"{login.prefix}{token}"}
            client.set_header(login.header, header[login.header])
            return header
        return {}

    def _login_failed(self, result: ScanResult, message: str) -> dict[str, str]:
        if self.scope.auth.required:
            raise LoginFailedError(message)
        result.warnings.append(f"{message}; scanning without authentication")
        return {}

    async def _start_browser(
        self,
        client: ScanClient,
        result: ScanResult,
        target: str,
        auth_headers: dict[str, str],
    ) -> BrowserSession | None:
        if not self.options.browser:
            return None
        if not browser_available():
            result.warnings.append(
                "Playwright is not installed; SPA crawling, DOM XSS and XSS confirmation "
                "are off (pip install 'webprobe[browser]')"
            )
            return None
        browser = BrowserSession(client.policy, timeout=self.scope.timeout)
        try:
            await browser.start()
            headers = {**self.scope.auth.headers, **auth_headers}
            if headers:
                await browser.set_headers(headers)
            await browser.add_cookies(client.cookies_for_browser(target))
        except Exception as exc:
            await browser.close()
            result.warnings.append(f"browser unavailable, continuing without it: {exc}")
            return None
        result.warnings += browser.warnings
        return browser

    async def run(self, target: str) -> ScanResult:
        target = target.rstrip("/") + "/" if urlsplit(target).path in ("", "/") else target
        result = ScanResult(scanner_version=__version__, target=target)
        result.stats.mode = self.scope.mode
        started = asyncio.get_running_loop().time()
        token = redaction_enabled.set(self.options.redact)
        for detector in self.detectors:
            detector.reset()
        try:
            async with ScanClient(self.scope, transport=self.transport) as client:
                client.guard.check(target)  # refuse before sending anything
                if self.scope.insecure:
                    result.warnings.append("TLS certificate verification is off (--insecure)")
                client.observers += [d.observe for d in self.detectors] + self.extra_observers
                auth_headers = await self._login(client, result, target)
                browser = await self._start_browser(client, result, target, auth_headers)
                try:
                    findings = await self._scan(target, client, browser, result)
                finally:
                    if browser is not None:
                        await browser.close()
                result.findings = deduplicate(findings)
                policy = client.policy
                result.stats.requests = policy.requests
                result.stats.browser_requests = policy.browser_requests
                result.stats.errors += policy.errors
                result.stats.browser = browser is not None
                for name, counters in policy.per_detector.items():
                    run = result.stats.detectors.setdefault(name, DetectorRun())
                    run.requests += counters.requests
                    run.errors += counters.errors
                owner = {r.id: d.id for d in self.detectors for r in d.rules}
                for finding in result.findings:
                    name = owner.get(finding.rule_id, finding.detector)
                    result.stats.detectors.setdefault(name, DetectorRun()).findings += 1
                failing = {n: r.errors for n, r in result.stats.detectors.items() if r.errors}
                if failing:
                    summary = ", ".join(f"{n}: {e}" for n, e in sorted(failing.items()))
                    result.warnings.append(f"requests that failed, by check: {summary}")
        finally:
            redaction_enabled.reset(token)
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
            client,
            max_depth=self.scope.max_depth,
            max_pages=self.scope.max_pages,
            concurrency=max(1, self.scope.concurrency // 2),
        ).crawl(seeds)
        if browser is not None:
            self.progress("crawl", "rendering pages in Chromium")
            limit = min(self.scope.limits.browser_pages, self.scope.max_pages)
            try:
                crawl.merge(await browser.crawl(seeds, max_pages=limit))
            except BudgetExceededError:
                pass
            except Exception as exc:
                result.warnings.append(f"browser crawl failed: {exc}")
            if browser.pages_left_unvisited:
                result.warnings.append(
                    f"browser crawl: visited {limit} pages, {browser.pages_left_unvisited} more "
                    "were queued (raise limits.browser_pages in the scope file)"
                )
        ctx = ScanContext(
            client=client, crawl=crawl, options=self.options, browser=browser, osv=self.osv
        )
        result.endpoints = sorted(crawl.templates.values(), key=lambda t: (t.url, t.method))
        result.stats.pages = len(crawl.pages)
        result.stats.endpoints = len(crawl.templates)
        result.stats.injection_points = sum(
            len(t.injection_points()) for t in crawl.templates.values()
        )

        findings: list[Finding] = []
        origins = sorted({f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in seeds})
        active = [d for d in self.detectors if not d.requires_browser or browser is not None]
        try:
            self.progress("passive", "checking headers, cookies and exposed files")
            for detector in active:
                jobs = [detector.scan_origin(origin, ctx) for origin in origins]
                jobs += [detector.scan_page(page, ctx) for page in crawl.pages]
                await self._run_all(detector, jobs, findings, result)
            self.progress("active", f"testing {result.stats.injection_points} injection points")
            await self._scan_endpoints(crawl, active, ctx, result, findings)
            self.progress("site", "running site-wide checks")
            for detector in active:
                await self._run_all(detector, [detector.scan_site(ctx)], findings, result)
        except BudgetExceededError as exc:
            result.stats.complete = False
            result.warnings.append(f"scan stopped early: {exc}; results are incomplete")
        if client.budget_left == 0 and result.stats.complete:
            result.stats.complete = False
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
        findings: list[Finding],
    ) -> None:
        templates = [t for t in crawl.templates.values() if t.injection_points()]
        allowed = [t for t in templates if ctx.client.guard.method_allowed(t.method)]
        result.stats.skipped_endpoints = len(templates) - len(allowed)
        if result.stats.skipped_endpoints:
            methods = sorted({t.method for t in templates} - set(self.scope.allowed_methods))
            result.warnings.append(
                f"{result.stats.skipped_endpoints} endpoint(s) using {', '.join(methods)} were "
                f"not tested in {self.scope.mode!r} mode"
            )
        semaphore = asyncio.Semaphore(max(1, self.scope.concurrency // 2))
        done = 0

        async def scan_one(template: RequestTemplate) -> None:
            nonlocal done
            async with semaphore:
                for detector in detectors:
                    # Findings are appended as each check finishes, so they survive a budget stop.
                    await self._run_all(
                        detector, [detector.scan_endpoint(template, ctx)], findings, result
                    )
                done += 1
                self.progress(
                    "active", f"{done}/{len(allowed)} endpoints: {template.method} {template.url}"
                )

        outcomes = await asyncio.gather(*(scan_one(t) for t in allowed), return_exceptions=True)
        for outcome in outcomes:
            if isinstance(outcome, BaseException):
                raise outcome

    async def _run_all(
        self,
        detector: Detector,
        jobs: list[Coroutine[Any, Any, Iterable[Finding]]],
        findings: list[Finding],
        result: ScanResult,
    ) -> None:
        """Run a detector's hooks concurrently, collecting findings as they complete."""
        if not jobs:
            return
        outcomes = await asyncio.gather(
            *(self._guarded(detector, job, result) for job in jobs), return_exceptions=True
        )
        budget: BaseException | None = None
        for outcome in outcomes:
            if isinstance(outcome, BudgetExceededError):
                budget = outcome
            elif isinstance(outcome, BaseException):
                raise outcome
            else:
                findings.extend(outcome)
        if budget is not None:
            raise budget

    async def _guarded(
        self,
        detector: Detector,
        coroutine: Coroutine[Any, Any, Iterable[Finding]],
        result: ScanResult,
    ) -> list[Finding]:
        token = current_detector.set(detector.id)
        started = time.perf_counter()
        run = result.stats.detectors.setdefault(detector.id, DetectorRun())
        try:
            return list(await coroutine)
        except BudgetExceededError:
            raise
        except RequestFailed as exc:
            log.debug("%s: request failed: %s", detector.id, exc)
            run.errors += 1
            return []
        except Exception as exc:
            log.exception("detector %s crashed", detector.id)
            result.warnings.append(f"check {detector.id} failed: {type(exc).__name__}: {exc}")
            result.stats.errors += 1
            run.crashed = True
            return []
        finally:
            run.duration_seconds = round(run.duration_seconds + time.perf_counter() - started, 3)
            current_detector.reset(token)
