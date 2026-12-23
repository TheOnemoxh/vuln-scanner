"""Breadth-first HTML crawler: follows in-scope links and records forms and query parameters."""

from __future__ import annotations

import asyncio
import html
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urldefrag, urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser as HTMLParser
from selectolax.lexbor import LexborNode as Node

from webprobe.http import BudgetExceededError, RequestErrors, ScanClient
from webprobe.models import Page, RequestTemplate

log = logging.getLogger(__name__)

SKIP_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf",
    ".eot", ".mp4", ".mp3", ".pdf", ".zip", ".gz", ".tar", ".css",
)  # fmt: skip
MAX_PAGE_TEXT = 500_000

INPUT_DEFAULTS = {
    "email": "webprobe@example.com",
    "number": "1",
    "range": "1",
    "tel": "5550100",
    "url": "https://example.com/",
    "date": "2026-01-01",
    "password": "Webprobe-Test-1",
    "search": "test",
    "checkbox": "on",
    "radio": "on",
}


@dataclass
class CrawlResult:
    pages: list[Page] = field(default_factory=list)
    templates: dict[str, RequestTemplate] = field(default_factory=dict)
    scripts: set[str] = field(default_factory=set)
    spa_routes: set[str] = field(default_factory=set)  # URLs with a client-side route (#/...)

    def add_template(self, template: RequestTemplate) -> None:
        self.templates.setdefault(template.key(), template)

    def merge(self, other: CrawlResult) -> None:
        known = {p.url for p in self.pages}
        self.pages += [p for p in other.pages if p.url not in known]
        for template in other.templates.values():
            self.add_template(template)
        self.scripts |= other.scripts
        self.spa_routes |= other.spa_routes


def guess_value(name: str, input_type: str, current: str | None) -> str:
    if current:
        return current
    if input_type in INPUT_DEFAULTS:
        return INPUT_DEFAULTS[input_type]
    lowered = name.lower()
    if "mail" in lowered:
        return INPUT_DEFAULTS["email"]
    if lowered in {"id", "page", "qty", "quantity", "age", "count"} or lowered.endswith("id"):
        return "1"
    return "test"


def parse_form(form: Node, page_url: str) -> RequestTemplate | None:
    action = form.attributes.get("action") or page_url
    target = urljoin(page_url, action)
    method = (form.attributes.get("method") or "GET").upper()
    fields: dict[str, str] = {}
    for element in form.css("input, textarea, select"):
        name = element.attributes.get("name")
        if not name:
            continue
        input_type = (element.attributes.get("type") or "text").lower()
        if input_type in {"submit", "button", "image", "reset", "file"}:
            continue
        current = element.attributes.get("value")
        if element.tag == "textarea":
            current = element.text() or None
        elif element.tag == "select":
            option = element.css_first("option[selected]") or element.css_first("option")
            current = option.attributes.get("value") if option is not None else None
        fields[name] = guess_value(name, input_type, current)
    if method == "GET":
        base = RequestTemplate.from_url(target, source="form")
        return base.model_copy(update={"query": {**base.query, **fields}})
    if method != "POST":
        return None
    base = RequestTemplate.from_url(target, method="POST", source="form")
    return base.model_copy(update={"form": fields})


def extract_links(tree: HTMLParser, page_url: str) -> tuple[set[str], set[str]]:
    """Return (links, script URLs) found in a document."""
    links: set[str] = set()
    scripts: set[str] = set()
    base_node = tree.css_first("base[href]")
    base = urljoin(page_url, base_node.attributes.get("href") or "") if base_node else page_url
    for node in tree.css("a[href], area[href], iframe[src], frame[src], link[href]"):
        raw = node.attributes.get("href") or node.attributes.get("src")
        if not raw:
            continue
        if node.tag == "link":
            rel = (node.attributes.get("rel") or "").lower()
            if rel not in {"alternate", "next", "prev"}:
                continue
        raw = raw.strip()
        if raw.lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        links.add(urljoin(base, raw))
    for node in tree.css("script[src]"):
        src = node.attributes.get("src")
        if src:
            scripts.add(urldefrag(urljoin(base, src.strip()))[0])
    return links, scripts


SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def sitemap_urls(text: str) -> list[str]:
    """URLs listed in a sitemap or sitemap index."""
    if "<urlset" not in text and "<sitemapindex" not in text:
        return []
    return [html.unescape(m) for m in SITEMAP_LOC.findall(text)]


class HtmlCrawler:
    """Breadth-first crawler with a few concurrent workers (the client still enforces the
    rate limit, the budget and the concurrency cap)."""

    def __init__(
        self, client: ScanClient, *, max_depth: int, max_pages: int, concurrency: int = 4
    ) -> None:
        self.client = client
        self.max_depth = max_depth
        self.max_pages = max_pages
        self.concurrency = max(1, concurrency)

    def _wanted(self, url: str) -> bool:
        path = urlsplit(url).path.lower()
        return (
            not path.endswith(SKIP_EXTENSIONS)
            and self.client.guard.in_scope(url)
            and not self.client.guard.excluded(url)
        )

    async def _robots_seeds(self, origin: str) -> list[str]:
        try:
            response = await self.client.request("GET", f"{origin}/robots.txt")
        except RequestErrors:
            return []
        if response.status != 200 or "html" in response.content_type:
            return []
        seeds = []
        for line in response.text.splitlines():
            key, _, value = line.partition(":")
            value = value.strip()
            if key.strip().lower() in {"disallow", "allow", "sitemap"} and value:
                if "*" in value or "$" in value:
                    continue
                seeds.append(urljoin(origin + "/", value))
        return seeds

    async def crawl(self, start_urls: list[str]) -> CrawlResult:
        result = CrawlResult()
        queue: asyncio.Queue[tuple[str, int]] = asyncio.Queue()
        seen: set[str] = set()
        origins = {f"{urlsplit(u).scheme}://{urlsplit(u).netloc}" for u in start_urls}
        stop = asyncio.Event()

        def enqueue(url: str, depth: int) -> None:
            url, fragment = urldefrag(url)
            if fragment.startswith(("/", "!/")):
                result.spa_routes.add(f"{url}#{fragment}")
            if url in seen or not self._wanted(url):
                return
            seen.add(url)
            queue.put_nowait((url, depth))
            template = RequestTemplate.from_url(url)
            if template.query:
                result.add_template(template)

        for url in start_urls:
            enqueue(url, 0)
        for origin in sorted(origins):
            for seed in await self._robots_seeds(origin):
                enqueue(seed, 1)

        busy: set[str] = set()
        workers = [
            self._worker(queue, result, enqueue, stop, busy) for _ in range(self.concurrency)
        ]
        await asyncio.gather(*workers)
        result.pages = result.pages[: self.max_pages]
        return result

    async def _worker(
        self,
        queue: asyncio.Queue[tuple[str, int]],
        result: CrawlResult,
        enqueue: Callable[[str, int], None],
        stop: asyncio.Event,
        busy: set[str],
    ) -> None:
        """Take URLs until the queue is empty and no other worker can add more."""
        while not stop.is_set():
            try:
                url, depth = queue.get_nowait()
            except asyncio.QueueEmpty:
                if not busy:
                    return
                await asyncio.sleep(0.01)
                continue
            if len(result.pages) >= self.max_pages:
                stop.set()
                return
            busy.add(url)
            try:
                for link, next_depth in await self._fetch(url, depth, result):
                    enqueue(link, next_depth)
            except BudgetExceededError:
                stop.set()
            finally:
                busy.discard(url)

    async def _fetch(self, url: str, depth: int, result: CrawlResult) -> list[tuple[str, int]]:
        """Fetch one page, record it and return the links to follow."""
        try:
            response = await self.client.request("GET", url, follow_redirects=True)
        except RequestErrors as exc:
            log.debug("crawl %s failed: %s", url, exc)
            return []
        page = Page(
            url=url,
            status=response.status,
            headers=response.header_list(),
            body=response.text[:MAX_PAGE_TEXT],
            content_type=response.content_type,
        )
        result.pages.append(page)
        if not page.is_html:
            if "xml" in page.content_type or url.lower().endswith(".xml"):
                return [(link, depth + 1) for link in sitemap_urls(page.body)]
            return []
        tree = HTMLParser(page.body)
        links, scripts = extract_links(tree, response.url)
        result.scripts |= {s for s in scripts if self.client.guard.in_scope(s)}
        for form in tree.css("form"):
            template = parse_form(form, response.url)
            if template is not None and self._wanted(template.url):
                result.add_template(template)
        if depth >= self.max_depth:
            return []
        return [(link, depth + 1) for link in sorted(links)]
