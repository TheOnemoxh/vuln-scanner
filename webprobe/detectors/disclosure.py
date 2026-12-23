"""Information disclosure: version banners, stack traces and directory listings."""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from webprobe.detectors.base import Detector, ScanContext
from webprobe.http import Response
from webprobe.models import Finding, HttpExchange, Page, Severity
from webprobe.rules import Rule

D = "disclosure"

VERSION_BANNER = Rule(
    "version-disclosure",
    D,
    "Server software version disclosed in headers",
    Severity.LOW,
    200,
    "A05",
    "Response headers reveal the exact software and version running on the server, which "
    "lets an attacker look up known vulnerabilities for that version.",
    "Remove or genericize version headers (for example `server_tokens off` in nginx, "
    "`app.disable('x-powered-by')` in Express).",
    (
        "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server",
    ),
)
STACK_TRACE = Rule(
    "stack-trace-disclosure",
    D,
    "Error page shows a stack trace",
    Severity.LOW,
    209,
    "A05",
    "An error response contains a stack trace. Stack traces reveal file paths, framework "
    "versions and code structure that help an attacker plan further attacks.",
    "Return a generic error page in production and log details on the server only.",
    ("https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html",),
)
DIRECTORY_LISTING = Rule(
    "directory-listing",
    D,
    "Directory listing is enabled",
    Severity.MEDIUM,
    548,
    "A05",
    "The server lists the files in a directory, exposing files that were never meant to be "
    "linked, such as backups, configuration and internal documents.",
    "Disable automatic directory indexes and move private files out of the web root.",
    ("https://cwe.mitre.org/data/definitions/548.html",),
)

VERSION_HEADERS = (
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
)
HAS_VERSION = re.compile(r"\d+\.\d+")
STACK_PATTERNS = [
    re.compile(r"Traceback \(most recent call last\):"),
    re.compile(r"^\s+at [\w$.<>]+ \(?[^)\s]+\.(?:js|ts|mjs|cjs):\d+:\d+\)?", re.MULTILINE),
    re.compile(r"\bat [\w$.&;<>]+ \(/[^)\s]+\.(?:js|ts|mjs|cjs):\d+:\d+\)"),
    re.compile(r"\bat [\w.$]+\([\w]+\.java:\d+\)"),
    re.compile(r"Exception in thread \"[^\"]+\""),
    re.compile(r"System\.[\w.]+Exception: .+\n\s+at "),
    re.compile(r"<b>(?:Fatal error|Warning)</b>: .+ in <b>/.+</b> on line <b>\d+</b>"),
    re.compile(r"Whitelabel Error Page"),
]  # fmt: skip
LISTING_PATTERNS = [
    re.compile(r"<title>\s*Index of /", re.IGNORECASE),
    re.compile(r"<title>\s*listing directory /", re.IGNORECASE),
    re.compile(r"<title>\s*Directory listing for /", re.IGNORECASE),
]


def find_stack_trace(body: str) -> str | None:
    for pattern in STACK_PATTERNS:
        match = pattern.search(body)
        if match:
            return match.group(0).strip()
    return None


class DisclosureDetector(Detector):
    id = "disclosure"
    name = "Information disclosure"
    kind = "passive"
    rules = (VERSION_BANNER, STACK_TRACE, DIRECTORY_LISTING)

    def __init__(self) -> None:
        self._traces: dict[str, Finding] = {}

    def reset(self) -> None:
        self._traces = {}

    def observe(self, response: Response) -> None:
        """Error pages triggered by other checks also count, once per path."""
        if response.status < 500 or len(self._traces) >= 20:
            return
        path = response.url.split("?", 1)[0]
        trace = find_stack_trace(response.text)
        if not trace:
            return
        parts = urlsplit(path)
        key = f"{parts.netloc}|{trace}"  # one finding per distinct trace, not per URL
        if key not in self._traces:
            self._traces[key] = STACK_TRACE.finding(
                url=path,
                method=response.request_method,
                evidence=trace,
                exchange=response.exchange(trace, width=1500),
            )

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        return list(self._traces.values())

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        parts = urlsplit(page.url)
        origin = f"{parts.scheme}://{parts.netloc}/"
        exchange = HttpExchange(
            method="GET", url=page.url, status=page.status, response_headers=page.headers[:30]
        )
        for name in VERSION_HEADERS:
            value = page.header(name)
            if value and HAS_VERSION.search(value):
                findings.append(
                    VERSION_BANNER.finding(
                        url=origin,
                        parameter=name,
                        evidence=f"{name}: {value}",
                        exchange=exchange,
                    )
                )
        trace = find_stack_trace(page.body)
        if trace:
            findings.append(
                STACK_TRACE.finding(
                    url=page.url,
                    evidence=trace,
                    exchange=exchange.model_copy(update={"response_excerpt": page.body[:1500]}),
                )
            )
        if (
            page.status == 200
            and page.is_html
            and any(p.search(page.body) for p in LISTING_PATTERNS)
        ):
            findings.append(
                DIRECTORY_LISTING.finding(
                    url=page.url,
                    evidence="The response is an automatic directory index.",
                    exchange=exchange.model_copy(update={"response_excerpt": page.body[:1500]}),
                )
            )
        return findings
