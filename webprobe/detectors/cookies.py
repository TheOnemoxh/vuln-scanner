"""Cookie flags: HttpOnly, Secure and SameSite, judged by what the cookie is for."""

from __future__ import annotations

import re
from collections.abc import Iterable
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

from webprobe.detectors.base import Detector, ScanContext
from webprobe.http import Response
from webprobe.models import Finding, Page, Severity
from webprobe.rules import Rule

D = "cookies"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"
SESSION_NAME = re.compile(
    r"sess|sid$|^sid|token|auth|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net",
    re.IGNORECASE,
)
# Anti-CSRF cookies (Angular's XSRF-TOKEN, Django's csrftoken) must be readable by JavaScript
# for the double-submit pattern, so HttpOnly would break them. Only Secure applies.
CSRF_NAME = re.compile(r"^(x?csrf|xsrf)[-_]?token$|^csrftoken$|^_csrf$|^csrf$", re.IGNORECASE)

NO_HTTPONLY = Rule(
    "cookie-missing-httponly",
    D,
    "Session cookie readable by JavaScript (no HttpOnly)",
    Severity.MEDIUM,
    1004,
    "A05",
    "A cookie that looks like a session or authentication token is set without the HttpOnly "
    "flag, so any cross-site scripting bug can steal it with `document.cookie`.",
    "Add `HttpOnly` to session and authentication cookies.",
    (MDN + "#restrict_access_to_cookies",),
)
NO_SECURE = Rule(
    "cookie-missing-secure",
    D,
    "Cookie sent over HTTPS without the Secure flag",
    Severity.LOW,
    614,
    "A05",
    "The cookie is set on an HTTPS site without the Secure flag, so the browser will also send "
    "it over plain HTTP where it can be intercepted.",
    "Add `Secure` to every cookie set by an HTTPS site.",
    (MDN + "#restrict_access_to_cookies",),
)
NO_SAMESITE = Rule(
    "cookie-missing-samesite",
    D,
    "Session cookie without a SameSite attribute",
    Severity.LOW,
    1275,
    "A01",
    "The session cookie has no SameSite attribute. Browsers default to Lax, but an explicit "
    "value protects users of browsers that do not and documents the intended CSRF protection.",
    "Set `SameSite=Lax` (or `Strict`) on session cookies.",
    (MDN + "#controlling_third-party_cookies_with_samesite",),
)


def parse_set_cookie(header: str) -> tuple[str, dict[str, str]] | None:
    """Parse one Set-Cookie header into (name, lower-cased attributes)."""
    jar: SimpleCookie = SimpleCookie()
    try:
        jar.load(header)
    except CookieError:
        return None
    for name, morsel in jar.items():
        attributes = {k.lower(): str(v) for k, v in morsel.items() if v}
        # SimpleCookie drops valueless flags it does not know; read them from the raw header.
        lowered = header.lower()
        for flag in ("httponly", "secure"):
            if re.search(rf";\s*{flag}\s*(;|$)", lowered):
                attributes[flag] = "true"
        return name, attributes
    return None


def check_set_cookie(header: str, url: str) -> list[Finding]:
    """Findings for one Set-Cookie header received from ``url``."""
    parsed = parse_set_cookie(header)
    if parsed is None:
        return []
    name, attrs = parsed
    if attrs.get("max-age") == "0" or "1970" in attrs.get("expires", ""):
        return []  # a deletion, not a cookie being set
    parts = urlsplit(url)
    origin = f"{parts.scheme}://{parts.netloc}/"
    https = parts.scheme == "https"
    csrf = bool(CSRF_NAME.search(name))
    session = not csrf and bool(SESSION_NAME.search(name))
    evidence = f"Set-Cookie: {header}\n(seen on {url.split('?', 1)[0]})"
    findings: list[Finding] = []
    if session and "httponly" not in attrs:
        findings.append(NO_HTTPONLY.finding(url=origin, parameter=name, evidence=evidence))
    if https and "secure" not in attrs:
        findings.append(
            NO_SECURE.finding(
                url=origin,
                parameter=name,
                evidence=evidence,
                severity=Severity.MEDIUM if session else Severity.LOW,
            )
        )
    if session and "samesite" not in attrs:
        findings.append(NO_SAMESITE.finding(url=origin, parameter=name, evidence=evidence))
    return findings


class CookiesDetector(Detector):
    """Checks cookies on crawled pages and on every other response (login, forms, API calls)."""

    id = "cookies"
    name = "Cookie flags"
    kind = "passive"
    rules = (NO_HTTPONLY, NO_SECURE, NO_SAMESITE)

    def __init__(self) -> None:
        self._observed: dict[str, Finding] = {}

    def reset(self) -> None:
        self._observed = {}

    def observe(self, response: Response) -> None:
        for header in response.headers.get_list("set-cookie"):
            for finding in check_set_cookie(header, response.url):
                self._observed.setdefault(finding.fingerprint, finding)

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        for header in page.header_values("set-cookie"):
            findings += check_set_cookie(header, page.url)
        return findings

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        return list(self._observed.values())
