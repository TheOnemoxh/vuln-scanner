"""Cookie flags: HttpOnly, Secure and SameSite, judged by what the cookie is for."""

from __future__ import annotations

import re
from collections.abc import Iterable
from http.cookies import CookieError, SimpleCookie
from urllib.parse import urlsplit

from webprobe.detectors.base import Detector, ScanContext
from webprobe.models import Finding, Page, Severity
from webprobe.rules import Rule

D = "cookies"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies"
SESSION_NAME = re.compile(
    r"sess|sid$|^sid|token|auth|jwt|login|remember|connect\.sid|phpsessid|jsessionid|asp\.net",
    re.IGNORECASE,
)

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


class CookiesDetector(Detector):
    id = "cookies"
    name = "Cookie flags"
    kind = "passive"
    rules = (NO_HTTPONLY, NO_SECURE, NO_SAMESITE)

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        parts = urlsplit(page.url)
        origin = f"{parts.scheme}://{parts.netloc}/"
        https = parts.scheme == "https"
        for header in page.header_values("set-cookie"):
            parsed = parse_set_cookie(header)
            if parsed is None:
                continue
            name, attrs = parsed
            if attrs.get("max-age") == "0" or "1970" in attrs.get("expires", ""):
                continue  # a deletion, not a cookie being set
            session = bool(SESSION_NAME.search(name))
            evidence = f"Set-Cookie: {header}\n(seen on {page.url})"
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
