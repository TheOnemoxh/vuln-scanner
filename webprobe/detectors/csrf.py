"""Forms that change state without an anti-CSRF token."""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urljoin, urlsplit

from selectolax.lexbor import LexborHTMLParser as HTMLParser

from webprobe.detectors.base import Detector, ScanContext
from webprobe.models import Confidence, Finding, HttpExchange, Page, Severity
from webprobe.rules import Rule

CSRF_MISSING_TOKEN = Rule(
    "csrf-missing-token",
    "csrf",
    "Form without an anti-CSRF token",
    Severity.LOW,
    352,
    "A01",
    "A form that sends a POST request has no hidden field that looks like an anti-CSRF token. "
    "If the server relies only on the session cookie, another site can make a logged-in "
    "user's browser submit the form. SameSite cookies or a custom header check on the server "
    "may still protect it, so confirm manually.",
    "Add a per-session or per-request token to state-changing forms and verify it on the "
    "server (most frameworks do this for you), and set SameSite=Lax or Strict on session "
    "cookies.",
    (
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
    ),
)

TOKEN_NAME = re.compile(
    r"csrf|xsrf|_token|authenticity|nonce|__requestverification|anti.?forgery|form_key", re.I
)
MAX_FINDINGS = 20


class CsrfDetector(Detector):
    id = "csrf"
    name = "Cross-site request forgery"
    kind = "passive"
    rules = (CSRF_MISSING_TOKEN,)

    def __init__(self) -> None:
        self._seen: set[str] = set()

    def reset(self) -> None:
        self._seen = set()

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        if not page.is_html or "<form" not in page.body.lower():
            return []
        findings: list[Finding] = []
        tree = HTMLParser(page.body)
        for form in tree.css("form"):
            if (form.attributes.get("method") or "get").lower() != "post":
                continue
            action = urljoin(page.url, form.attributes.get("action") or page.url).split("#")[0]
            if urlsplit(action).netloc != urlsplit(page.url).netloc:
                continue
            hidden = [
                node.attributes.get("name") or ""
                for node in form.css("input[type=hidden], input[type=HIDDEN]")
            ]
            if any(TOKEN_NAME.search(name) for name in hidden):
                continue
            key = action.split("?")[0]
            if key in self._seen or len(self._seen) >= MAX_FINDINGS:
                continue
            self._seen.add(key)
            fields = [n.attributes.get("name") for n in form.css("[name]")]
            findings.append(
                CSRF_MISSING_TOKEN.finding(
                    url=key,
                    method="POST",
                    confidence=Confidence.TENTATIVE,
                    evidence=f"POST form on {page.url} with fields "
                    f"{', '.join(f for f in fields if f) or '(none)'} and no token field",
                    exchange=HttpExchange(
                        method="GET",
                        url=page.url,
                        status=page.status,
                        response_headers=page.headers[:30],
                    ),
                )
            )
        return findings
