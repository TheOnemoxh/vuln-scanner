"""Security response headers: CSP, HSTS, MIME sniffing, clickjacking, referrer and permissions."""

from __future__ import annotations

import re
from collections.abc import Iterable

import httpx

from webprobe.detectors.base import Detector, ScanContext
from webprobe.http import Response
from webprobe.models import Finding, HttpExchange, Severity
from webprobe.rules import Rule
from webprobe.scope import OutOfScopeError

D = "headers"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"

MISSING_CSP = Rule(
    "missing-csp", D, "Content Security Policy is missing", Severity.MEDIUM, 693, "A05",
    "The page does not send a Content-Security-Policy header. A CSP is the main browser-side "
    "defence that limits the impact of cross-site scripting by restricting where scripts can "
    "load from and whether inline scripts run.",
    "Send a Content-Security-Policy header. Start with `default-src 'self'; object-src 'none'; "
    "base-uri 'self'; frame-ancestors 'self'` and use nonces or hashes instead of "
    "'unsafe-inline' for scripts.",
    (MDN + "Content-Security-Policy", "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"),
)  # fmt: skip
WEAK_CSP = Rule(
    "weak-csp", D, "Content Security Policy allows unsafe script sources", Severity.MEDIUM, 693,
    "A05",
    "The Content-Security-Policy is present but does not stop injected scripts from running.",
    "Remove 'unsafe-inline', 'unsafe-eval', wildcards and scheme-only sources (http:, https:, "
    "data:) from script-src. Use nonces or hashes, optionally with 'strict-dynamic'.",
    (MDN + "Content-Security-Policy/script-src", "https://csp-evaluator.withgoogle.com/"),
)  # fmt: skip
MISSING_HSTS = Rule(
    "missing-hsts", D, "Strict-Transport-Security is missing", Severity.LOW, 319, "A02",
    "The HTTPS site does not send Strict-Transport-Security, so a network attacker can "
    "downgrade a user's first visit to plain HTTP.",
    "Send `Strict-Transport-Security: max-age=31536000; includeSubDomains` on every HTTPS "
    "response.",
    (MDN + "Strict-Transport-Security",),
)  # fmt: skip
WEAK_HSTS = Rule(
    "weak-hsts", D, "Strict-Transport-Security max-age is too short", Severity.LOW, 319, "A02",
    "HSTS is sent with a max-age under 180 days, so browsers forget it quickly.",
    "Use a max-age of at least 15552000 seconds (180 days); one year is common.",
    (MDN + "Strict-Transport-Security",),
)  # fmt: skip
MISSING_NOSNIFF = Rule(
    "missing-x-content-type-options", D, "X-Content-Type-Options: nosniff is missing",
    Severity.LOW, 693, "A05",
    "Without `X-Content-Type-Options: nosniff`, browsers may guess the content type of a "
    "response and run user-uploaded files as scripts or styles.",
    "Send `X-Content-Type-Options: nosniff` on every response.",
    (MDN + "X-Content-Type-Options",),
)  # fmt: skip
MISSING_FRAMING = Rule(
    "missing-clickjacking-protection", D, "Page can be framed by any site (clickjacking)",
    Severity.MEDIUM, 1021, "A05",
    "Neither `X-Frame-Options` nor CSP `frame-ancestors` is set, so another site can load this "
    "page in an invisible frame and trick users into clicking on it.",
    "Send `Content-Security-Policy: frame-ancestors 'self'` (and `X-Frame-Options: SAMEORIGIN` "
    "for old browsers).",
    (MDN + "X-Frame-Options", "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"),
)  # fmt: skip
MISSING_REFERRER = Rule(
    "missing-referrer-policy", D, "Referrer-Policy is not set", Severity.INFO, 200, "A05",
    "No Referrer-Policy is set. Modern browsers default to `strict-origin-when-cross-origin`, "
    "but an explicit policy documents intent and protects users of older browsers.",
    "Send `Referrer-Policy: strict-origin-when-cross-origin` or stricter.",
    (MDN + "Referrer-Policy",),
)  # fmt: skip
MISSING_PERMISSIONS = Rule(
    "missing-permissions-policy", D, "Permissions-Policy is not set", Severity.INFO, 693, "A05",
    "No Permissions-Policy is set, so embedded content may request powerful browser features "
    "such as the camera, microphone or geolocation.",
    "Send a Permissions-Policy that disables features the site does not use, for example "
    "`Permissions-Policy: camera=(), microphone=(), geolocation=()`.",
    (MDN + "Permissions-Policy",),
)  # fmt: skip

UNSAFE_SOURCES = {"*", "http:", "https:", "data:", "blob:"}


def parse_csp(policy: str) -> dict[str, list[str]]:
    directives: dict[str, list[str]] = {}
    for part in policy.split(";"):
        tokens = part.strip().split()
        if tokens:
            directives.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
    return directives


def csp_weaknesses(policy: str) -> list[str]:
    directives = parse_csp(policy)
    script = directives.get("script-src", directives.get("default-src"))
    problems: list[str] = []
    if script is None:
        problems.append("no script-src or default-src directive, so scripts may load from anywhere")
        return problems
    has_nonce_or_hash = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in script
    )
    if "'unsafe-inline'" in script and not has_nonce_or_hash and "'strict-dynamic'" not in script:
        problems.append("script-src allows 'unsafe-inline', so injected inline scripts run")
    if "'unsafe-eval'" in script:
        problems.append("script-src allows 'unsafe-eval'")
    wild = sorted(UNSAFE_SOURCES.intersection(script))
    if wild:
        problems.append(f"script-src allows broad sources: {', '.join(wild)}")
    object_src = directives.get("object-src", directives.get("default-src"))
    if object_src is None or ("'none'" not in object_src and "'self'" not in object_src):
        problems.append("object-src is not restricted, so plugins can be used to run script")
    return problems  # fmt: skip


def evaluate(url: str, response: Response) -> list[Finding]:
    headers = response.headers
    exchange = HttpExchange(
        method="GET", url=response.url, status=response.status,
        response_headers=response.header_list()[:30],
    )  # fmt: skip
    findings: list[Finding] = []

    def add(rule: Rule, evidence: str, **kwargs: object) -> None:
        findings.append(rule.finding(url=url, evidence=evidence, exchange=exchange, **kwargs))  # type: ignore[arg-type]

    csp = headers.get("content-security-policy")
    if not csp:
        note = ""
        if headers.get("content-security-policy-report-only"):
            note = " (only Content-Security-Policy-Report-Only is sent, which enforces nothing)"
        add(MISSING_CSP, f"No Content-Security-Policy header{note}.")
    else:
        problems = csp_weaknesses(csp)
        if problems:
            only_minor = all("unsafe-eval" in p or "object-src" in p for p in problems)
            add(
                WEAK_CSP,
                f"Content-Security-Policy: {csp}\n" + "\n".join(f"- {p}" for p in problems),
                severity=Severity.LOW if only_minor else Severity.MEDIUM,
            )
    if response.url.startswith("https://"):
        hsts = headers.get("strict-transport-security")
        if not hsts:
            add(MISSING_HSTS, "No Strict-Transport-Security header on an HTTPS response.")
        else:
            match = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.IGNORECASE)
            if not match or int(match.group(1)) < 15_552_000:
                add(WEAK_HSTS, f"Strict-Transport-Security: {hsts}")
    if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
        value = headers.get("x-content-type-options")
        add(MISSING_NOSNIFF, f"X-Content-Type-Options: {value}" if value else "Header not sent.")
    frame_ancestors = "frame-ancestors" in parse_csp(csp or "")
    if not frame_ancestors and not headers.get("x-frame-options"):
        add(MISSING_FRAMING, "No X-Frame-Options header and no CSP frame-ancestors directive.")
    if not headers.get("referrer-policy"):
        add(MISSING_REFERRER, "Header not sent.")
    if not headers.get("permissions-policy") and not headers.get("feature-policy"):
        add(MISSING_PERMISSIONS, "Header not sent.")
    return findings


class HeadersDetector(Detector):
    id = "headers"
    name = "Security headers"
    kind = "passive"
    rules = (
        MISSING_CSP, WEAK_CSP, MISSING_HSTS, WEAK_HSTS, MISSING_NOSNIFF, MISSING_FRAMING,
        MISSING_REFERRER, MISSING_PERMISSIONS,
    )  # fmt: skip

    async def scan_origin(self, origin: str, ctx: ScanContext) -> Iterable[Finding]:
        try:
            response = await ctx.client.request("GET", origin + "/", follow_redirects=True)
        except (httpx.HTTPError, OutOfScopeError):
            return []
        if not response.is_html:
            return []
        return evaluate(origin + "/", response)
