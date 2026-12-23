"""DOM-based XSS: taint tracking from URL sources to dangerous sinks inside Chromium.

For every page the scanner knows, a random token is placed in each URL source (query
parameters, the fragment, and parameters of client-side routes such as ``#/search?q=``).
Hooks installed before any page script runs record when the token reaches a sink such as
``innerHTML`` or ``document.write``. Each tainted sink is then attacked with payloads; a
finding is *firm* only when ``alert()`` actually fires.
"""

from __future__ import annotations

import secrets
from collections.abc import Iterable
from urllib.parse import parse_qsl, urldefrag, urlencode, urlsplit, urlunsplit

from webprobe.browser import hash_params
from webprobe.detectors.base import Detector, ScanContext, random_token
from webprobe.models import Confidence, Finding, ParamLocation, Severity
from webprobe.rules import Rule

D = "xss-dom"

DOM_XSS = Rule(
    "xss-dom",
    D,
    "DOM-based cross-site scripting",
    Severity.HIGH,
    79,
    "A03",
    "Client-side JavaScript reads attacker-controllable data from the URL and writes it into "
    "the page through a sink that interprets HTML or code. The payload never needs to reach "
    "the server, so server-side filters and logs do not see it.",
    "Write untrusted data with safe APIs (`textContent`, `setAttribute` for non-URL "
    "attributes) instead of `innerHTML` or `document.write`. In Angular, never pass URL data to "
    "`bypassSecurityTrustHtml`. Enable Trusted Types through CSP to block unsafe sinks.",
    (
        "https://owasp.org/www-community/attacks/DOM_Based_XSS",
        "https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html",
    ),
)


def _with_query(url: str, query: dict[str, str]) -> str:
    parts = urlsplit(url)
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


def sources(url: str) -> list[tuple[str, ParamLocation, str]]:
    """Return (name, location, url template with {} where the value goes)."""
    found: list[tuple[str, ParamLocation, str]] = []
    base, fragment = urldefrag(url)
    parts = urlsplit(base)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    for name in query:
        replaced = {**query, name: "{}"}
        templ = _with_query(base, replaced).replace("%7B%7D", "{}")
        found.append((name, ParamLocation.QUERY, templ + (f"#{fragment}" if fragment else "")))
    if fragment.startswith(("/", "!/")):
        route, params = hash_params(url)
        for name in params:
            rest = urlencode({**params, name: "__WP__"}).replace("__WP__", "{}")
            found.append((name, ParamLocation.HASH, f"{route}?{rest}"))
    else:
        found.append(("#", ParamLocation.HASH, f"{base}#{{}}"))
    return found


def payloads(marker: int) -> list[str]:
    return [
        f"<img src=x onerror=alert({marker})>",
        f'<iframe src="javascript:alert({marker})">',
        f'"><svg onload=alert({marker})>',
        f"javascript:alert({marker})",
        f"'-alert({marker})-'",
    ]


class DomXssDetector(Detector):
    id = "xss-dom"
    name = "DOM-based XSS"
    kind = "browser"
    rules = (DOM_XSS,)
    requires_browser = True

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        browser = ctx.browser
        if browser is None:
            return []
        candidates: list[str] = sorted(ctx.crawl.spa_routes)
        candidates += [p.url for p in ctx.crawl.pages if p.is_html and p.status == 200]
        findings: list[Finding] = []
        tested: set[tuple[str, str]] = set()
        unique = list(dict.fromkeys(candidates))
        ctx.truncated("DOM XSS pages", len(unique), ctx.limits.dom_xss_pages, "dom_xss_pages")
        for url in unique[: ctx.limits.dom_xss_pages]:
            for name, location, template in sources(url):
                if location is ParamLocation.HASH and name != "#":
                    # The same client-side route is reachable from any path of the app.
                    parts = urlsplit(url)
                    key = (f"{parts.netloc}#{urldefrag(template)[1].split('?')[0]}", name)
                else:
                    key = (urldefrag(url)[0], name)
                if key in tested:
                    continue
                tested.add(key)
                token = random_token()
                hits = await browser.sink_hits(template.replace("{}", token), token)
                if not hits:
                    continue
                marker = secrets.randbelow(9 * 10**8) + 10**8
                confirmed_payload = None
                for payload in payloads(marker):
                    if await browser.alert_on_url(template.replace("{}", payload), str(marker)):
                        confirmed_payload = payload
                        break
                sink = hits[0]["sink"]
                attack_url = template.replace("{}", confirmed_payload or token)
                findings.append(
                    DOM_XSS.finding(
                        url=template.replace("{}", ""),
                        parameter=name,
                        location=location,
                        payload=confirmed_payload,
                        confidence=Confidence.FIRM if confirmed_payload else Confidence.TENTATIVE,
                        evidence=(
                            f"URL source `{name}` reaches sink `{sink}`: {hits[0]['value'][:200]}"
                            + (
                                f"\nConfirmed in Chromium: alert({marker}) fired for {confirmed_payload}"
                                if confirmed_payload
                                else "\nNo payload executed; review the sink manually."
                            )
                        ),
                        reproduce=f"Open in a browser: {attack_url}",
                    )
                )
        return findings
