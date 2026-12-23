"""Cross-origin resource sharing misconfigurations."""

from __future__ import annotations

from collections.abc import Iterable
from urllib.parse import urlsplit

from webprobe.detectors.base import Detector, RequestFailed, ScanContext, random_token
from webprobe.http import Response
from webprobe.models import Confidence, Finding, Severity, shell_join
from webprobe.rules import Rule

D = "cors"
PORTSWIGGER = "https://portswigger.net/web-security/cors"

REFLECTED_CREDENTIALS = Rule(
    "cors-reflected-origin-credentials",
    D,
    "CORS trusts any origin and allows credentials",
    Severity.HIGH,
    942,
    "A05",
    "The server copies any Origin header into Access-Control-Allow-Origin and also sends "
    "Access-Control-Allow-Credentials: true. Any website a logged-in user visits can read "
    "this endpoint's responses with the user's cookies.",
    "Compare the Origin header against an explicit allowlist of trusted origins before "
    "echoing it, and only allow credentials for those origins.",
    (PORTSWIGGER, "https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing"),
)  # fmt: skip
NULL_ORIGIN = Rule(
    "cors-null-origin",
    D,
    "CORS trusts the 'null' origin with credentials",
    Severity.HIGH,
    942,
    "A05",
    "The server allows the `null` origin with credentials. Sandboxed iframes and local files "
    "send `Origin: null`, so any attacker page can use them to read responses.",
    "Never allow the `null` origin.",
    (PORTSWIGGER,),
)
REFLECTED = Rule(
    "cors-reflected-origin",
    D,
    "CORS reflects any origin",
    Severity.LOW,
    942,
    "A05",
    "The server copies any Origin into Access-Control-Allow-Origin. Without credentials this "
    "only exposes public data, but it usually means no allowlist exists.",
    "Use an explicit allowlist of trusted origins.",
    (PORTSWIGGER,),
)
WILDCARD = Rule(
    "cors-wildcard",
    D,
    "CORS allows every origin (*)",
    Severity.INFO,
    942,
    "A05",
    "Responses carry `Access-Control-Allow-Origin: *`. Browsers never send cookies with a "
    "wildcard, so this is safe for public data but should not be used for private APIs that "
    "rely on other credentials such as tokens in local storage.",
    "Restrict Access-Control-Allow-Origin to the origins that need it.",
    (PORTSWIGGER,),
)

API_HINTS = ("/api", "/rest", "/graphql", ".json", "/v1/", "/v2/")


class CorsDetector(Detector):
    id = "cors"
    name = "CORS policy"
    kind = "active"
    rules = (REFLECTED_CREDENTIALS, NULL_ORIGIN, REFLECTED, WILDCARD)

    async def _probe(self, ctx: ScanContext, url: str, origin: str) -> Response | None:
        try:
            return await ctx.client.request("GET", url, headers={"Origin": origin})
        except RequestFailed:
            return None

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        origins = sorted(
            {f"{urlsplit(p.url).scheme}://{urlsplit(p.url).netloc}" for p in ctx.crawl.pages}
        )
        targets = [o + "/" for o in origins]
        api = [
            t.full_url
            for t in ctx.crawl.templates.values()
            if t.method == "GET" and any(h in t.url for h in API_HINTS)
        ]
        api += [
            p.url
            for p in ctx.crawl.pages
            if "json" in p.content_type or any(h in p.url for h in API_HINTS)
        ]
        api_targets = sorted(set(api))
        ctx.truncated("CORS API targets", len(api_targets), ctx.limits.cors_targets, "cors_targets")
        targets += api_targets[: ctx.limits.cors_targets]
        findings: list[Finding] = []
        wildcard_seen: set[str] = set()
        for url in targets:
            evil = f"https://{random_token()}.webprobe-evil.example"
            response = await self._probe(ctx, url, evil)
            if response is None:
                continue
            acao = response.headers.get("access-control-allow-origin", "")
            creds = response.headers.get("access-control-allow-credentials", "").lower() == "true"
            parts = urlsplit(url)
            origin_root = f"{parts.scheme}://{parts.netloc}/"
            if acao == evil:
                second = f"https://{random_token()}.webprobe-evil.example"
                again = await self._probe(ctx, url, second)
                confirmed = (
                    again is not None and again.headers.get("access-control-allow-origin") == second
                )
                rule = REFLECTED_CREDENTIALS if creds else REFLECTED
                findings.append(
                    rule.finding(
                        url=url,
                        confidence=Confidence.FIRM if confirmed else Confidence.TENTATIVE,
                        evidence=f"Origin: {evil}\nAccess-Control-Allow-Origin: {acao}\n"
                        f"Access-Control-Allow-Credentials: {str(creds).lower()}",
                        exchange=response.exchange(),
                        reproduce=shell_join(["curl", "-i", "-H", f"Origin: {evil}", url]),
                    )
                )
                continue
            if acao == "*" and origin_root not in wildcard_seen:
                wildcard_seen.add(origin_root)
                findings.append(
                    WILDCARD.finding(
                        url=origin_root,
                        evidence=f"Access-Control-Allow-Origin: * (seen on {url})",
                        exchange=response.exchange(),
                    )
                )
            null = await self._probe(ctx, url, "null")
            if (
                null is not None
                and null.headers.get("access-control-allow-origin") == "null"
                and null.headers.get("access-control-allow-credentials", "").lower() == "true"
            ):
                findings.append(
                    NULL_ORIGIN.finding(
                        url=url,
                        evidence="Origin: null\nAccess-Control-Allow-Origin: null\n"
                        "Access-Control-Allow-Credentials: true",
                        exchange=null.exchange(),
                        reproduce=shell_join(["curl", "-i", "-H", "Origin: null", url]),
                    )
                )
        return findings
