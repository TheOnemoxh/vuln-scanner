"""Open redirects: parameters that send the browser to any external site."""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urljoin, urlsplit

import httpx

from webprobe.detectors.base import Detector, ScanContext, random_token
from webprobe.models import Finding, InjectionPoint, ParamLocation, RequestTemplate, Severity
from webprobe.rules import Rule
from webprobe.scope import OutOfScopeError

D = "open-redirect"

OPEN_REDIRECT = Rule(
    "open-redirect",
    D,
    "Open redirect",
    Severity.MEDIUM,
    601,
    "A01",
    "A parameter controls where the site redirects the browser, and external destinations "
    "are accepted. Attackers use this to make phishing links that start on a trusted domain, "
    "and to steal OAuth tokens that are sent to redirect targets.",
    "Only redirect to relative paths or to an allowlist of exact destinations. Compare the "
    "parsed host, never use substring checks such as `url.includes(allowed)`.",
    (
        "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    ),
)

NAME_HINT = re.compile(
    r"^(redirect|redir|url|uri|next|to|target|dest|destination|return|returnurl|return_to|"
    r"returnto|continue|goto|go|r|u|link|forward|callback|out|view|path)$",
    re.IGNORECASE,
)
REFRESH_URL = re.compile(r"url\s*=\s*['\"]?([^'\";>\s]+)", re.IGNORECASE)


def candidate(point: InjectionPoint, value: str) -> bool:
    if point.location not in (ParamLocation.QUERY, ParamLocation.FORM):
        return False
    return bool(NAME_HINT.match(point.name)) or value.startswith(("http://", "https://", "//", "/"))


class OpenRedirectDetector(Detector):
    id = "open-redirect"
    name = "Open redirect"
    kind = "active"
    rules = (OPEN_REDIRECT,)

    async def scan_endpoint(self, template: RequestTemplate, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        for point in template.injection_points():
            original = template.value_of(point)
            if not candidate(point, original):
                continue
            host = f"{random_token()}.webprobe-canary.example"
            payloads = [f"https://{host}/", f"//{host}/", f"https:/\\{host}/"]
            if original.startswith(("http://", "https://")):
                # Defeats "does the URL contain an allowed site?" checks.
                payloads.append(f"https://{host}/?u={original}")
            for payload in payloads:
                attack = template.with_value(point, payload)
                try:
                    response = await ctx.client.send(attack)
                except (httpx.HTTPError, OutOfScopeError):
                    break
                destination = response.headers.get("location")
                if destination is None and (refresh := response.headers.get("refresh")):
                    match = REFRESH_URL.search(refresh)
                    destination = match.group(1) if match else None
                if not destination:
                    continue
                target = urlsplit(urljoin(template.url, destination.replace("\\", "/")))
                if (target.hostname or "").lower() == host:
                    findings.append(
                        OPEN_REDIRECT.finding(
                            url=template.url,
                            method=template.method,
                            parameter=point.name,
                            location=point.location,
                            payload=payload,
                            evidence=f"Status {response.status}, redirect to {destination}",
                            exchange=response.exchange(),
                            reproduce=attack.to_curl(),
                        )
                    )
                    break
        return findings
