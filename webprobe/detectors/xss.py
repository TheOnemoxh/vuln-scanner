"""Reflected cross-site scripting with context-aware payloads and browser confirmation.

1. Send a harmless random token and find every place it is reflected in the HTML.
2. Work out the syntactic context of each reflection (text, attribute, script string...).
3. Send a payload built to break out of that context and check it comes back unencoded.
4. If a browser is available, load the request in Chromium and wait for the payload's
   ``alert()`` with a random number. Only an executed payload is reported as *firm*.
"""

from __future__ import annotations

import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass

from webprobe.detectors.base import Detector, RequestFailed, ScanContext, random_token
from webprobe.models import Confidence, Finding, InjectionPoint, RequestTemplate, Severity
from webprobe.rules import Rule

D = "xss-reflected"

REFLECTED_XSS = Rule(
    "xss-reflected",
    D,
    "Reflected cross-site scripting",
    Severity.HIGH,
    79,
    "A03",
    "User input is copied into the HTML response without the encoding its context needs, so "
    "an attacker can craft a link or form that runs JavaScript in a victim's browser, on this "
    "site's origin: steal session data, act as the user, or rewrite the page.",
    "Encode output for the exact context it lands in (HTML text, attribute, JavaScript, URL), "
    "ideally through a template engine that auto-escapes. Add a strict Content-Security-Policy "
    "as defence in depth.",
    (
        "https://owasp.org/www-community/attacks/xss/",
        "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    ),
)

URL_ATTRIBUTES = {"href", "src", "action", "formaction", "data", "xlink:href"}
RCDATA_TAGS = ("textarea", "title")
_ATTR_START = re.compile(r"""([\w:-]+)\s*=\s*(["']?)""")


@dataclass(frozen=True)
class Reflection:
    context: str  # html | rcdata:<tag> | attr-dq | attr-sq | attr-unquoted | url | script-dq | script-sq | script-tpl | script | comment
    attribute: str | None = None


def _script_string_state(code: str) -> str:
    """Return which kind of JavaScript string the end of ``code`` is inside, if any."""
    quote: str | None = None
    escaped = False
    for char in code:
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
        elif char in "\"'`":
            quote = char
    return {None: "script", '"': "script-dq", "'": "script-sq", "`": "script-tpl"}[quote]


def _tag_state(fragment: str) -> Reflection:
    """``fragment`` starts at ``<`` of an unfinished tag and ends where the token appears."""
    state = Reflection("attr-unquoted")
    position = 0
    while True:
        match = _ATTR_START.search(fragment, position)
        if not match:
            break
        name, quote = match.group(1).lower(), match.group(2)
        value_start = match.end()
        if quote:
            close = fragment.find(quote, value_start)
            if close == -1:
                context = "attr-dq" if quote == '"' else "attr-sq"
                if name in URL_ATTRIBUTES and value_start == len(fragment):
                    return Reflection("url", name)
                return Reflection(context, name)
            position = close + 1
        else:
            end = re.search(r"[\s>]", fragment[value_start:])
            if end is None:
                if name in URL_ATTRIBUTES and value_start == len(fragment):
                    return Reflection("url", name)
                return Reflection("attr-unquoted", name)
            position = value_start + end.start()
    return state


def reflection_contexts(body: str, token: str) -> list[Reflection]:
    found: list[Reflection] = []
    lowered = body.lower()
    start = 0
    while (index := body.find(token, start)) != -1:
        start = index + len(token)
        before = lowered[:index]
        script_open = before.rfind("<script")
        if script_open > before.rfind("</script"):
            tag_end = body.find(">", script_open)
            code = body[tag_end + 1 : index] if 0 <= tag_end < index else ""
            found.append(Reflection(_script_string_state(code)))
            continue
        if before.rfind("<!--") > before.rfind("-->"):
            found.append(Reflection("comment"))
            continue
        rcdata = next(
            (t for t in RCDATA_TAGS if before.rfind(f"<{t}") > before.rfind(f"</{t}")), None
        )
        if rcdata:
            found.append(Reflection(f"rcdata:{rcdata}"))
            continue
        lt, gt = before.rfind("<"), before.rfind(">")
        if lt > gt:
            found.append(_tag_state(body[lt:index]))
            continue
        found.append(Reflection("html"))
    return found


def executes(body: str, marker: int, payload: str) -> bool:
    """Whether ``alert(marker)`` sits where the browser would run it, not inside a string."""
    for reflection in reflection_contexts(body, f"alert({marker})"):
        if reflection.context == "script":
            return True
        attribute = reflection.attribute or ""
        if attribute.startswith("on") and reflection.context.startswith("attr"):
            return True
        # A javascript: URL only runs if it is the whole value, not "/page" + "javascript:...".
        if attribute in URL_ATTRIBUTES and payload.startswith("javascript:"):
            pattern = rf"""{re.escape(attribute)}\s*=\s*["']?\s*javascript:alert\({marker}\)"""
            if re.search(pattern, body, re.IGNORECASE):
                return True
    return False


# Break-out payloads per reflection context. {img}/{svg} are tags that call alert(marker).
PAYLOADS: dict[str, tuple[str, ...]] = {
    "html": ("{img}", "{svg}"),
    "attr-dq": ('">{img}', '" autofocus onfocus=alert({marker}) x="'),
    "attr-sq": ("'>{img}", "' autofocus onfocus=alert({marker}) x='"),
    "attr-unquoted": (">{img}", " autofocus onfocus=alert({marker}) "),
    "url": ("javascript:alert({marker})", '">{img}'),
    "script-dq": ('";alert({marker});//', "</script>{img}"),
    "script-sq": ("';alert({marker});//", "</script>{img}"),
    "script-tpl": ("${{alert({marker})}}", "</script>{img}"),
    "script": (";alert({marker});//", "</script>{img}"),
    "comment": ("-->{img}",),
}


def payloads_for(reflection: Reflection, marker: int) -> list[str]:
    img = f"<img src=x onerror=alert({marker})>"
    svg = f"<svg onload=alert({marker})>"
    context = reflection.context
    if context.startswith("rcdata:"):
        return [f"</{context.split(':', 1)[1]}>{img}"]
    templates = PAYLOADS.get(context, ("{img}",))
    return [t.format(img=img, svg=svg, marker=marker) for t in templates]


class ReflectedXssDetector(Detector):
    id = "xss-reflected"
    name = "Reflected XSS"
    kind = "active"
    rules = (REFLECTED_XSS,)

    async def scan_endpoint(self, template: RequestTemplate, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        for point in template.injection_points():
            finding = await self._test_point(template, point, ctx)
            if finding is not None:
                findings.append(finding)
        return findings

    async def _test_point(
        self, template: RequestTemplate, point: InjectionPoint, ctx: ScanContext
    ) -> Finding | None:
        original = template.value_of(point)
        token = random_token()
        try:
            probe = await ctx.client.send(template.with_value(point, original + token))
        except RequestFailed:
            return None
        if not probe.is_html or token not in probe.text:
            return None
        contexts = list(dict.fromkeys(reflection_contexts(probe.text, token)))
        for reflection in contexts:
            for payload_core in payloads_for(
                reflection, marker := secrets.randbelow(9 * 10**8) + 10**8
            ):
                # A javascript: URL must replace the value; elsewhere, append to keep it valid.
                replace = payload_core.startswith("javascript:")
                payload = payload_core if replace else original + payload_core
                attack = template.with_value(point, payload)
                try:
                    response = await ctx.client.send(attack)
                except RequestFailed:
                    return None
                if not response.is_html or payload_core not in response.text:
                    continue
                if not executes(response.text, marker, payload_core):
                    continue
                confidence = Confidence.TENTATIVE
                evidence = (
                    f"Payload reflected without encoding in {reflection.context} context"
                    + (f" (attribute `{reflection.attribute}`)" if reflection.attribute else "")
                    + "."
                )
                if replace:
                    evidence += (
                        " A javascript: URL runs only when the user follows it, so it is not "
                        "confirmed automatically."
                    )
                elif ctx.browser is not None:
                    executed = await ctx.browser.triggers_alert(attack, str(marker))
                    if executed:
                        confidence = Confidence.FIRM
                        evidence += f" Chromium executed it: alert({marker}) fired."
                    elif executed is None:
                        evidence += (
                            f" Chromium cannot replay a {template.method} request with this kind "
                            "of body, so it was not confirmed in a browser."
                        )
                    else:
                        evidence += " Chromium did not execute it (a filter or CSP may block it)."
                return REFLECTED_XSS.finding(
                    url=template.url,
                    method=template.method,
                    parameter=point.name,
                    location=point.location,
                    payload=payload,
                    confidence=confidence,
                    evidence=evidence,
                    exchange=response.exchange(payload_core),
                    reproduce=attack.to_curl(),
                )
        return None
