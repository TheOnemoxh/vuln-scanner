"""Mask secrets before they reach a report, the scan history or a CI artifact.

Reports are shared, attached to tickets and uploaded as CI artifacts, so session cookies,
bearer tokens, passwords and JWTs seen during a scan are replaced with ``<redacted>``.
Payloads and the rest of the evidence are kept. Turn it off with ``--no-redact``.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from contextvars import ContextVar
from urllib.parse import parse_qsl, urlencode

MASK = "<redacted>"

redaction_enabled: ContextVar[bool] = ContextVar("redaction_enabled", default=True)

SECRET_NAME = re.compile(
    r"pass(word|wd)?|pwd|secret|token|api[-_]?key|apikey|session|sess(id)?|jwt|"
    r"credential|private[-_]?key|otp|sid$",
    re.IGNORECASE,
)
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "x-api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
}
JWT = re.compile(r"\beyJ[\w-]{5,}\.[\w-]{5,}\.[\w-]{5,}")
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[\w\-.~+/=]{8,}")
COOKIE_LINE = re.compile(r"(?im)^((?:set-)?cookie:\s*[^=;\s]+=)[^;\r\n]*")
JSON_SECRET = re.compile(
    r'("(?:[^"\\]|\\.)*(?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|session)(?:[^"\\]|\\.)*"'
    r'\s*:\s*)"(?:[^"\\]|\\.)*"',
    re.IGNORECASE,
)


def enabled() -> bool:
    return redaction_enabled.get()


def redact_set_cookie(value: str) -> str:
    """``session=abc123; HttpOnly`` -> ``session=<redacted>; HttpOnly``."""
    if not enabled():
        return value
    name, sep, rest = value.partition("=")
    if not sep:
        return value
    _, semi, attributes = rest.partition(";")
    return f"{name}={MASK}{semi}{attributes}"


def redact_headers(headers: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    if not enabled():
        return list(headers)
    out: list[tuple[str, str]] = []
    for name, value in headers:
        lower = name.lower()
        if lower == "set-cookie":
            out.append((name, redact_set_cookie(value)))
        elif lower in SENSITIVE_HEADERS:
            out.append((name, MASK))
        else:
            out.append((name, redact_text(value)))
    return out


def redact_text(text: str) -> str:
    if not enabled() or not text:
        return text
    text = JWT.sub(MASK, text)
    text = COOKIE_LINE.sub(lambda m: f"{m.group(1)}{MASK}", text)
    text = BEARER.sub(lambda m: f"{m.group(1)} {MASK}", text)
    return JSON_SECRET.sub(lambda m: f'{m.group(1)}"{MASK}"', text)


def redact_body(body: str) -> str:
    """Request bodies: mask secret-looking JSON fields and form fields."""
    if not enabled() or not body:
        return body
    stripped = body.lstrip()
    if stripped.startswith(("{", "[")):
        return redact_text(body)
    if "=" in body and "\n" not in body:
        pairs = parse_qsl(body, keep_blank_values=True)
        if pairs:
            return urlencode(
                [(k, MASK if SECRET_NAME.search(k) else v) for k, v in pairs], safe="<>"
            )
    return redact_text(body)
