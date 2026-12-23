from __future__ import annotations

import html
import re
import sqlite3
import time
import weakref
from urllib.parse import parse_qs

import httpx
import pytest

from tests.conftest import make_ctx
from webprobe.detectors.dom_xss import payloads as dom_payloads
from webprobe.detectors.dom_xss import sources
from webprobe.detectors.redirect import OpenRedirectDetector
from webprobe.detectors.sqli import SqliDetector, match_db_error
from webprobe.detectors.xss import (
    ReflectedXssDetector,
    Reflection,
    executes,
    payloads_for,
    reflection_contexts,
)
from webprobe.models import Confidence, ParamLocation, RequestTemplate

T = "wptoken123"


@pytest.mark.parametrize(
    ("body", "context", "attribute"),
    [
        (f"<p>Hello {T}</p>", "html", None),
        (f'<input value="{T}">', "attr-dq", "value"),
        (f"<input value='{T}'>", "attr-sq", "value"),
        (f"<input value={T}>", "attr-unquoted", "value"),
        (f'<a class="x" href="{T}">', "url", "href"),
        (f'<a href="/p?{T}">', "attr-dq", "href"),
        (f"<script>var a = '{T}';</script>", "script-sq", None),
        (f'<script>var a = "x\\"{T}";</script>', "script-dq", None),
        (f"<script>var a = `{T}`;</script>", "script-tpl", None),
        (f"<script>var a = {T};</script>", "script", None),
        (f"<!-- {T} -->", "comment", None),
        (f"<textarea>{T}</textarea>", "rcdata:textarea", None),
        (f"<title>{T}</title>", "rcdata:title", None),
    ],
)
def test_reflection_contexts(body: str, context: str, attribute: str | None) -> None:
    assert reflection_contexts(body, T) == [Reflection(context, attribute)]


def test_every_context_has_payloads() -> None:
    for context in ("html", "rcdata:textarea", "attr-dq", "attr-sq", "attr-unquoted", "url",
                    "script-dq", "script-sq", "script-tpl", "script", "comment", "other"):  # fmt: skip
        assert all("alert(7)" in p for p in payloads_for(Reflection(context), 7))


@pytest.mark.parametrize(
    ("body", "payload", "runs"),
    [
        ("<p><img src=x onerror=alert(5)></p>", "<img src=x onerror=alert(5)>", True),
        ("<script>var u = 'a';alert(5);//';</script>", "';alert(5);//", True),
        ('<script>var u = "a\\";alert(5);//";</script>', '";alert(5);//', False),
        ("<p>&lt;img src=x onerror=alert(5)&gt;</p>", "<img src=x onerror=alert(5)>", False),
        ('<a href="javascript:alert(5)">x</a>', "javascript:alert(5)", True),
        (
            '<input value="x" autofocus onfocus=alert(5) x="">',
            '" autofocus onfocus=alert(5) x="',
            True,
        ),
    ],
)
def test_executes(body: str, payload: str, runs: bool) -> None:
    assert executes(body, 5, payload) is runs


def _xss_app(request: httpx.Request) -> httpx.Response:
    q = parse_qs(request.url.query.decode()).get("q", [""])[0]
    headers = {"content-type": "text/html"}
    if request.url.path == "/raw":
        return httpx.Response(200, headers=headers, text=f"<p>{q}</p>")
    if request.url.path == "/escaped":
        return httpx.Response(200, headers=headers, text=f"<p>{html.escape(q)}</p>")
    if request.url.path == "/json":
        return httpx.Response(200, json={"q": q})
    if request.url.path == "/attr":
        return httpx.Response(200, headers=headers, text=f'<input value="{q}">')
    return httpx.Response(404)


@pytest.mark.parametrize(
    ("path", "found"), [("/raw", True), ("/escaped", False), ("/json", False), ("/attr", True)]
)
async def test_reflected_xss(path: str, found: bool) -> None:
    ctx = make_ctx(transport=httpx.MockTransport(_xss_app))
    template = RequestTemplate.from_url(f"http://localhost{path}?q=tea")
    findings = list(await ReflectedXssDetector().scan_endpoint(template, ctx))
    assert bool(findings) is found
    if found:
        finding = findings[0]
        assert finding.parameter == "q" and finding.location is ParamLocation.QUERY
        assert finding.confidence is Confidence.TENTATIVE  # no browser to confirm
        assert finding.payload and finding.payload.startswith("tea")
        assert finding.reproduce and finding.reproduce.startswith("curl")


class _FakeBrowser:
    def __init__(self, result: bool) -> None:
        self.result = result
        self.calls = 0

    async def triggers_alert(self, template: RequestTemplate, marker: str) -> bool:
        self.calls += 1
        return self.result


@pytest.mark.parametrize("executes_in_browser", [True, False])
async def test_reflected_xss_browser_confirmation(executes_in_browser: bool) -> None:
    ctx = make_ctx(transport=httpx.MockTransport(_xss_app))
    ctx.browser = _FakeBrowser(executes_in_browser)  # type: ignore[assignment]
    template = RequestTemplate.from_url("http://localhost/raw?q=tea")
    [finding] = await ReflectedXssDetector().scan_endpoint(template, ctx)
    assert finding.confidence is (Confidence.FIRM if executes_in_browser else Confidence.TENTATIVE)
    assert ("Chromium executed it" in finding.evidence) is executes_in_browser


# ----------------------------------------------------------------------------- SQL injection


@pytest.mark.parametrize(
    ("text", "database"),
    [
        ('{"error": "SQLITE_ERROR: unrecognized token"}', "SQLite"),
        ('ERROR: syntax error at or near "\'"', "PostgreSQL"),
        ("You have an error in your SQL syntax; check the manual", "MySQL"),
        ("Unclosed quotation mark after the character string ''.", "Microsoft SQL Server"),
        ("ORA-01756: quoted string not properly terminated", "Oracle"),
        (
            "at Database.<anonymous> (/app/node_modules/sequelize/lib/dialects/sqlite/query.js:185:27)",
            "Generic",
        ),
    ],
)
def test_db_error_signatures(text: str, database: str) -> None:
    hit = match_db_error(text)
    assert hit is not None and hit[0] == database


def test_no_db_error_in_ordinary_text() -> None:
    assert match_db_error("<p>No results for O'Brien</p>") is None


def _sql_app(sleep: bool = False):
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.create_function("SLEEP", 1, lambda s: time.sleep(float(s)) or 0)
    db.executescript(
        "CREATE TABLE p (id INTEGER, name TEXT, hidden INTEGER);"
        "INSERT INTO p VALUES (1, 'Lemon tea', 0), (2, 'Coffee', 0), (3, 'Secret', 1);"
    )
    filler = "<p>Free shipping on orders over 20 dollars. Rated 4.5 by 120 customers.</p>"

    def handler(request: httpx.Request) -> httpx.Response:
        params = {
            k: v[0] for k, v in parse_qs(request.url.query.decode(), keep_blank_values=True).items()
        }
        path = request.url.path
        try:
            if path == "/error":
                rows = db.execute(f"SELECT name FROM p WHERE name = '{params['name']}'").fetchall()
            elif path == "/blind":
                try:
                    rows = db.execute(
                        f"SELECT name FROM p WHERE id = {params['id']} AND hidden = 0"
                    ).fetchall()
                except sqlite3.Error:
                    rows = []
            elif path == "/time":
                try:
                    db.execute(f"SELECT name FROM p WHERE name = '{params['name']}'").fetchall()
                except sqlite3.Error:
                    pass
                rows = []
            elif path == "/safe":
                rows = db.execute("SELECT name FROM p WHERE name = ?", (params["name"],)).fetchall()
            else:
                return httpx.Response(404)
        except sqlite3.Error as exc:
            return httpx.Response(500, text=f"sqlite3.OperationalError: {exc}")
        names = "".join(f"<li>{r[0]}</li>" for r in rows) or "<li>Not found</li>"
        return httpx.Response(
            200, headers={"content-type": "text/html"}, text=f"<ul>{names}</ul>{filler}"
        )

    weakref.finalize(handler, db.close)  # close the in-memory database with the app
    return handler


async def _sqli(url: str, **options: object):
    ctx = make_ctx(transport=httpx.MockTransport(_sql_app()), **options)
    return list(await SqliDetector().scan_endpoint(RequestTemplate.from_url(url), ctx))


async def test_sqli_error_based() -> None:
    [finding] = await _sqli("http://localhost/error?name=Coffee", time_based=False)
    assert finding.rule_id == "sqli-error" and finding.parameter == "name"
    assert "SQLite" in finding.evidence


async def test_sqli_boolean_based() -> None:
    [finding] = await _sqli("http://localhost/blind?id=1", time_based=False)
    assert finding.rule_id == "sqli-boolean"
    assert "AND 7=7" in (finding.payload or "")


async def test_sqli_safe_endpoint_is_clean() -> None:
    assert await _sqli("http://localhost/safe?name=Coffee", time_based=False) == []


async def test_sqli_time_based() -> None:
    # A short delay keeps the test fast; the detector scales every threshold with it.
    [finding] = await _sqli("http://localhost/time?name=Coffee", time_based=True, time_delay=0.3)
    assert finding.rule_id == "sqli-time"
    assert re.search(r"sleep\(0\.3\) took 0\.[3-9]", finding.evidence)
    assert "SLEEP(0.3)" in (finding.payload or "")


async def test_time_based_skipped_when_disabled() -> None:
    assert await _sqli("http://localhost/time?name=Coffee", time_based=False) == []


# ----------------------------------------------------------------------------- open redirect


def _redirect_app(request: httpx.Request) -> httpx.Response:
    params = parse_qs(request.url.query.decode())
    target = params.get("next", params.get("to", ["/"]))[0]
    if request.url.path == "/go":
        return httpx.Response(302, headers={"location": target})
    if request.url.path == "/allowlist":
        ok = "https://github.com/acme" in target
        return httpx.Response(302, headers={"location": target if ok else "/"})
    if request.url.path == "/refresh":
        return httpx.Response(200, headers={"refresh": f"0; url={target}"})
    if request.url.path == "/safe":
        return httpx.Response(
            302,
            headers={
                "location": target
                if target.startswith("/") and not target.startswith("//")
                else "/"
            },
        )
    return httpx.Response(404)


@pytest.mark.parametrize(
    ("url", "found"),
    [
        ("http://localhost/go?next=/home", True),
        ("http://localhost/allowlist?to=https://github.com/acme", True),
        ("http://localhost/refresh?next=/x", True),
        ("http://localhost/safe?next=/home", False),
        ("http://localhost/go?page=2", False),  # not a redirect-looking parameter
    ],
)
async def test_open_redirect(url: str, found: bool) -> None:
    ctx = make_ctx(transport=httpx.MockTransport(_redirect_app))
    findings = list(await OpenRedirectDetector().scan_endpoint(RequestTemplate.from_url(url), ctx))
    assert bool(findings) is found


# ----------------------------------------------------------------------------- DOM XSS sources


def test_dom_sources() -> None:
    found = sources("http://l/page?x=1#/search?q=apple&lang=en")
    assert ("x", ParamLocation.QUERY, "http://l/page?x={}#/search?q=apple&lang=en") in found
    assert ("q", ParamLocation.HASH, "http://l/page?x=1#/search?q={}&lang=en") in found
    assert ("#", ParamLocation.HASH, "http://l/plain#{}") in sources("http://l/plain")
    assert all("alert(9)" in p for p in dom_payloads(9))
