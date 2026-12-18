from __future__ import annotations

import httpx
import pytest
import respx

from tests.conftest import make_ctx
from webprobe.crawler.html import CrawlResult
from webprobe.detectors.cookies import CookiesDetector, parse_set_cookie
from webprobe.detectors.cors import CorsDetector
from webprobe.detectors.disclosure import DisclosureDetector, find_stack_trace
from webprobe.detectors.exposure import ExposureDetector
from webprobe.detectors.headers import HeadersDetector, csp_weaknesses
from webprobe.models import Page, Severity

HTML = {"content-type": "text/html; charset=utf-8"}


def rules(findings) -> set[str]:
    return {f.rule_id for f in findings}


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("default-src 'self'; object-src 'none'", []),
        ("script-src 'self' 'unsafe-inline'; object-src 'none'", ["unsafe-inline"]),
        ("script-src 'nonce-abc' 'unsafe-inline'; object-src 'none'", []),
        (
            "script-src 'self' https: 'unsafe-eval'; object-src 'none'",
            ["unsafe-eval", "broad sources: https:"],
        ),
        ("img-src *", ["no script-src"]),
        ("script-src 'self'", ["object-src"]),
    ],
)
def test_csp_weaknesses(policy: str, expected: list[str]) -> None:
    problems = csp_weaknesses(policy)
    assert len(problems) == len(expected)
    for needle, problem in zip(expected, problems, strict=True):
        assert needle in problem


@respx.mock
async def test_headers_missing_everything_on_https() -> None:
    respx.get("https://localhost/").mock(
        return_value=httpx.Response(200, headers=HTML, text="<p>x</p>")
    )
    findings = await HeadersDetector().scan_origin("https://localhost", make_ctx())
    assert rules(findings) == {
        "missing-csp", "missing-hsts", "missing-x-content-type-options",
        "missing-clickjacking-protection", "missing-referrer-policy", "missing-permissions-policy",
    }  # fmt: skip


@respx.mock
async def test_headers_hardened_site_is_clean() -> None:
    headers = HTML | {
        "content-security-policy": "default-src 'self'; object-src 'none'; frame-ancestors 'none'",
        "strict-transport-security": "max-age=63072000; includeSubDomains",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
    }
    respx.get("https://localhost/").mock(
        return_value=httpx.Response(200, headers=headers, text="ok")
    )
    assert await HeadersDetector().scan_origin("https://localhost", make_ctx()) == []


@respx.mock
async def test_headers_weak_values() -> None:
    headers = HTML | {
        "content-security-policy": "script-src 'self' 'unsafe-eval'; object-src 'none'",
        "strict-transport-security": "max-age=600",
        "x-frame-options": "DENY",
    }
    respx.get("https://localhost/").mock(
        return_value=httpx.Response(200, headers=headers, text="ok")
    )
    findings = await HeadersDetector().scan_origin("https://localhost", make_ctx())
    weak = next(f for f in findings if f.rule_id == "weak-csp")
    assert weak.severity is Severity.LOW  # only unsafe-eval
    assert "weak-hsts" in rules(findings)
    assert "missing-clickjacking-protection" not in rules(findings)


@respx.mock
async def test_headers_ignores_non_html_root() -> None:
    respx.get("http://localhost/").mock(return_value=httpx.Response(200, json={"ok": True}))
    assert await HeadersDetector().scan_origin("http://localhost", make_ctx()) == []


def test_parse_set_cookie() -> None:
    name, attrs = parse_set_cookie("sid=abc; Path=/; HttpOnly; Secure; SameSite=Strict") or ("", {})
    assert name == "sid" and {"httponly", "secure", "samesite"} <= attrs.keys()
    assert parse_set_cookie("=;;;") is None


async def test_cookie_flags() -> None:
    page = Page(
        url="https://localhost/login",
        status=200,
        headers=[
            ("set-cookie", "session=abc; Path=/"),
            ("set-cookie", "theme=dark; Secure; HttpOnly; SameSite=Lax"),
            ("set-cookie", "lang=en; Path=/"),
            ("set-cookie", "token=; Max-Age=0"),
        ],
        body="",
    )
    findings = await CookiesDetector().scan_page(page, make_ctx())
    pairs = {(f.rule_id, f.parameter) for f in findings}
    assert pairs == {
        ("cookie-missing-httponly", "session"),
        ("cookie-missing-secure", "session"),
        ("cookie-missing-samesite", "session"),
        ("cookie-missing-secure", "lang"),
    }
    severity = {f.parameter: f.severity for f in findings if f.rule_id == "cookie-missing-secure"}
    assert severity == {"session": Severity.MEDIUM, "lang": Severity.LOW}


@pytest.mark.parametrize(
    "body",
    [
        'Traceback (most recent call last):\n  File "app.py", line 1',
        "Error: boom\n    at Object.<anonymous> (/srv/app/index.js:10:5)",
        "<li> &nbsp; at Database.&lt;anonymous&gt; (/juice-shop/node_modules/x/query.js:185:27)</li>",
        "java.lang.NullPointerException\n\tat com.acme.Foo.bar(Foo.java:42)",
    ],
)
def test_stack_trace_patterns(body: str) -> None:
    assert find_stack_trace(body)


def test_no_stack_trace_in_normal_text() -> None:
    assert find_stack_trace("<p>We are at home (or at work).</p>") is None


async def test_disclosure_on_pages() -> None:
    detector = DisclosureDetector()
    page = Page(
        url="http://localhost/files/",
        status=200,
        headers=[("server", "nginx/1.18.0"), ("x-powered-by", "Express")],
        body="<html><title>Index of /files/</title></html>",
        content_type="text/html",
    )
    findings = await detector.scan_page(page, make_ctx())
    assert {(f.rule_id, f.parameter) for f in findings} == {
        ("version-disclosure", "server"),
        ("directory-listing", None),
    }


@respx.mock
async def test_disclosure_observes_error_responses_once_per_trace() -> None:
    trace = 'Traceback (most recent call last):\n  File "x.py"'
    respx.get(url__regex=r"http://localhost/err.*").mock(
        return_value=httpx.Response(500, text=trace)
    )
    detector = DisclosureDetector()
    ctx = make_ctx()
    ctx.client.observers.append(detector.observe)
    for path in ("/err1", "/err2?x=1"):
        await ctx.client.request("GET", "http://localhost" + path)
    findings = list(await detector.scan_site(ctx))
    assert len(findings) == 1 and findings[0].rule_id == "stack-trace-disclosure"


@respx.mock
async def test_exposure_validates_content_and_ignores_soft_404() -> None:
    soft = "<html><body>Page not found</body></html>"
    respx.get("http://localhost/.git/HEAD").mock(
        return_value=httpx.Response(200, text="ref: refs/heads/main\n")
    )
    respx.get("http://localhost/.env").mock(
        return_value=httpx.Response(200, text="A_KEY=1\nB_SECRET=2\n")
    )
    respx.get("http://localhost/metrics").mock(
        return_value=httpx.Response(200, text="# HELP x y\n# TYPE x counter\n")
    )
    respx.get("http://localhost/openapi.json").mock(
        return_value=httpx.Response(200, json={"openapi": "3.1.0"})
    )
    respx.get("http://localhost/ftp/").mock(
        return_value=httpx.Response(200, headers=HTML, text="<title>listing directory /ftp</title>")
    )
    # Registered last: every other path answers 200 with the same page, like an SPA.
    respx.route(url__startswith="http://localhost/").mock(
        return_value=httpx.Response(200, headers=HTML, text=soft)
    )
    findings = await ExposureDetector().scan_origin("http://localhost", make_ctx())
    assert {(f.rule_id, f.url.removeprefix("http://localhost")) for f in findings} == {
        ("exposed-vcs-metadata", "/.git/HEAD"),
        ("exposed-secrets-file", "/.env"),
        ("exposed-diagnostics", "/metrics"),
        ("exposed-api-docs", "/openapi.json"),
        ("directory-listing", "/ftp/"),
    }


@respx.mock
async def test_source_maps() -> None:
    js = {"content-type": "application/javascript"}
    respx.get("http://localhost/a.js").mock(
        return_value=httpx.Response(200, headers=js, text="x\n//# sourceMappingURL=maps/a.map")
    )
    respx.get("http://localhost/maps/a.map").mock(
        return_value=httpx.Response(
            200, json={"version": 3, "sources": ["src/a.ts"], "mappings": "A"}
        )
    )
    respx.get("http://localhost/b.js").mock(return_value=httpx.Response(200, headers=js, text="y"))
    respx.get("http://localhost/b.js.map").mock(return_value=httpx.Response(404))
    crawl = CrawlResult(scripts={"http://localhost/a.js", "http://localhost/b.js"})
    findings = await ExposureDetector().scan_site(make_ctx(crawl=crawl))
    assert [f.url for f in findings] == ["http://localhost/maps/a.map"]
    assert "src/a.ts" in findings[0].evidence


def _cors_handler(request: httpx.Request) -> httpx.Response:
    origin = request.headers.get("origin", "")
    if request.url.path == "/api/me":
        return httpx.Response(
            200,
            headers={
                "access-control-allow-origin": origin,
                "access-control-allow-credentials": "true",
            },
        )
    if request.url.path == "/api/null":
        allowed = "null" if origin == "null" else "https://app.local"
        return httpx.Response(
            200,
            headers={
                "access-control-allow-origin": allowed,
                "access-control-allow-credentials": "true",
            },
        )
    if request.url.path == "/api/open":
        return httpx.Response(200, headers={"access-control-allow-origin": origin})
    return httpx.Response(200, headers={"access-control-allow-origin": "*"})


async def test_cors_variants() -> None:
    crawl = CrawlResult()
    crawl.pages = [
        Page(
            url=f"http://localhost{p}",
            status=200,
            headers=[],
            body="",
            content_type="application/json",
        )
        for p in ("/", "/api/me", "/api/null", "/api/open")
    ]
    ctx = make_ctx(transport=httpx.MockTransport(_cors_handler), crawl=crawl)
    findings = await CorsDetector().scan_site(ctx)
    found = {(f.rule_id, f.url.removeprefix("http://localhost")) for f in findings}
    assert found == {
        ("cors-wildcard", "/"),
        ("cors-reflected-origin-credentials", "/api/me"),
        ("cors-null-origin", "/api/null"),
        ("cors-reflected-origin", "/api/open"),
    }
