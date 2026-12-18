from __future__ import annotations

import httpx
import respx
from selectolax.lexbor import LexborHTMLParser

from tests.conftest import make_scope
from webprobe.crawler.html import CrawlResult, HtmlCrawler, extract_links, guess_value, parse_form
from webprobe.http import ScanClient
from webprobe.models import (
    Finding,
    InjectionPoint,
    PackageRef,
    ParamLocation,
    RequestTemplate,
    ScanResult,
    Severity,
    normalize_url,
)


def test_template_from_url_and_injection() -> None:
    t = RequestTemplate.from_url("http://localhost:3000/search?q=tea&page=2#frag")
    assert t.url == "http://localhost:3000/search"
    assert t.query == {"q": "tea", "page": "2"}
    point = InjectionPoint(name="q", location=ParamLocation.QUERY)
    assert t.with_value(point, "x'").full_url == "http://localhost:3000/search?q=x%27&page=2"
    assert t.value_of(point) == "tea"


def test_json_and_form_injection_points() -> None:
    t = RequestTemplate(
        method="POST", url="http://l/api", json_body={"email": "a", "n": 1, "flag": True, "obj": {}}
    )
    assert [p.name for p in t.injection_points()] == ["email", "n"]
    point = InjectionPoint(name="email", location=ParamLocation.JSON)
    assert t.with_value(point, "x").json_body == {"email": "x", "n": 1, "flag": True, "obj": {}}
    assert "Content-Type: application/json" in t.to_curl()
    form = RequestTemplate(method="POST", url="http://l/f", form={"a": "it's"})
    assert "--data 'a=it%27s'" in form.to_curl()


def test_template_key_ignores_values() -> None:
    a = RequestTemplate.from_url("http://l/p?id=1")
    b = RequestTemplate.from_url("http://l/p?id=2")
    assert a.key() == b.key()


def test_normalize_url() -> None:
    assert normalize_url("HTTP://LocalHost:80/a/?b=1&a=2") == "http://localhost/a?a&b"
    assert normalize_url("http://h:3000/#/search?q=1") == "http://h:3000/#/search"


def test_fingerprint_is_stable_and_distinguishes_parameters() -> None:
    base = {
        "rule_id": "r", "detector": "d", "title": "t", "severity": Severity.LOW,
        "description": "", "remediation": "",
    }  # fmt: skip
    a = Finding(url="http://h/p?x=1", parameter="x", **base)
    b = Finding(url="http://h/p?x=2", parameter="x", **base)
    c = Finding(url="http://h/p?x=1", parameter="y", **base)
    assert a.fingerprint == b.fingerprint != c.fingerprint
    pkg = Finding(
        url="lock", package=PackageRef(ecosystem="npm", name="a", version="1", source="x"), **base
    )
    assert len(pkg.fingerprint) == 16


def test_scan_result_counts() -> None:
    result = ScanResult(scanner_version="0", target="t")
    assert result.counts()[Severity.HIGH] == 0
    assert Severity.from_cvss(9.8) is Severity.CRITICAL
    assert Severity.from_cvss(0) is Severity.INFO
    assert Severity.from_cvss(5.0) is Severity.MEDIUM


def test_parse_form_defaults() -> None:
    tree = LexborHTMLParser(
        "<form method=post action=/login>"
        "<input name=email type=email><input name=password type=password>"
        "<input name=csrf type=hidden value=abc><input type=submit name=go>"
        "<select name=c><option value=x>X</option></select><textarea name=t>hi</textarea></form>"
        "<form action=/s><input name=q></form><form method=delete action=/x><input name=a></form>"
    )
    forms = tree.css("form")
    login = parse_form(forms[0], "http://l/")
    assert login is not None and login.method == "POST"
    assert login.form == {
        "email": "webprobe@example.com",
        "password": "Webprobe-Test-1",
        "csrf": "abc",
        "c": "x",
        "t": "hi",
    }
    search = parse_form(forms[1], "http://l/page")
    assert search is not None and search.query == {"q": "test"}
    assert parse_form(forms[2], "http://l/") is None
    assert guess_value("userId", "text", None) == "1"
    assert guess_value("contact_mail", "text", None) == "webprobe@example.com"


def test_extract_links_respects_base() -> None:
    tree = LexborHTMLParser(
        "<base href='/app/'><a href='x?y=1'>x</a><a href='javascript:void(0)'>no</a>"
        "<link rel=stylesheet href=/s.css><link rel=next href=/p2><script src='js/a.js#v'></script>"
    )
    links, scripts = extract_links(tree, "http://l/index")
    assert links == {"http://l/app/x?y=1", "http://l/p2"}
    assert scripts == {"http://l/app/js/a.js"}


@respx.mock
async def test_crawler_follows_links_forms_and_robots() -> None:
    respx.get("http://localhost/robots.txt").mock(
        return_value=httpx.Response(
            200,
            text="User-agent: *\nDisallow: /hidden\nDisallow: /*.pdf$\n",
            headers={"content-type": "text/plain"},
        )
    )
    html = {"content-type": "text/html"}
    respx.get("http://localhost/").mock(
        return_value=httpx.Response(
            200,
            headers=html,
            text="<a href='/a?id=1'>a</a><a href='https://example.com/'>out</a><a href='/logout'>bye</a><a href='/img.png'>i</a><a href='/#/route'>r</a><script src='/app.js'></script>",
        )
    )
    respx.get("http://localhost/a").mock(
        return_value=httpx.Response(
            200,
            headers=html,
            text="<form method=post action=/save><input name=title></form><a href='/deep'>d</a>",
        )
    )
    respx.get("http://localhost/hidden").mock(
        return_value=httpx.Response(200, headers=html, text="secret")
    )
    respx.get("http://localhost/deep").mock(
        return_value=httpx.Response(200, headers=html, text="<a href='/deeper'>x</a>")
    )
    async with ScanClient(make_scope()) as client:
        result = await HtmlCrawler(client, max_depth=2, max_pages=50).crawl(["http://localhost/"])
    urls = {p.url for p in result.pages}
    assert urls == {
        "http://localhost/",
        "http://localhost/a?id=1",
        "http://localhost/hidden",
        "http://localhost/deep",
    }
    assert {t.key() for t in result.templates.values()} == {
        "GET http://localhost/a q=id b=",
        "POST http://localhost/save q= b=title",
    }
    assert result.scripts == {"http://localhost/app.js"}
    assert result.spa_routes == {"http://localhost/#/route"}


def test_crawl_result_merge() -> None:
    a, b = CrawlResult(), CrawlResult()
    b.add_template(RequestTemplate.from_url("http://l/x?q=1"))
    b.scripts.add("http://l/a.js")
    a.merge(b)
    assert len(a.templates) == 1 and a.scripts == {"http://l/a.js"}
