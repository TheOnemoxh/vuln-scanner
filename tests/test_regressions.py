"""Regression tests for the issues found in the December 2026 review (ids in each docstring)."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Iterable
from pathlib import Path

import httpx
import pytest
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from tests.conftest import make_scope
from webprobe import detectors
from webprobe.cli import app
from webprobe.crawler.html import HtmlCrawler, sitemap_urls
from webprobe.detectors.base import Detector, ScanContext, ScanOptions
from webprobe.detectors.cookies import check_set_cookie
from webprobe.detectors.csrf import CsrfDetector
from webprobe.detectors.xss import executes
from webprobe.engine import LoginFailedError, Scanner
from webprobe.har import HarRecorder
from webprobe.http import BudgetExceededError, MethodNotAllowedError, ScanClient
from webprobe.models import Finding, HttpExchange, Page, ScanResult
from webprobe.redact import MASK, redact_body, redact_headers, redact_text, redaction_enabled
from webprobe.report.markdown import render as render_md
from webprobe.sca.lockfiles import discover, read_package_lock
from webprobe.sca.versions import fixed_versions
from webprobe.scope import OutOfScopeError, Scope, ScopeGuard, is_local_host
from webprobe.store import History

runner = CliRunner()


def html(text: str, status: int = 200, **headers: str) -> httpx.Response:
    return httpx.Response(status, headers={"content-type": "text/html", **headers}, text=text)


# ------------------------------------------------------------------------- scope (SEC-01/06)


@pytest.mark.parametrize(
    "host",
    ["134744072", "0x7f000001", "017700000001", "127.1", "0x7f.1", "::ffff:8.8.8.8", "8.8.8.8"],
)
def test_numeric_and_mapped_hosts_are_not_local(host: str) -> None:
    """SEC-01: alternative spellings of public addresses must not pass as local."""
    assert not is_local_host(host, resolve=None)


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "10.1.2.3", "::ffff:127.0.0.1", "[::1]"])
def test_canonical_local_addresses(host: str) -> None:
    assert is_local_host(host, resolve=None)


def test_local_name_resolving_to_public_ip_is_refused() -> None:
    """SEC-01: a .local/.internal name that resolves to a public address is out of scope."""
    assert not is_local_host("app.internal", resolve=lambda _: ["93.184.216.34"])
    assert not is_local_host("box", resolve=lambda _: ["127.0.0.1", "8.8.8.8"])
    assert is_local_host("box.local", resolve=lambda _: ["192.168.1.20"])
    guard = ScopeGuard(make_scope(), resolve=lambda _: ["93.184.216.34"])
    with pytest.raises(OutOfScopeError):
        guard.check("http://staging.internal/")


@pytest.mark.parametrize(
    "field,value",
    [("concurrency", 0), ("rate_limit", 0), ("max_requests", 0), ("max_depth", -1)],
)
def test_scope_rejects_values_that_would_hang_or_crash(field: str, value: float) -> None:
    """SEC-06: concurrency 0 used to deadlock, rate 0 to divide by zero."""
    with pytest.raises(ValidationError):
        Scope.model_validate({field: value})


def test_scope_expands_environment_variables(tmp_path: Path) -> None:
    """SEC-05: credentials can come from CI secrets instead of the file."""
    path = tmp_path / "scope.yml"
    path.write_text("auth:\n  headers:\n    Authorization: Bearer ${API_TOKEN}\n")
    scope = Scope.load(path, environ={"API_TOKEN": "s3cret"})
    assert scope.auth.headers["Authorization"] == "Bearer s3cret"
    with pytest.raises(ValueError, match="API_TOKEN"):
        Scope.load(path, environ={})


def test_aggressive_mode_requires_explicit_permission() -> None:
    """SEC-03: methods that change data are opt-in."""
    with pytest.raises(ValidationError):
        Scope(mode="aggressive")
    scope = Scope(mode="aggressive", allow_state_changes=True)
    assert "DELETE" in scope.allowed_methods
    assert Scope(mode="safe").allowed_methods == {"GET", "HEAD", "OPTIONS"}


def test_exclude_urls_match_full_url() -> None:
    guard = ScopeGuard(make_scope(exclude_urls=[r"\?action=delete"]), resolve=None)
    assert guard.excluded("http://localhost/item?action=delete")
    assert not guard.excluded("http://localhost/item?action=view")


# ---------------------------------------------------------------------- HTTP client (SEC-02)


async def test_redirect_to_public_host_is_not_followed() -> None:
    """SEC-02: every redirect hop is checked against the scope before it is sent."""
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": "https://example.com/steal"})

    client = ScanClient(make_scope(), transport=httpx.MockTransport(handler))
    response = await client.request("GET", "http://localhost/go", follow_redirects=True)
    assert response.status == 302
    assert sent == ["http://localhost/go"]


async def test_redirect_loop_stops() -> None:
    """BUG-03: a redirect loop ends instead of spinning until the budget is gone."""
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        target = "/b" if request.url.path == "/a" else "/a"
        return httpx.Response(302, headers={"location": target})

    client = ScanClient(make_scope(), transport=httpx.MockTransport(handler))
    await client.request("GET", "http://localhost/a", follow_redirects=True)
    assert calls == 2


async def test_307_keeps_method_and_body() -> None:
    """BUG-11: 307/308 repeat the original request; 302/303 switch to GET."""
    seen: list[tuple[str, str, bytes]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.method, request.url.path, request.content))
        if request.url.path == "/old":
            return httpx.Response(307, headers={"location": "/new"})
        return httpx.Response(200)

    client = ScanClient(make_scope(), transport=httpx.MockTransport(handler))
    await client.request("POST", "http://localhost/old", data={"a": "1"}, follow_redirects=True)
    assert seen[1] == ("POST", "/new", b"a=1")


async def test_safe_mode_blocks_post() -> None:
    client = ScanClient(make_scope(mode="safe"), transport=httpx.MockTransport(lambda r: html("")))
    with pytest.raises(MethodNotAllowedError):
        await client.request("POST", "http://localhost/form", data={"a": "1"})
    # An explicitly configured request (the login) may still go through.
    await client.request("POST", "http://localhost/login", any_method=True)


async def test_budget_counts_every_attempt() -> None:
    client = ScanClient(
        make_scope(max_requests=2), transport=httpx.MockTransport(lambda r: html(""))
    )
    await client.request("GET", "http://localhost/1")
    await client.request("GET", "http://localhost/2")
    with pytest.raises(BudgetExceededError):
        await client.request("GET", "http://localhost/3")
    assert client.requests == 2


# --------------------------------------------------------------------------- engine (BUG-*)


async def test_relative_login_url_and_required_login() -> None:
    """BUG-01: the login URL is resolved against the target; FUN-07: auth.required aborts."""
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(f"{request.method} {request.url.path}")
        if request.url.path == "/app/api/login":
            return httpx.Response(200, json={"token": "t0k"})
        return html("<p>ok</p>")

    scope = make_scope(
        auth={"login": {"url": "api/login", "token_path": "token"}}, max_depth=0, mode="safe"
    )
    scanner = Scanner(
        scope, [], options=ScanOptions(browser=False), transport=httpx.MockTransport(handler)
    )
    result = await scanner.run("http://localhost/app/")
    assert "POST /app/api/login" in paths  # sent even in safe mode: it is configured
    assert not any("login" in w for w in result.warnings)

    failing = make_scope(
        auth={"login": {"url": "/nope", "token_path": "token"}, "required": True}, max_depth=0
    )
    scanner = Scanner(
        failing,
        [],
        options=ScanOptions(browser=False),
        transport=httpx.MockTransport(lambda r: httpx.Response(401)),
    )
    with pytest.raises(LoginFailedError):
        await scanner.run("http://localhost/")


class _Finds(Detector):
    id = "test-finds"
    name = "always finds"
    kind = "passive"
    rules = ()

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        from webprobe.detectors.headers import MISSING_CSP

        return [MISSING_CSP.finding(url=page.url)]


async def test_findings_survive_budget_exhaustion() -> None:
    """BUG-02: running out of budget keeps the findings already made and marks the scan."""

    def handler(request: httpx.Request) -> httpx.Response:
        links = "".join(f"<a href='/p{i}?id={i}'>x</a>" for i in range(20))
        return html(links)

    scanner = Scanner(
        make_scope(max_requests=15),
        [_Finds(), *detectors.select(["sqli"])],
        options=ScanOptions(browser=False, time_based=False),
        transport=httpx.MockTransport(handler),
    )
    result = await scanner.run("http://localhost/")
    assert any(f.rule_id == "missing-csp" for f in result.findings)
    assert result.stats.complete is False
    assert result.stats.detectors["headers"].findings >= 1  # counted by the rule's owner
    assert "test-finds" in result.stats.detectors


async def test_same_scanner_can_run_twice() -> None:
    """ARQ-02: detector state is reset between runs."""

    def handler(request: httpx.Request) -> httpx.Response:
        return html("<p>x</p>", **{"set-cookie": "session=abc; Path=/"})

    scanner = Scanner(
        make_scope(max_depth=0),
        detectors.select(["cookies"]),
        options=ScanOptions(browser=False),
        transport=httpx.MockTransport(handler),
    )
    first = await scanner.run("http://localhost/")
    second = await scanner.run("http://localhost/")
    assert len(first.findings) == len(second.findings) > 0


async def test_safe_mode_skips_post_forms() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return html("<form method=post action=/c><input name=q></form>")

    scanner = Scanner(
        make_scope(mode="safe", max_depth=0),
        detectors.select(["xss-reflected"]),
        options=ScanOptions(browser=False),
        transport=httpx.MockTransport(handler),
    )
    result = await scanner.run("http://localhost/")
    assert result.stats.skipped_endpoints == 1
    assert result.stats.mode == "safe"


async def test_crawler_reads_sitemaps_and_respects_concurrency() -> None:
    sitemap = (
        '<?xml version="1.0"?><urlset><url><loc>http://localhost/hidden?x=1</loc></url></urlset>'
    )

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="Sitemap: /sitemap.xml")
        if request.url.path == "/sitemap.xml":
            return httpx.Response(200, headers={"content-type": "application/xml"}, text=sitemap)
        return html("<a href='/a'>a</a><a href='/b'>b</a>")

    client = ScanClient(make_scope(), transport=httpx.MockTransport(handler))
    crawl = await HtmlCrawler(client, max_depth=3, max_pages=10, concurrency=3).crawl(
        ["http://localhost/"]
    )
    urls = {p.url for p in crawl.pages}
    assert "http://localhost/hidden?x=1" in urls
    assert any(t.url == "http://localhost/hidden" for t in crawl.templates.values())
    assert sitemap_urls("<html>no</html>") == []


# ------------------------------------------------------------------------ detectors (BUG-*)


def test_csrf_cookie_is_not_a_session_cookie() -> None:
    """BUG-07: XSRF-TOKEN must be readable by JavaScript, so no HttpOnly finding."""
    assert check_set_cookie("XSRF-TOKEN=abc; Path=/", "http://localhost/") == []
    rules = {f.rule_id for f in check_set_cookie("sessionid=abc; Path=/", "http://localhost/")}
    assert "cookie-missing-httponly" in rules


def test_javascript_payload_inside_a_path_does_not_execute() -> None:
    """BUG-06: href="/page?next=javascript:alert(1)" is not an XSS."""
    payload = "javascript:alert(7)"
    assert not executes(f'<a href="/page?next={payload}">x</a>', 7, payload)
    assert executes(f'<a href="{payload}">x</a>', 7, payload)


async def test_csrf_missing_token_rule() -> None:
    """FUN-02: POST forms without a token field are reported once per action."""
    detector = CsrfDetector()
    body = (
        "<form method=post action=/comment><textarea name=text></textarea></form>"
        "<form method=post action=/profile><input type=hidden name=csrf_token value=x></form>"
        "<form action=/search><input name=q></form>"
    )
    page = Page(
        url="http://localhost/", status=200, headers=[], body=body, content_type="text/html"
    )
    found = list(await detector.scan_page(page, None))  # type: ignore[arg-type]
    assert [f.url for f in found] == ["http://localhost/comment"]
    assert list(await detector.scan_page(page, None)) == []  # type: ignore[arg-type]


# ------------------------------------------------------------------------ redaction (SEC-05)


def test_redaction_masks_secrets() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"
    text = f'Authorization: Bearer abc.def.ghi\n{{"password": "hunter2", "token": "{jwt}"}}'
    masked = redact_text(text)
    assert "hunter2" not in masked and jwt not in masked and "abc.def.ghi" not in masked
    assert redact_body("user=bob&password=hunter2") == f"user=bob&password={MASK}"
    headers = dict(redact_headers([("Cookie", "sid=1"), ("Accept", "text/html")]))
    assert headers == {"Cookie": MASK, "Accept": "text/html"}


def test_findings_are_redacted_unless_disabled() -> None:
    def make() -> Finding:
        return Finding(
            rule_id="x",
            detector="x",
            title="t",
            severity="low",
            url="http://localhost/",
            description="d",
            remediation="r",
            evidence="Set-Cookie: session=abcdef123",
            exchange=HttpExchange(method="POST", url="http://localhost/", request_body="pwd=x1"),
        )

    finding = make()
    assert "abcdef123" not in finding.evidence
    assert finding.exchange is not None and "x1" not in (finding.exchange.request_body or "")
    token = redaction_enabled.set(False)
    try:
        assert "abcdef123" in make().evidence
    finally:
        redaction_enabled.reset(token)


async def test_har_export_is_valid_and_redacted(tmp_path: Path) -> None:
    """OBS-03: traffic can be saved as HAR 1.2, with secrets masked."""
    recorder = HarRecorder()
    client = ScanClient(
        make_scope(auth={"headers": {"Authorization": "Bearer topsecret"}}),
        transport=httpx.MockTransport(lambda r: html("<p>hi</p>")),
    )
    client.observers.append(recorder.observe)
    await client.request("POST", "http://localhost/login", data={"password": "hunter2"})
    path = recorder.save(tmp_path / "scan.har")
    har = json.loads(path.read_text())
    entry = har["log"]["entries"][0]
    assert har["log"]["version"] == "1.2"
    assert entry["request"]["method"] == "POST" and entry["response"]["status"] == 200
    assert "topsecret" not in path.read_text() and "hunter2" not in path.read_text()


# --------------------------------------------------------------------- reports (SEC-08/09)


def test_markdown_escapes_target_controlled_text() -> None:
    """SEC-09: links, images and HTML from the target are shown literally."""
    result = ScanResult(scanner_version="t", target="http://localhost/")
    result.findings = [
        Finding(
            rule_id="xss-reflected",
            detector="xss",
            title="[click](http://evil) ![x](http://evil/i.png)",
            severity="high",
            url="http://localhost/<img src=x>",
            description="d",
            remediation="r",
            parameter="`q`",
        )
    ]
    text = render_md(result)
    assert "[click](http" not in text and "<img" not in text and "`q`" not in text


def test_reproduce_commands_are_shell_quoted() -> None:
    """SEC-08: a crafted URL cannot break out of the curl command."""
    from webprobe.models import shell_join

    command = shell_join(["curl", "-H", "Origin: x", "http://localhost/?a=$(id)'"])
    assert command.startswith("curl -H 'Origin: x' ")
    assert "'http://localhost/?a=$(id)'\"'\"''" in command


# ---------------------------------------------------------------------------- SCA (FUN-*)


def test_fixed_versions_sorted() -> None:
    """FUN-06: fix versions are listed lowest first, so the advice points at the nearest."""
    affected = [{"ranges": [{"events": [{"fixed": "3.10.0"}, {"fixed": "2.9.1"}]}]}]
    assert fixed_versions(affected, "npm") == ["2.9.1", "3.10.0"]


def test_local_packages_are_skipped(tmp_path: Path) -> None:
    """FUN-05: workspace and file: packages are not looked up in OSV."""
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "": {"dependencies": {"lodash": "4"}},
                    "node_modules/lodash": {"version": "4.17.20"},
                    "node_modules/mine": {"version": "file:../mine"},
                },
            },
            indent=2,
        )
    )
    packages = read_package_lock(lock)
    assert [(p.name, p.line) for p in packages] == [("lodash", 9)]


def test_discover_prunes_skipped_directories(tmp_path: Path) -> None:
    (tmp_path / "node_modules" / "x").mkdir(parents=True)
    (tmp_path / "node_modules" / "x" / "package-lock.json").write_text("{}")
    (tmp_path / "package-lock.json").write_text("{}")
    assert list(discover(tmp_path)) == [tmp_path / "package-lock.json"]


# ----------------------------------------------------------------------- CLI (BUG-10/12)


def test_history_file_is_private_and_closes(tmp_path: Path) -> None:
    """SEC-05/BUG-12: the history holds evidence, so only its owner can read it."""
    db = tmp_path / "h" / "history.db"
    with History(db) as store:
        store.save(ScanResult(scanner_version="t", target="http://localhost/"))
    if os.name == "posix":
        assert stat.S_IMODE(db.stat().st_mode) == 0o600


def test_cli_user_errors_exit_cleanly(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yml"
    bad_yaml.write_text("allowed_hosts: [unclosed\n")
    bad_field = tmp_path / "field.yml"
    bad_field.write_text(yaml.safe_dump({"concurrency": 0}))
    for scope in (bad_yaml, bad_field):
        result = runner.invoke(app, ["scan", "http://localhost", "-s", str(scope)])
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output
    result = runner.invoke(app, ["diff", "1", "99", "--db", str(tmp_path / "h.db")])
    assert result.exit_code == 2 and "not in" in result.output
    report = tmp_path / "r.json"
    report.write_text(ScanResult(scanner_version="t", target="x").model_dump_json())
    assert runner.invoke(app, ["report", str(report), "-f", "pdf"]).exit_code == 2
    assert runner.invoke(app, ["deps", str(tmp_path), "-f", "xml"]).exit_code == 2
    assert runner.invoke(app, ["scan", "http://localhost", "-H", "nocolon"]).exit_code == 2


def test_plugins_are_loaded_from_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    """TST-04: third-party checks register through the webprobe.detectors entry point."""

    class FakeEntry:
        name = "test-finds"

        def load(self) -> type[Detector]:
            return _Finds

    monkeypatch.setattr(detectors, "entry_points", lambda group: [FakeEntry()])
    assert "test-finds" in detectors.available()


# --------------------------------------------------------------------------- schema (ARQ-04)


def test_published_json_schema_is_current() -> None:
    """ARQ-04: docs/schema matches the model; regenerate it when the report format changes."""
    from webprobe.models import SCHEMA_VERSION

    path = Path(__file__).parents[1] / "docs" / "schema" / f"scan-result-{SCHEMA_VERSION}.json"
    assert json.loads(path.read_text()) == ScanResult.model_json_schema()


def test_reports_from_before_the_review_still_load() -> None:
    """New statistics fields have defaults, so 1.0 reports written by 0.1.0 still load."""
    old = {
        "schema_version": "1.0",
        "scanner": "webprobe",
        "scanner_version": "0.1.0",
        "target": "http://localhost/",
        "stats": {"requests": 3, "pages": 1, "endpoints": 1, "injection_points": 0},
        "findings": [],
        "warnings": [],
    }
    result = ScanResult.model_validate(old)
    assert result.stats.complete and result.stats.detectors == {}
