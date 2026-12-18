from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path

import httpx
import pytest
import respx
import yaml
from typer.testing import CliRunner

from benchmark.score import main as score_main
from benchmark.score import score
from tests.conftest import make_scope, requires_browser
from tests.test_sca import JQUERY_GHSA
from webprobe import detectors
from webprobe.cli import app
from webprobe.detectors.base import Detector, ScanContext, ScanOptions
from webprobe.engine import Scanner, deduplicate, dig
from webprobe.models import Confidence, Finding, Page, ScanResult, Severity
from webprobe.rules import RULES
from webprobe.sca.osv import OfflineDb

LAB_TRUTH = yaml.safe_load((Path(__file__).parents[1] / "lab" / "expected.yml").read_text())
runner = CliRunner()


def test_dig() -> None:
    assert dig({"a": {"b": {"c": 1}}}, "a.b.c") == 1
    assert dig({"a": 1}, "a.b") is None


def test_deduplicate_prefers_firm_and_severe() -> None:
    rule = RULES["xss-reflected"]
    weak = rule.finding(url="http://l/a", parameter="q", confidence=Confidence.TENTATIVE)
    strong = rule.finding(url="http://l/a", parameter="q", confidence=Confidence.FIRM)
    low = RULES["missing-csp"].finding(url="http://l/")
    out = deduplicate([low, weak, strong])
    assert [f.confidence for f in out] == [Confidence.FIRM, Confidence.FIRM]
    assert out[0].rule_id == "xss-reflected"


def test_select_detectors() -> None:
    assert {d.id for d in detectors.select(["sqli", "xss"])} == {"sqli", "xss-reflected", "xss-dom"}
    assert "headers" not in {d.id for d in detectors.select(None, ["headers"])}
    with pytest.raises(ValueError, match="unknown checks"):
        detectors.select(["nope"])


class _Crashes(Detector):
    id = "crashes"
    name = "Crashes"

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        raise RuntimeError("bug in detector")


async def test_scanner_survives_detector_bugs_and_logs_in() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(
            f"{request.method} {request.url.path} {request.headers.get('authorization', '')}"
        )
        if request.url.path == "/api/login":
            return httpx.Response(200, json={"auth": {"token": "abc"}})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<p>home</p>")

    scope = make_scope(
        auth={
            "login": {
                "url": "http://localhost/api/login",
                "json_body": {"u": "a"},
                "token_path": "auth.token",
            }
        },
        max_depth=0,
    )
    scanner = Scanner(
        scope,
        [_Crashes()],
        options=ScanOptions(browser=False),
        transport=httpx.MockTransport(handler),
    )
    result = await scanner.run("http://localhost")
    assert result.target == "http://localhost/"
    assert any("bug in detector" in w for w in result.warnings)
    assert "GET / Bearer abc" in calls
    assert result.finished_at is not None and result.stats.requests >= 2


async def test_scanner_reports_failed_login() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/login":
            return httpx.Response(403)
        return httpx.Response(200, text="ok")

    scope = make_scope(
        auth={"login": {"url": "http://localhost/login", "token_path": "t"}}, max_depth=0
    )
    scanner = Scanner(
        scope, [], options=ScanOptions(browser=False), transport=httpx.MockTransport(handler)
    )
    result = await scanner.run("http://localhost/")
    assert any("login" in w for w in result.warnings)


async def test_scanner_stops_at_budget() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        links = "".join(f"<a href='/p{i}?id={i}'>x</a>" for i in range(30))
        return httpx.Response(200, headers={"content-type": "text/html"}, text=links)

    scanner = Scanner(
        make_scope(max_requests=25),
        detectors.select(["sqli"]),
        options=ScanOptions(browser=False, time_based=False),
        transport=httpx.MockTransport(handler),
    )
    result = await scanner.run("http://localhost/")
    assert result.stats.requests == 25
    assert any("budget" in w for w in result.warnings)


async def test_scanner_refuses_public_target() -> None:
    from webprobe.scope import OutOfScopeError

    with pytest.raises(OutOfScopeError):
        await Scanner(make_scope(), []).run("https://example.com/")


# ------------------------------------------------------------------------------ Vulnlab


async def _scan_lab(base: str, browser: bool, tmp_path: Path) -> ScanResult:
    db = OfflineDb(tmp_path / "osv.db")
    db.import_records("npm", [JQUERY_GHSA])
    scanner = Scanner(
        make_scope(rate_limit=200.0),
        detectors.select(),
        options=ScanOptions(browser=browser, time_delay=1.0),
        osv=db,
    )
    try:
        return await scanner.run(base)
    finally:
        db.close()


async def test_vulnlab_without_browser(vulnlab: str, tmp_path: Path) -> None:
    result = await _scan_lab(vulnlab, browser=False, tmp_path=tmp_path)
    s = score(LAB_TRUTH, result, browser=False, osv=True)
    assert s.false_negatives == [], s.false_negatives
    assert s.false_positives == [], [(f.rule_id, f.url) for f in s.false_positives]
    assert len(s.skipped) == 2  # DOM XSS and the JSON login need the browser


@requires_browser
@pytest.mark.browser
async def test_vulnlab_with_browser(vulnlab: str, tmp_path: Path) -> None:
    result = await _scan_lab(vulnlab, browser=True, tmp_path=tmp_path)
    assert result.stats.browser
    s = score(LAB_TRUTH, result, browser=True, osv=True)
    assert s.false_negatives == [], s.false_negatives
    assert s.false_positives == [], [(f.rule_id, f.url) for f in s.false_positives]
    xss = [f for f in result.findings if f.rule_id.startswith("xss-")]
    assert xss and all(f.confidence is Confidence.FIRM for f in xss)


# ------------------------------------------------------------------------------ CLI


def test_cli_version_and_checks() -> None:
    assert "webprobe 0.1.0" in runner.invoke(app, ["--version"]).output
    result = runner.invoke(app, ["checks"])
    assert result.exit_code == 0 and "sqli-time" in result.output


def test_cli_refuses_public_host(tmp_path: Path) -> None:
    result = runner.invoke(
        app,
        [
            "scan",
            "https://example.com",
            "--no-browser",
            "--no-osv",
            "--no-history",
            "-o",
            str(tmp_path),
        ],
    )
    assert result.exit_code == 2
    assert "Refusing to scan" in result.output


def test_cli_rejects_unknown_check_and_format(tmp_path: Path) -> None:
    assert runner.invoke(app, ["scan", "http://localhost", "--checks", "nope"]).exit_code == 2
    assert runner.invoke(app, ["scan", "http://localhost", "-f", "pdf"]).exit_code == 2


def test_cli_scan_lab_end_to_end(
    vulnlab: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    out = tmp_path / "out"
    history = tmp_path / "history.db"
    args = [
        "scan", vulnlab, "--no-browser", "--no-osv", "--no-time-based", "--checks", "xss-reflected,open-redirect",
        "-f", "json,sarif,html,md", "-o", str(out), "--history-db", str(history), "--rate", "200",
    ]  # fmt: skip
    first = runner.invoke(app, [*args, "--fail-on", "high"])
    assert first.exit_code == 1, first.output
    assert "failing" in first.output
    assert {p.suffix for p in out.iterdir()} == {".json", ".sarif", ".html", ".md"}
    assert "Webprobe" in summary.read_text()
    report_json = out / "webprobe-report.json"
    baseline = tmp_path / "baseline.json"
    baseline.write_text(report_json.read_text())
    second = runner.invoke(app, [*args, "--fail-on", "high", "--baseline", str(baseline)])
    assert second.exit_code == 0, second.output
    assert "0 new" in second.output
    listing = runner.invoke(app, ["history", "--db", str(history)])
    assert listing.exit_code == 0 and "high" in listing.output
    diff = runner.invoke(app, ["diff", "1", "2", "--db", str(history)])
    assert "Unchanged" in diff.output
    rerender = runner.invoke(
        app, ["report", str(report_json), "-f", "md", "-o", str(tmp_path / "re")]
    )
    assert rerender.exit_code == 0 and (tmp_path / "re" / "webprobe-report.md").exists()


def test_cli_deps(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/jquery": {"version": "3.4.1"}}}
    (project / "package-lock.json").write_text(json.dumps(lock))
    db_path = tmp_path / "osv.db"
    db = OfflineDb(db_path)
    db.import_records("npm", [JQUERY_GHSA])
    db.close()
    out = tmp_path / "out"
    result = runner.invoke(
        app,
        [
            "deps",
            str(project),
            "--offline-db",
            str(db_path),
            "-f",
            "json,sarif",
            "-o",
            str(out),
            "--fail-on",
            "medium",
        ],
    )
    assert result.exit_code == 1, result.output
    data = json.loads((out / "webprobe-report.json").read_text())
    assert data["kind"] == "deps" and data["findings"][0]["vuln_id"] == "CVE-2020-11022"
    sarif = json.loads((out / "webprobe-report.sarif").read_text())
    assert (
        sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"][
            "uri"
        ]
        == "package-lock.json"
    )
    empty = runner.invoke(
        app,
        ["deps", str(tmp_path / "out"), "--offline-db", str(db_path), "-o", str(tmp_path / "o2")],
    )
    assert empty.exit_code == 0 and "no supported lockfiles" in empty.output


@respx.mock
def test_cli_deps_osv_unreachable(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()
    lock = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/jquery": {"version": "3.4.1"}}}
    (project / "package-lock.json").write_text(json.dumps(lock))
    respx.post("https://api.osv.dev/v1/querybatch").mock(side_effect=httpx.ConnectError("down"))
    result = runner.invoke(app, ["deps", str(project), "-o", str(tmp_path / "out")])
    assert result.exit_code == 3
    assert "Could not reach OSV" in result.output


def test_cli_missing_offline_db(tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["deps", str(tmp_path), "--offline-db", str(tmp_path / "missing.db")]
    )
    assert result.exit_code == 2


def test_benchmark_cli(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    truth = tmp_path / "truth.yml"
    truth.write_text(
        yaml.safe_dump(
            {"target": "t", "expected": [{"rule": "missing-csp", "path": "/"}], "safe": []}
        )
    )
    result = ScanResult(scanner_version="0", target="http://l/")
    result.findings = [
        RULES["missing-csp"].finding(url="http://l/"),
        RULES["sqli-error"].finding(url="http://l/x", parameter="id"),
    ]
    report = tmp_path / "r.json"
    report.write_text(result.model_dump_json())
    assert score_main([str(truth), str(report)]) == 0
    assert "| t | 1 | 1 | 0 | 1 | 50% | 100% |" in capsys.readouterr().out
    assert score_main([str(truth), str(report), "--max-false-positives", "0"]) == 1
    result.findings = []
    report.write_text(result.model_dump_json())
    assert score_main([str(truth), str(report), "--min-recall", "0.9"]) == 1


def test_severity_enum_cli_values() -> None:
    assert [s.value for s in Severity] == ["info", "low", "medium", "high", "critical"]


def test_summary_shows_parameters_literally() -> None:
    from webprobe import cli

    result = ScanResult(scanner_version="0", target="http://l/")
    result.findings = [
        RULES["sqli-error"].finding(url="http://l/x", parameter="q"),
        RULES["missing-csp"].finding(url="http://l/[bold]"),
    ]
    result.warnings.append("odd [red] warning")
    with cli.console.capture() as captured:
        cli._print_summary(result, None)
    out = captured.get()
    assert "[q]" in out and "[bold]" in out and "odd [red] warning" in out
