from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import date, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from webprobe import report as reports
from webprobe.baseline import Suppression, SuppressionFile, apply_suppressions, compare, failing
from webprobe.models import Confidence, Finding, PackageRef, ParamLocation, ScanResult, Severity
from webprobe.rules import RULES
from webprobe.store import History

XSS_PAYLOAD = "tea<img src=x onerror=alert(1)>"


def sample() -> ScanResult:
    xss = RULES["xss-reflected"].finding(
        url="http://localhost:8765/xss/search",
        parameter="q",
        location=ParamLocation.QUERY,
        payload=XSS_PAYLOAD,
        evidence=f"reflected: <p>{XSS_PAYLOAD}</p>",
        reproduce="curl -i 'http://localhost:8765/xss/search?q=...'",
    )
    csp = RULES["missing-csp"].finding(url="http://localhost:8765/", evidence="No header")
    dep = RULES["vulnerable-dependency"].finding(
        url="web/package-lock.json",
        title="jquery@3.4.1: Potential XSS",
        package=PackageRef(
            ecosystem="npm", name="jquery", version="3.4.1", source="web/package-lock.json", line=7
        ),
        vuln_id="CVE-2020-11022",
        cvss_score=6.9,
        severity=Severity.MEDIUM,
        confidence=Confidence.FIRM,
    )
    result = ScanResult(
        scanner_version="0.1.0", target="http://localhost:8765/", findings=[xss, csp, dep]
    )
    result.warnings.append("example warning")
    return result


def test_json_round_trip(tmp_path: Path) -> None:
    result = sample()
    [path] = reports.write(result, ["json"], tmp_path)
    loaded = reports.load(path)
    assert [f.fingerprint for f in loaded.findings] == [f.fingerprint for f in result.findings]
    assert json.loads(path.read_text())["schema_version"] == "1.0"


def test_html_escapes_payloads_and_pins_its_script() -> None:
    html = reports.render(sample(), "html")
    assert "<img src=x onerror=alert(1)>" not in html
    assert "&lt;img src=x onerror=alert(1)&gt;" in html
    script = re.search(r"<script>(.*?)</script>", html, re.S)
    assert script is not None
    digest = (
        "sha256-" + base64.b64encode(hashlib.sha256(script.group(1).encode()).digest()).decode()
    )
    assert f"script-src '{digest}'" in html
    assert "CWE-79" in html and "example warning" in html


def test_html_with_no_findings() -> None:
    result = ScanResult(scanner_version="0", target="http://l/")
    assert "No findings." in reports.render(result, "html")


def test_sarif_structure() -> None:
    sarif = json.loads(reports.render(sample(), "sarif"))
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    assert set(rules) == {"xss-reflected", "missing-csp", "vulnerable-dependency"}
    assert rules["xss-reflected"]["properties"]["security-severity"] == "8.0"
    assert rules["vulnerable-dependency"]["properties"]["security-severity"] == "6.9"
    assert "external/cwe/cwe-79" in rules["xss-reflected"]["properties"]["tags"]
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["xss-reflected"]["level"] == "error"
    assert (
        by_rule["vulnerable-dependency"]["locations"][0]["physicalLocation"]["region"]["startLine"]
        == 7
    )
    for result in run["results"]:
        assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == result["ruleId"]
        assert result["partialFingerprints"]["webprobe/v1"]


def test_markdown_summary() -> None:
    result = sample()
    text = reports.render(result, "md")
    assert "## Webprobe: http://localhost:8765/" in text
    assert "| 🟧 high | Reflected cross-site scripting |" in text
    baseline = ScanResult(scanner_version="0", target="t", findings=result.findings[1:])
    comparison = compare(result, baseline)
    with_baseline = reports.render(result, "md", comparison)
    assert "**1 new**" in with_baseline and "### New findings" in with_baseline


def test_unknown_format() -> None:
    with pytest.raises(ValueError):
        reports.render(sample(), "pdf")


def test_compare() -> None:
    old = sample()
    new = sample()
    fixed = new.findings.pop(1)
    new.findings.append(RULES["open-redirect"].finding(url="http://l/go", parameter="next"))
    comparison = compare(new, old)
    assert [f.rule_id for f in comparison.new] == ["open-redirect"]
    assert [f.fingerprint for f in comparison.fixed] == [fixed.fingerprint]
    assert len(comparison.unchanged) == 2


def test_suppressions(tmp_path: Path) -> None:
    result = sample()
    xss = result.findings[0]
    future = date.today() + timedelta(days=30)
    path = tmp_path / "ignore.yml"
    path.write_text(
        "suppressions:\n"
        f"  - fingerprint: {xss.fingerprint}\n    reason: accepted for the demo\n    expires: {future}\n"
        "  - rule: missing-csp\n    url: http://localhost:8765/*\n    reason: tracked in ticket 12\n    expires: 2020-01-01\n"
    )
    suppressed, warnings = apply_suppressions(result, SuppressionFile.load(path))
    assert [f.rule_id for f in suppressed] == ["xss-reflected"]
    assert len(warnings) == 1 and "expired" in warnings[0]
    assert [f.rule_id for f in result.findings] == ["missing-csp", "vulnerable-dependency"]


def test_suppression_validation() -> None:
    with pytest.raises(ValidationError):
        Suppression(reason="no matcher given", expires=date.today())
    with pytest.raises(ValidationError):
        Suppression(rule="x", reason="", expires=date.today())
    rule_only = Suppression(
        rule="xss-reflected", parameter="other", reason="different param", expires=date.today()
    )
    assert not rule_only.matches(sample().findings[0])


def test_failing_threshold() -> None:
    findings = sample().findings
    assert failing(findings, None) == []
    assert [f.rule_id for f in failing(findings, Severity.HIGH)] == ["xss-reflected"]
    assert len(failing(findings, Severity.MEDIUM)) == 3


def test_history(tmp_path: Path) -> None:
    store = History(tmp_path / "h.db")
    first = store.save(sample())
    second = store.save(ScanResult(scanner_version="0", target="t"))
    rows = store.list()
    assert [r[0] for r in rows] == [second, first]
    assert rows[1][5] == "high" and rows[0][5] is None
    assert len(store.get(first).findings) == 3
    with pytest.raises(KeyError):
        store.get(999)
    store.close()


def test_finding_has_owasp_name() -> None:
    finding: Finding = sample().findings[0]
    assert finding.owasp == "A03:2021 Injection"


def test_sarif_locations_are_relative_paths() -> None:
    """GitHub code scanning rejects the upload if any artifact URI has a scheme (http:)."""
    from urllib.parse import urlsplit

    from webprobe.report.sarif import web_artifact

    sarif = json.loads(reports.render(sample(), "sarif"))
    for result in sarif["runs"][0]["results"]:
        location = result["locations"][0]
        uri = location["physicalLocation"]["artifactLocation"]["uri"]
        assert urlsplit(uri).scheme == "" and not uri.startswith("/"), uri
        if "logicalLocations" in location:  # web finding: the real URL is kept
            assert "http" in location["logicalLocations"][0]["fullyQualifiedName"]
            assert "http" in result["message"]["text"]
    assert web_artifact("http://localhost:3000/rest/products/search?q=1") == (
        "localhost_3000/rest/products/search"
    )
    assert web_artifact("https://example.test/") == "example.test/index"
    assert web_artifact("http://[::1]:8000/a b") == "%3A%3A1_8000/a%20b"
