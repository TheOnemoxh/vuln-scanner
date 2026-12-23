from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from tests.conftest import make_ctx
from webprobe.crawler.html import CrawlResult
from webprobe.detectors.jslibs import JsLibrariesDetector, identify
from webprobe.models import PackageRef, Severity
from webprobe.sca import lockfiles
from webprobe.sca.cvss import base_score, roundup
from webprobe.sca.osv import API, OfflineDb, OsvApi
from webprobe.sca.scanner import findings_for, scan_path, severity_of
from webprobe.sca.versions import SemVer, fixed_versions, is_affected, normalize_name

# A trimmed OSV record (test data) shaped like GHSA-gxr4-xjj5-5px2 for jQuery.
JQUERY_GHSA: dict[str, Any] = {
    "id": "GHSA-gxr4-xjj5-5px2",
    "aliases": ["CVE-2020-11022"],
    "summary": "Potential XSS vulnerability in jQuery",
    "details": "Passing HTML from untrusted sources to jQuery's DOM manipulation methods may execute untrusted code.",
    "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N"}],
    "affected": [
        {
            "package": {"ecosystem": "npm", "name": "jquery"},
            "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.2.0"}, {"fixed": "3.5.0"}]}],
        }
    ],
    "database_specific": {"cwe_ids": ["CWE-79"], "severity": "MODERATE"},
    "references": [
        {"type": "WEB", "url": "https://blog.jquery.com/2020/04/10/jquery-3-5-0-released/"}
    ],
}
JQUERY_NVD_ALIAS = {**JQUERY_GHSA, "id": "CVE-2020-11022", "aliases": ["GHSA-gxr4-xjj5-5px2"]}
REQUESTS_PYSEC: dict[str, Any] = {
    "id": "PYSEC-2023-74",
    "aliases": ["CVE-2023-32681"],
    "summary": "Proxy-Authorization header leak",
    "affected": [
        {
            "package": {"ecosystem": "PyPI", "name": "requests"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "2.3.0"}, {"fixed": "2.31.0"}]}
            ],
            "versions": ["2.30.0"],
        }
    ],
    "database_specific": {"severity": "MODERATE"},
}


@pytest.mark.parametrize(
    ("smaller", "larger"),
    [
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.9.0", "1.10.0"),
        ("v2", "2.0.1"),
    ],
)
def test_semver_ordering(smaller: str, larger: str) -> None:
    assert SemVer(smaller) < SemVer(larger)


def test_semver_equality_and_errors() -> None:
    assert SemVer("1.2.3+build.5") == SemVer("1.2.3")
    assert len({SemVer("1.0.0"), SemVer("1.0")}) == 1
    with pytest.raises(ValueError):
        SemVer("not-a-version")


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("1.1.9", False),
        ("1.2.0", True),
        ("3.4.1", True),
        ("3.5.0", False),
        ("4.0.0", False),
        ("3.5.0-rc.1", True),
    ],
)
def test_semver_ranges(version: str, affected: bool) -> None:
    assert is_affected("npm", version, JQUERY_GHSA["affected"][0]) is affected


@pytest.mark.parametrize(
    ("version", "affected"),
    [
        ("2.2.0", False),
        ("2.3.0", True),
        ("2.31.0rc1", True),
        ("2.31.0", False),
        ("2.30.0", True),
        ("junk", False),
    ],
)
def test_pep440_ranges(version: str, affected: bool) -> None:
    assert is_affected("PyPI", version, REQUESTS_PYSEC["affected"][0]) is affected


def test_last_affected_and_zero_introduced() -> None:
    entry = {
        "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"last_affected": "1.4.0"}]}]
    }
    assert is_affected("npm", "0.0.1", entry)
    assert is_affected("npm", "1.4.0", entry)
    assert not is_affected("npm", "1.4.1", entry)
    assert not is_affected(
        "npm", "1.0.0", {"ranges": [{"type": "GIT", "events": [{"introduced": "0"}]}]}
    )
    assert fixed_versions(JQUERY_GHSA["affected"]) == ["3.5.0"]
    assert normalize_name("PyPI", "Django_REST.framework") == "django-rest-framework"


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:L/I:L/A:N", 4.7),
        ("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.5),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss_scores(vector: str, score: float) -> None:
    assert base_score(vector) == score


def test_cvss_invalid() -> None:
    assert base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N") is None
    assert base_score("CVSS:3.1/AV:X") is None
    assert roundup(4.02) == 4.1 and roundup(4.0) == 4.0 and roundup(4.000002) == 4.0


def test_severity_of() -> None:
    assert severity_of(JQUERY_GHSA)[:2] == (Severity.MEDIUM, 4.7)
    assert severity_of(REQUESTS_PYSEC) == (Severity.MEDIUM, None, None)
    assert severity_of({"id": "MAL-2025-1"})[0] is Severity.CRITICAL
    assert severity_of({"id": "X"})[0] is Severity.MEDIUM


def test_findings_dedupe_aliases() -> None:
    package = PackageRef(
        ecosystem="npm", name="jquery", version="3.4.1", source="package-lock.json", line=12
    )
    [finding] = findings_for(package, [JQUERY_NVD_ALIAS, JQUERY_GHSA], "package-lock.json")
    assert finding.vuln_id == "CVE-2020-11022"
    assert finding.aliases == ["GHSA-gxr4-xjj5-5px2"]
    assert finding.fixed_versions == ["3.5.0"]
    assert finding.cwe == 79
    assert "Upgrade jquery to 3.5.0" in finding.remediation
    assert finding.references[0] == "https://osv.dev/vulnerability/GHSA-gxr4-xjj5-5px2"


# ------------------------------------------------------------------------------- lockfiles


def write(tmp: Path, name: str, content: str) -> Path:
    path = tmp / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def test_package_lock_v3(tmp_path: Path) -> None:
    data = {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"jquery": "^3.4.0"}},
            "node_modules/jquery": {"version": "3.4.1"},
            "node_modules/@scope/pkg": {"version": "1.0.0"},
            "node_modules/a/node_modules/jquery": {"version": "2.2.4"},
            "node_modules/linked": {"link": True},
        },
    }
    packages = lockfiles.read(write(tmp_path, "package-lock.json", json.dumps(data, indent=2)))
    summary = {(p.name, p.version, p.direct) for p in packages}
    assert summary == {
        ("jquery", "3.4.1", True),
        ("@scope/pkg", "1.0.0", False),
        ("jquery", "2.2.4", False),
    }
    assert all(p.line for p in packages)


def test_package_lock_v1(tmp_path: Path) -> None:
    data = {
        "lockfileVersion": 1,
        "dependencies": {
            "lodash": {"version": "4.17.15", "dependencies": {"x": {"version": "1.0.0"}}},
            "git": {"version": "github:a/b"},
        },
    }
    packages = lockfiles.read(write(tmp_path, "package-lock.json", json.dumps(data)))
    assert {(p.name, p.version, p.direct) for p in packages} == {
        ("lodash", "4.17.15", True),
        ("x", "1.0.0", False),
    }


def test_yarn_lock_classic_and_berry(tmp_path: Path) -> None:
    classic = '# yarn lockfile v1\n\n"@babel/core@^7.0.0", "@babel/core@^7.1.0":\n  version "7.1.2"\n\nlodash@^4.17.0:\n  version "4.17.15"\n'
    berry = '__metadata:\n  version: 6\n\n"lodash@npm:^4.17.0":\n  version: 4.17.21\n'
    assert {
        (p.name, p.version) for p in lockfiles.read(write(tmp_path / "a", "yarn.lock", classic))
    } == {
        ("@babel/core", "7.1.2"),
        ("lodash", "4.17.15"),
    }
    assert {
        (p.name, p.version) for p in lockfiles.read(write(tmp_path / "b", "yarn.lock", berry))
    } == {("lodash", "4.17.21")}


def test_python_lockfiles(tmp_path: Path) -> None:
    reqs = "# comment\nRequests==2.30.0\nflask[async]===3.0.0 ; python_version>'3.8'\nunpinned>=1\n-r other.txt\n"
    assert [
        (p.name, p.version, p.line)
        for p in lockfiles.read(write(tmp_path, "requirements-dev.txt", reqs))
    ] == [
        ("requests", "2.30.0", 2),
        ("flask", "3.0.0", 3),
    ]
    poetry = '[[package]]\nname = "Django"\nversion = "4.2.0"\n\n[[package]]\nname = "me"\nversion = "0.1.0"\nsource = { editable = "." }\n'
    assert [
        (p.name, p.version) for p in lockfiles.read(write(tmp_path, "poetry.lock", poetry))
    ] == [("django", "4.2.0")]
    pipfile = json.dumps(
        {
            "default": {"urllib3": {"version": "==1.26.4"}},
            "develop": {"pytest": {"version": "==8.0.0"}},
        }
    )
    assert {
        (p.name, p.version) for p in lockfiles.read(write(tmp_path, "Pipfile.lock", pipfile))
    } == {
        ("urllib3", "1.26.4"),
        ("pytest", "8.0.0"),
    }
    with pytest.raises(ValueError):
        lockfiles.read(write(tmp_path, "Gemfile.lock", ""))


def test_discover_skips_vendor_dirs(tmp_path: Path) -> None:
    write(tmp_path, "app/package-lock.json", "{}")
    write(tmp_path, "node_modules/x/package-lock.json", "{}")
    write(tmp_path, "api/requirements.txt", "")
    write(tmp_path, ".venv/lib/requirements.txt", "")
    found = sorted(p.relative_to(tmp_path).as_posix() for p in lockfiles.discover(tmp_path))
    assert found == ["api/requirements.txt", "app/package-lock.json"]
    single = tmp_path / "api/requirements.txt"
    assert list(lockfiles.discover(single)) == [single]


# ------------------------------------------------------------------------------- OSV sources


@respx.mock
async def test_osv_api_batches_and_caches_details() -> None:
    respx.post(f"{API}/querybatch").mock(
        return_value=httpx.Response(
            200, json={"results": [{"vulns": [{"id": "GHSA-gxr4-xjj5-5px2"}]}, {}]}
        )
    )
    detail = respx.get(f"{API}/vulns/GHSA-gxr4-xjj5-5px2").mock(
        return_value=httpx.Response(200, json=JQUERY_GHSA)
    )
    api = OsvApi()
    packages = [
        PackageRef(ecosystem="npm", name="jquery", version="3.4.1", source="a"),
        PackageRef(ecosystem="npm", name="left-pad", version="1.3.0", source="a"),
    ]
    results = await api.lookup(packages)
    assert [len(r) for r in results] == [1, 0]
    await api.lookup(packages[:1])
    assert detail.call_count == 1
    assert await api.lookup([]) == []
    await api.aclose()


def _zip(records: list[dict[str, Any]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return buffer.getvalue()


async def test_offline_db(tmp_path: Path) -> None:
    db = OfflineDb(tmp_path / "osv.db")
    assert (
        db.import_zip("npm", _zip([JQUERY_GHSA, {"id": "W", "withdrawn": "2020", "affected": []}]))
        == 1
    )
    assert db.import_records("PyPI", [REQUESTS_PYSEC]) == 1
    assert set(db.synced()) == {"npm", "PyPI"}
    results = await db.lookup(
        [
            PackageRef(ecosystem="npm", name="jquery", version="3.4.1", source="x"),
            PackageRef(ecosystem="npm", name="jquery", version="3.5.1", source="x"),
            PackageRef(ecosystem="PyPI", name="Requests", version="2.30.0", source="x"),
        ]
    )
    assert [[r["id"] for r in group] for group in results] == [
        ["GHSA-gxr4-xjj5-5px2"],
        [],
        ["PYSEC-2023-74"],
    ]
    db.close()


@respx.mock
async def test_offline_sync_downloads_dump(tmp_path: Path) -> None:
    respx.get("https://osv-vulnerabilities.storage.googleapis.com/npm/all.zip").mock(
        return_value=httpx.Response(200, content=_zip([JQUERY_GHSA]))
    )
    db = OfflineDb(tmp_path / "osv.db")
    assert await db.sync("npm") == 1
    db.close()


async def test_scan_path(tmp_path: Path) -> None:
    data = {"lockfileVersion": 3, "packages": {"": {}, "node_modules/jquery": {"version": "3.4.1"}}}
    write(tmp_path, "web/package-lock.json", json.dumps(data))
    with OfflineDb(tmp_path / "osv.db") as db:
        db.import_records("npm", [JQUERY_GHSA])
        findings, files, count = await scan_path(tmp_path, db)
    assert count == 1 and len(files) == 1
    assert findings[0].url == "web/package-lock.json"


# ------------------------------------------------------------------------------- JS libraries


@pytest.mark.parametrize(
    ("url", "text", "expected"),
    [
        ("http://l/js/jquery-3.4.1.min.js", None, ("jquery", "3.4.1")),
        (
            "http://l/vendor.js",
            "/*! jQuery v1.12.4 | (c) jQuery Foundation */",
            ("jquery", "1.12.4"),
        ),
        ("http://l/a.js", "/**\n * @license AngularJS v1.7.9\n", ("angular", "1.7.9")),
        (
            "http://l/b.js",
            "/*!\n  * Bootstrap v4.3.1 (https://getbootstrap.com/)",
            ("bootstrap", "4.3.1"),
        ),
        ("http://l/m.js", "//! moment.js\n//! version : 2.29.1\n", ("moment", "2.29.1")),
        ("http://l/p.js", "/*! @license DOMPurify 2.0.8 | ...", ("dompurify", "2.0.8")),
    ],
)
def test_identify_js_libraries(url: str, text: str | None, expected: tuple[str, str]) -> None:
    [package] = identify(url, text)
    assert (package.name, package.version) == expected


def test_identify_nothing() -> None:
    assert identify("http://l/main.3f2a.js", "console.log(1)") == []


class _StaticSource:
    async def lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        return [[JQUERY_GHSA] if p.name == "jquery" else [] for p in packages]


class _BrokenSource:
    async def lookup(self, packages: list[PackageRef]) -> list[list[dict[str, Any]]]:
        raise httpx.ConnectError("offline")


@respx.mock
@pytest.mark.parametrize("source", [_StaticSource(), _BrokenSource(), None])
async def test_js_libraries_detector(source: Any) -> None:
    respx.get("http://localhost/jquery-3.4.1.min.js").mock(
        return_value=httpx.Response(200, text="x")
    )
    ctx = make_ctx(crawl=CrawlResult(scripts={"http://localhost/jquery-3.4.1.min.js"}))
    ctx.osv = source
    findings = list(await JsLibrariesDetector().scan_site(ctx))
    if isinstance(source, _StaticSource):
        assert [f.vuln_id for f in findings] == ["CVE-2020-11022"]
        assert findings[0].detector == "js-libs"
    else:
        assert findings == []
    assert bool(ctx.warnings) is isinstance(source, _BrokenSource)
