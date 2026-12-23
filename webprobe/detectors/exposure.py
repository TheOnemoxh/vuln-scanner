"""Sensitive files and endpoints left reachable: VCS metadata, secrets, backups, docs, maps.

Every probe validates the *content* of the response, and responses that look like the
site's "not found" page are ignored, so single-page apps that answer 200 for every path do
not produce false positives.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from urllib.parse import urljoin

from webprobe.detectors.base import Detector, RequestFailed, ScanContext
from webprobe.detectors.disclosure import DIRECTORY_LISTING, LISTING_PATTERNS
from webprobe.http import Response
from webprobe.models import Finding, Severity, shell_join
from webprobe.rules import Rule

D = "exposure"
WSTG_FILES = "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information"

EXPOSED_VCS = Rule(
    "exposed-vcs-metadata", D, "Version control metadata is downloadable", Severity.HIGH, 538,
    "A05",
    "Files from the `.git` or `.svn` directory are served. An attacker can usually rebuild the "
    "full source code and its history, including secrets that were ever committed.",
    "Block access to version control directories in the web server and deploy build "
    "artifacts instead of a working copy.",
    ("https://cwe.mitre.org/data/definitions/538.html", WSTG_FILES),
)  # fmt: skip
EXPOSED_SECRETS = Rule(
    "exposed-secrets-file", D, "Environment or credentials file is downloadable", Severity.HIGH,
    538, "A05",
    "A file that normally holds secrets (such as `.env` or `.htpasswd`) is served to anyone.",
    "Remove the file from the web root, rotate every secret it contains, and block dotfiles "
    "in the web server.",
    ("https://cwe.mitre.org/data/definitions/538.html",),
)  # fmt: skip
EXPOSED_BACKUP = Rule(
    "exposed-backup", D, "Backup or database dump is downloadable", Severity.HIGH, 530, "A05",
    "A backup archive or SQL dump is reachable from the web.",
    "Store backups outside the web root and restrict access to them.",
    ("https://cwe.mitre.org/data/definitions/530.html", WSTG_FILES),
)  # fmt: skip
EXPOSED_ADMIN = Rule(
    "exposed-diagnostics", D, "Diagnostic or monitoring endpoint is public", Severity.LOW, 200,
    "A05",
    "An endpoint meant for operators (metrics, server status, phpinfo, Spring actuator) is "
    "reachable without authentication and reveals internal details.",
    "Serve diagnostic endpoints on an internal port or put them behind authentication.",
    ("https://cwe.mitre.org/data/definitions/200.html",),
)  # fmt: skip
EXPOSED_API_DOCS = Rule(
    "exposed-api-docs", D, "API documentation is public", Severity.INFO, 200, "A05",
    "Interactive API documentation is public. This is fine for public APIs, but for internal "
    "APIs it hands attackers a map of every endpoint and parameter.",
    "If the API is not public, disable the documentation in production or require "
    "authentication for it.",
    ("https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/",),
)  # fmt: skip
EXPOSED_SOURCE_MAP = Rule(
    "exposed-source-map", D, "JavaScript source map is public", Severity.LOW, 540, "A05",
    "A source map for a production bundle is downloadable, so the original, unminified source "
    "code (including comments) can be reconstructed.",
    "Do not deploy `.map` files to production, or upload them only to your error tracker.",
    ("https://cwe.mitre.org/data/definitions/540.html",),
)  # fmt: skip
EXPOSED_MANIFEST = Rule(
    "exposed-dependency-manifest", D, "Dependency manifest is public", Severity.LOW, 200, "A05",
    "A dependency manifest or lockfile is served, revealing exact library versions that can "
    "be matched against known vulnerabilities.",
    "Do not serve project metadata files from the web root.",
    ("https://cwe.mitre.org/data/definitions/200.html",),
)  # fmt: skip

ENV_LINE = re.compile(r"^[A-Z][A-Z0-9_]{2,}\s*=\s*\S", re.MULTILINE)
HTPASSWD_LINE = re.compile(
    r"^[\w.-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[./0-9A-Za-z]{13}$)", re.MULTILINE
)
SQL_DUMP = re.compile(r"\b(CREATE TABLE|INSERT INTO|DROP TABLE IF EXISTS)\b", re.IGNORECASE)
SOURCE_MAP_COMMENT = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)\s*$", re.MULTILINE)


def _not_html(r: Response) -> bool:
    return not r.is_html and "<html" not in r.text[:500].lower()


def _json(r: Response) -> object:
    try:
        return json.loads(r.text)
    except ValueError:
        return None


def _is_openapi(r: Response) -> bool:
    data = _json(r)
    if isinstance(data, dict):
        return "openapi" in data or "swagger" in data
    return "swagger-ui" in r.text.lower() and r.is_html


def _is_listing(r: Response) -> bool:
    return r.is_html and any(p.search(r.text) for p in LISTING_PATTERNS)


def _is_manifest(r: Response) -> bool:
    data = _json(r)
    return isinstance(data, dict) and (
        "dependencies" in data or "lockfileVersion" in data or "packages" in data
    )


@dataclass(frozen=True)
class Probe:
    path: str
    rule: Rule
    check: Callable[[Response], bool]
    note: str


PROBES: tuple[Probe, ...] = (
    Probe("/.git/HEAD", EXPOSED_VCS, lambda r: bool(re.match(r"(ref: refs/|[0-9a-f]{40}\s*$)", r.text)), "Git HEAD file"),
    Probe("/.git/config", EXPOSED_VCS, lambda r: "[core]" in r.text and _not_html(r), "Git config file"),
    Probe("/.svn/wc.db", EXPOSED_VCS, lambda r: r.text.startswith("SQLite format 3"), "Subversion working copy database"),
    Probe("/.env", EXPOSED_SECRETS, lambda r: _not_html(r) and len(ENV_LINE.findall(r.text)) >= 2, "environment file"),
    Probe("/.htpasswd", EXPOSED_SECRETS, lambda r: _not_html(r) and bool(HTPASSWD_LINE.search(r.text)), "password file"),
    Probe("/backup.sql", EXPOSED_BACKUP, lambda r: _not_html(r) and bool(SQL_DUMP.search(r.text)), "SQL dump"),
    Probe("/dump.sql", EXPOSED_BACKUP, lambda r: _not_html(r) and bool(SQL_DUMP.search(r.text)), "SQL dump"),
    Probe("/db.sql", EXPOSED_BACKUP, lambda r: _not_html(r) and bool(SQL_DUMP.search(r.text)), "SQL dump"),
    Probe("/backup.zip", EXPOSED_BACKUP, lambda r: r.text.startswith("PK\x03\x04"), "ZIP archive"),
    Probe("/backup.tar.gz", EXPOSED_BACKUP, lambda r: "gzip" in r.content_type, "gzip archive"),
    Probe("/server-status", EXPOSED_ADMIN, lambda r: "Apache Server Status" in r.text, "Apache server-status page"),
    Probe("/phpinfo.php", EXPOSED_ADMIN, lambda r: "phpinfo()" in r.text and "PHP Version" in r.text, "phpinfo page"),
    Probe("/metrics", EXPOSED_ADMIN, lambda r: "# HELP " in r.text and "# TYPE " in r.text, "Prometheus metrics"),
    Probe("/actuator/env", EXPOSED_ADMIN, lambda r: isinstance(_json(r), dict) and "propertySources" in r.text, "Spring Boot actuator"),
    Probe("/swagger.json", EXPOSED_API_DOCS, _is_openapi, "OpenAPI document"),
    Probe("/openapi.json", EXPOSED_API_DOCS, _is_openapi, "OpenAPI document"),
    Probe("/api-docs/", EXPOSED_API_DOCS, _is_openapi, "Swagger UI"),
    Probe("/v3/api-docs", EXPOSED_API_DOCS, _is_openapi, "OpenAPI document"),
    Probe("/package.json", EXPOSED_MANIFEST, _is_manifest, "npm manifest"),
    Probe("/package-lock.json", EXPOSED_MANIFEST, _is_manifest, "npm lockfile"),
    Probe("/composer.lock", EXPOSED_MANIFEST, _is_manifest, "Composer lockfile"),
    Probe("/ftp/", DIRECTORY_LISTING, _is_listing, "directory index"),
    Probe("/backup/", DIRECTORY_LISTING, _is_listing, "directory index"),
    Probe("/uploads/", DIRECTORY_LISTING, _is_listing, "directory index"),
    Probe("/files/", DIRECTORY_LISTING, _is_listing, "directory index"),
)  # fmt: skip


class ExposureDetector(Detector):
    id = "exposure"
    name = "Exposed files and endpoints"
    kind = "passive"
    rules = (
        EXPOSED_VCS, EXPOSED_SECRETS, EXPOSED_BACKUP, EXPOSED_ADMIN, EXPOSED_API_DOCS,
        EXPOSED_SOURCE_MAP, EXPOSED_MANIFEST,
    )  # fmt: skip

    async def scan_origin(self, origin: str, ctx: ScanContext) -> Iterable[Finding]:
        soft404 = await ctx.soft404(origin)
        findings: list[Finding] = []
        for probe in PROBES:
            url = origin + probe.path
            if ctx.client.guard.excluded(url):
                continue
            try:
                response = await ctx.client.request("GET", url, follow_redirects=True)
            except RequestFailed:
                continue
            if response.status != 200 or (soft404 and soft404.matches(response)):
                continue
            if not probe.check(response):
                continue
            findings.append(
                probe.rule.finding(
                    url=url,
                    evidence=f"{probe.note} returned with status 200 and the expected content.",
                    exchange=response.exchange(),
                    reproduce=shell_join(["curl", "-i", url]),
                )
            )
        return findings

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        findings: list[Finding] = []
        scripts = sorted(ctx.crawl.scripts)
        ctx.truncated(
            "source map checks", len(scripts), ctx.limits.exposure_pages, "exposure_pages"
        )
        for script in scripts[: ctx.limits.exposure_pages]:
            response = await ctx.get_cached(script)
            if response is None or response.status != 200:
                continue
            match = SOURCE_MAP_COMMENT.search(response.text[-2000:])
            map_url = urljoin(script, match.group(1)) if match else script + ".map"
            if map_url.startswith("data:") or not ctx.client.guard.in_scope(map_url):
                continue
            try:
                map_response = await ctx.client.request("GET", map_url)
            except RequestFailed:
                continue
            data = _json(map_response) if map_response.status == 200 else None
            if isinstance(data, dict) and "mappings" in data and "sources" in data:
                sources = data.get("sources") or []
                findings.append(
                    EXPOSED_SOURCE_MAP.finding(
                        url=map_url,
                        evidence=f"Source map for {script} lists {len(sources)} original files, "
                        f"for example: {', '.join(map(str, sources[:3]))}",
                        exchange=map_response.exchange(),
                    )
                )
        return findings
