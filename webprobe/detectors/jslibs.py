"""Client-side JavaScript libraries: identify name and version, then look up known CVEs."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass

import httpx

from webprobe.detectors.base import Detector, ScanContext
from webprobe.models import Finding, PackageRef
from webprobe.sca.scanner import VULNERABLE_DEPENDENCY, findings_for

V = r"(\d+\.\d+\.\d+(?:-[\w.]+)?)"


@dataclass(frozen=True)
class Fingerprint:
    package: str  # npm package name, as known to OSV
    filename: re.Pattern[str] | None
    content: tuple[re.Pattern[str], ...]


FINGERPRINTS = (
    Fingerprint("jquery", re.compile(rf"jquery[.-]{V}(?:\.slim)?(?:\.min)?\.js$"),
                (re.compile(rf"/\*!\s*jQuery v{V}"), re.compile(rf"jQuery JavaScript Library v{V}"))),
    Fingerprint("jquery-ui", re.compile(rf"jquery-ui[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"jQuery UI - v{V}"),)),
    Fingerprint("jquery-migrate", None, (re.compile(rf"jQuery Migrate - v{V}"), re.compile(rf"jQuery Migrate v{V}"))),
    Fingerprint("angular", re.compile(rf"angular[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"@license AngularJS v{V}"),)),
    Fingerprint("bootstrap", re.compile(rf"bootstrap[.-]{V}(?:\.bundle)?(?:\.min)?\.js$"), (re.compile(rf"Bootstrap v{V}"),)),
    Fingerprint("lodash", re.compile(rf"lodash[.-]{V}(?:\.min)?\.js$"),
                (re.compile(rf"@license\s+(?:lodash|Lodash) (?:lodash\.com/license \| )?.*?{V}"), re.compile(rf"lodash.{{0,400}}VERSION\s*=\s*['\"]{V}['\"]", re.S))),
    Fingerprint("moment", re.compile(rf"moment[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"//! version : {V}"),)),
    Fingerprint("handlebars", re.compile(rf"handlebars[.-]v?{V}(?:\.min)?\.js$"), (re.compile(rf"@license handlebars v{V}", re.I),)),
    Fingerprint("vue", re.compile(rf"vue[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"Vue\.js v{V}"),)),
    Fingerprint("dompurify", re.compile(rf"purify[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"@license DOMPurify {V}"),)),
    Fingerprint("underscore", re.compile(rf"underscore[.-]{V}(?:\.min)?\.js$"), (re.compile(rf"Underscore\.js {V}"),)),
    Fingerprint("knockout", None, (re.compile(rf"Knockout JavaScript library v{V}"),)),
)  # fmt: skip


def identify(url: str, text: str | None) -> list[PackageRef]:
    found: dict[str, PackageRef] = {}
    path = url.split("?", 1)[0]
    head = (text or "")[:4000]
    for fp in FINGERPRINTS:
        version = None
        how = ""
        for pattern in fp.content:
            match = pattern.search(head)
            if match:
                version, how = match.group(1), "banner comment"
                break
        if version is None and fp.filename is not None:
            match = fp.filename.search(path)
            if match:
                version, how = match.group(1), "file name"
        if version:
            found[fp.package] = PackageRef(
                ecosystem="npm", name=fp.package, version=version, source=f"{url} ({how})"
            )
    return list(found.values())


class JsLibrariesDetector(Detector):
    id = "js-libs"
    name = "Vulnerable JavaScript libraries"
    kind = "sca"
    rules = (VULNERABLE_DEPENDENCY,)

    async def scan_site(self, ctx: ScanContext) -> Iterable[Finding]:
        packages: list[tuple[str, PackageRef]] = []
        scripts = sorted(ctx.crawl.scripts)
        ctx.truncated("JavaScript library checks", len(scripts), ctx.limits.scripts, "scripts")
        for script in scripts[: ctx.limits.scripts]:
            response = await ctx.get_cached(script)
            text = response.text if response is not None and response.status == 200 else None
            for package in identify(script, text):
                packages.append((script, package))
        if not packages or ctx.osv is None:
            return []
        try:
            results = await ctx.osv.lookup([p for _, p in packages])
        except (httpx.HTTPError, OSError) as exc:
            ctx.warnings.append(f"OSV lookup failed, JavaScript libraries were not checked: {exc}")
            return []
        findings: list[Finding] = []
        for (script, package), records in zip(packages, results, strict=True):
            for finding in findings_for(package, records, script):
                finding.detector = self.id
                findings.append(finding)
        return findings
