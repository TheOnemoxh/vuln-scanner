"""Turn OSV records into findings, with severity, fix versions and deduplicated aliases."""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any

from webprobe.models import Finding, PackageRef, Severity
from webprobe.rules import Rule, register
from webprobe.sca import lockfiles
from webprobe.sca.cvss import base_score
from webprobe.sca.osv import VulnerabilitySource
from webprobe.sca.versions import fixed_versions, normalize_name, parse

VULNERABLE_DEPENDENCY = Rule(
    "vulnerable-dependency",
    "sca",
    "Dependency with a known vulnerability",
    Severity.MEDIUM,
    1395,
    "A06",
    "A third-party package in use has a publicly known vulnerability.",
    "Upgrade the package to a fixed version. If no fix exists, check whether the vulnerable "
    "code path is reachable and consider replacing the package.",
    ("https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/",),
)
register(VULNERABLE_DEPENDENCY)

DB_SEVERITY = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MODERATE": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}


def severity_of(record: dict[str, Any]) -> tuple[Severity, float | None, str | None]:
    best: tuple[float, str] | None = None
    for entry in record.get("severity") or []:
        if entry.get("type") in ("CVSS_V3", "CVSS_V3_1"):
            score = base_score(entry.get("score", ""))
            if score is not None and (best is None or score > best[0]):
                best = (score, entry["score"])
    if best is not None:
        return Severity.from_cvss(best[0]), best[0], best[1]
    label = str((record.get("database_specific") or {}).get("severity", "")).upper()
    if label in DB_SEVERITY:
        return DB_SEVERITY[label], None, None
    if record.get("id", "").startswith("MAL-"):
        return Severity.CRITICAL, None, None
    return Severity.MEDIUM, None, None


def _cwe(record: dict[str, Any]) -> int | None:
    for cwe in (record.get("database_specific") or {}).get("cwe_ids") or []:
        match = re.fullmatch(r"CWE-(\d+)", str(cwe))
        if match:
            return int(match.group(1))
    return None


def display_id(record: dict[str, Any]) -> str:
    cves = [a for a in record.get("aliases") or [] if a.startswith("CVE-")]
    return cves[0] if cves else str(record["id"])


def next_fix(package: PackageRef, fixes: list[str]) -> str | None:
    """The smallest fixed version above the installed one (the cheapest upgrade)."""
    try:
        current = parse(package.ecosystem, package.version)
    except ValueError:
        return fixes[0] if fixes else None
    for fix in fixes:
        try:
            if parse(package.ecosystem, fix) > current:
                return fix
        except ValueError:
            continue
    return fixes[-1] if fixes else None


def findings_for(package: PackageRef, records: list[dict[str, Any]], url: str) -> list[Finding]:
    findings: list[Finding] = []
    seen: set[str] = set()
    # Prefer GHSA records (richest metadata), then the rest, and skip aliases already reported.
    for record in sorted(records, key=lambda r: (not r["id"].startswith("GHSA-"), r["id"])):
        ids = {record["id"], *(record.get("aliases") or [])}
        if ids & seen:
            continue
        seen |= ids
        severity, score, vector = severity_of(record)
        name = normalize_name(package.ecosystem, package.name)
        affected = [
            a
            for a in record.get("affected") or []
            if normalize_name(package.ecosystem, (a.get("package") or {}).get("name", "")) == name
        ]
        fixes = fixed_versions(affected, package.ecosystem)
        summary = record.get("summary") or (record.get("details") or "").split("\n", 1)[0][:160]
        vuln = display_id(record)
        target = next_fix(package, fixes)
        remediation = (
            f"Upgrade {package.name} to {target} or later"
            + (f" (fixed in {', '.join(fixes)})." if len(fixes) > 1 else ".")
            if target
            else "No fixed version is published. Evaluate whether the vulnerable feature is "
            "used and consider an alternative package."
        )
        references = [f"https://osv.dev/vulnerability/{record['id']}"]
        references += [r["url"] for r in record.get("references") or [] if r.get("url")][:4]
        finding = VULNERABLE_DEPENDENCY.finding(
            url=url,
            title=f"{package.name}@{package.version}: {vuln}"
            + (f" {summary}" if summary and summary != vuln else ""),
            severity=severity,
            description=(record.get("details") or summary or VULNERABLE_DEPENDENCY.description)[
                :2000
            ],
            references=references,
            evidence=f"{package.ecosystem} package {package.name} {package.version} is affected by "
            f"{vuln} ({record['id']}).",
            package=package,
            vuln_id=vuln,
            aliases=sorted(ids - {vuln}),
            fixed_versions=fixes,
            cvss_score=score,
            cvss_vector=vector,
        )
        finding.remediation = remediation
        if (cwe := _cwe(record)) is not None:
            finding.cwe = cwe
        findings.append(finding)
    return findings


async def scan_packages(
    packages: list[PackageRef], source: VulnerabilitySource, url_for: dict[str, str] | None = None
) -> list[Finding]:
    unique = list({(p.ecosystem, p.name, p.version, p.source): p for p in packages}.values())
    results = await source.lookup(unique)
    findings: list[Finding] = []
    for package, records in zip(unique, results, strict=True):
        url = (url_for or {}).get(package.source, package.source)
        findings += findings_for(package, records, url)
    return findings


async def scan_path(
    root: Path, source: VulnerabilitySource
) -> tuple[list[Finding], list[Path], int]:
    files = await asyncio.to_thread(lambda: list(lockfiles.discover(root)))
    base = root if await asyncio.to_thread(root.is_dir) else root.parent
    packages: list[PackageRef] = []
    for path in files:
        for package in await asyncio.to_thread(lockfiles.read, path):
            try:
                relative = path.relative_to(base)
            except ValueError:
                relative = path
            packages.append(package.model_copy(update={"source": relative.as_posix()}))
    findings = await scan_packages(packages, source)
    return findings, files, len(packages)
