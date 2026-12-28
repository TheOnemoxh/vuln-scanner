"""SARIF 2.1.0 output for GitHub code scanning and other SARIF consumers."""

from __future__ import annotations

from typing import Any
from urllib.parse import quote, urlsplit

from webprobe import __version__
from webprobe.models import SEVERITY_SCORE, Finding, ScanResult, Severity
from webprobe.rules import RULES

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/TheOnemoxh/vuln-scanner"

LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def _rule(rule_id: str, findings: list[Finding]) -> dict[str, Any]:
    rule = RULES.get(rule_id)
    first = findings[0]
    worst = max(findings, key=lambda f: f.cvss_score or SEVERITY_SCORE[f.severity])
    tags = ["security"]
    cwe = (rule.cwe if rule else None) or first.cwe
    if cwe:
        tags.append(f"external/cwe/cwe-{cwe}")
    if first.owasp:
        tags.append(f"owasp-{first.owasp.split(' ')[0].lower()}")
    return {
        "id": rule_id,
        "name": "".join(part.capitalize() for part in rule_id.split("-")),
        "shortDescription": {"text": rule.title if rule else first.title},
        "fullDescription": {"text": rule.description if rule else first.description},
        "help": {
            "text": rule.remediation if rule else first.remediation,
            "markdown": (rule.remediation if rule else first.remediation)
            + "".join(f"\n\n- {ref}" for ref in (rule.references if rule else first.references)),
        },
        "helpUri": (rule.references[0] if rule and rule.references else INFO_URI),
        "defaultConfiguration": {"level": LEVEL[rule.severity if rule else first.severity]},
        "properties": {
            "tags": tags,
            "precision": "high",
            "problem.severity": LEVEL[worst.severity],
            "security-severity": f"{worst.cvss_score or SEVERITY_SCORE[worst.severity]:.1f}",
        },
    }


def web_artifact(url: str) -> str:
    """A relative artifact path for a web finding: ``host[_port]/path``.

    GitHub code scanning resolves every artifact URI against the repository checkout
    (``file:``) and rejects the whole upload when a result points at an ``http:`` URL. A web
    finding has no file in the repository, so it gets a stable relative path built from the URL;
    the full URL stays in the message, the logical location and ``properties.url``.
    """
    parts = urlsplit(url)
    host = parts.hostname or "target"
    if parts.port:
        host += f"_{parts.port}"
    path = parts.path.strip("/") or "index"
    return quote(f"{host}/{path}", safe="/._-~")


def _location(finding: Finding) -> dict[str, Any]:
    if finding.package is not None and not finding.url.startswith(("http://", "https://")):
        region = {"startLine": finding.package.line or 1}
        return {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.url},
                "region": region,
            }
        }
    return {
        "physicalLocation": {"artifactLocation": {"uri": web_artifact(finding.url)}},
        "logicalLocations": [
            {
                "kind": "resource",
                "fullyQualifiedName": f"{finding.method} {finding.url}"
                + (f" [{finding.parameter}]" if finding.parameter else ""),
            }
        ],
    }


def _message(finding: Finding) -> str:
    parts = [finding.title]
    if finding.url.startswith(("http://", "https://")):
        parts.append(f"{finding.method or 'GET'} {finding.url}.")
    if finding.parameter:
        parts.append(f"Parameter `{finding.parameter}` ({finding.location or 'n/a'}).")
    if finding.evidence:
        parts.append(finding.evidence.splitlines()[0][:500])
    return " ".join(parts)


def render(result: ScanResult) -> dict[str, Any]:
    by_rule: dict[str, list[Finding]] = {}
    for finding in result.findings:
        by_rule.setdefault(finding.rule_id, []).append(finding)
    rule_ids = sorted(by_rule)
    index = {rule_id: i for i, rule_id in enumerate(rule_ids)}
    results = []
    for finding in result.findings:
        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "ruleIndex": index[finding.rule_id],
            "level": LEVEL[finding.severity],
            "message": {"text": _message(finding)},
            "locations": [_location(finding)],
            "partialFingerprints": {"webprobe/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "url": finding.url,
            },
        }
        if finding.payload:
            entry["properties"]["payload"] = finding.payload
        if finding.vuln_id:
            entry["properties"]["vulnerability"] = finding.vuln_id
        results.append(entry)
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "webprobe",
                        "semanticVersion": __version__,
                        "informationUri": INFO_URI,
                        "rules": [_rule(r, by_rule[r]) for r in rule_ids],
                    }
                },
                "automationDetails": {"id": f"webprobe/{result.kind}/"},
                "invocations": [
                    {
                        "executionSuccessful": result.stats.complete,
                        "toolExecutionNotifications": [
                            {"level": "warning", "message": {"text": warning}}
                            for warning in result.warnings
                        ],
                        "startTimeUtc": result.started_at.isoformat(),
                        **(
                            {"endTimeUtc": result.finished_at.isoformat()}
                            if result.finished_at
                            else {}
                        ),
                    }
                ],
                "properties": {"target": result.target},
                "results": results,
            }
        ],
    }
