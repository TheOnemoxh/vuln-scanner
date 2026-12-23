"""Baselines and suppressions, so CI fails only on findings that are new and not accepted."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

import yaml
from pydantic import BaseModel, Field, model_validator

from webprobe.models import Finding, ScanResult, Severity


@dataclass
class Comparison:
    new: list[Finding] = field(default_factory=list)
    fixed: list[Finding] = field(default_factory=list)
    unchanged: list[Finding] = field(default_factory=list)


def compare(current: ScanResult, baseline: ScanResult) -> Comparison:
    before = {f.fingerprint: f for f in baseline.findings}
    now = {f.fingerprint: f for f in current.findings}
    return Comparison(
        new=[f for k, f in now.items() if k not in before],
        fixed=[f for k, f in before.items() if k not in now],
        unchanged=[f for k, f in now.items() if k in before],
    )


class Suppression(BaseModel):
    """One accepted finding. A reason and an expiry date are mandatory."""

    fingerprint: str | None = None
    rule: str | None = None
    url: str | None = None  # glob, e.g. http://localhost:3000/api/*
    parameter: str | None = None
    reason: str = Field(min_length=5)
    expires: date

    @model_validator(mode="after")
    def _has_matcher(self) -> Suppression:
        if not (self.fingerprint or self.rule):
            raise ValueError("a suppression needs a fingerprint or a rule")
        return self

    def matches(self, finding: Finding) -> bool:
        if self.fingerprint and self.fingerprint != finding.fingerprint:
            return False
        if self.rule and self.rule != finding.rule_id:
            return False
        if self.url and not fnmatch.fnmatch(finding.url, self.url):
            return False
        return not (self.parameter and self.parameter != finding.parameter)


class SuppressionFile(BaseModel):
    suppressions: list[Suppression] = Field(default_factory=list)

    @classmethod
    def load(cls, path: Path) -> SuppressionFile:
        data = yaml.safe_load(path.read_text()) or {}
        return cls.model_validate(data)


def apply_suppressions(
    result: ScanResult, file: SuppressionFile, today: date | None = None
) -> tuple[list[Finding], list[str]]:
    """Remove suppressed findings from ``result``. Returns (suppressed, warnings)."""
    today = today or datetime.now(UTC).date()  # UTC, so CI and laptops agree
    active = [s for s in file.suppressions if s.expires >= today]
    warnings = [
        f"suppression for {s.fingerprint or s.rule} expired on {s.expires}; the finding is reported again"
        for s in file.suppressions
        if s.expires < today
    ]
    kept: list[Finding] = []
    suppressed: list[Finding] = []
    for finding in result.findings:
        (suppressed if any(s.matches(finding) for s in active) else kept).append(finding)
    result.findings = kept
    return suppressed, warnings


def failing(findings: list[Finding], threshold: Severity | None) -> list[Finding]:
    if threshold is None:
        return []
    return [f for f in findings if f.severity.rank >= threshold.rank]
