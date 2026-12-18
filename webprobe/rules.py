"""Rule catalogue. Every finding is created from a rule, so reports stay consistent."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from webprobe.models import Confidence, Finding, Severity

OWASP_2021 = {
    "A01": "A01:2021 Broken Access Control",
    "A02": "A02:2021 Cryptographic Failures",
    "A03": "A03:2021 Injection",
    "A05": "A05:2021 Security Misconfiguration",
    "A06": "A06:2021 Vulnerable and Outdated Components",
}


@dataclass(frozen=True)
class Rule:
    id: str
    detector: str
    title: str
    severity: Severity
    cwe: int | None
    owasp: str | None
    description: str
    remediation: str
    references: tuple[str, ...] = field(default_factory=tuple)

    @property
    def owasp_name(self) -> str | None:
        return OWASP_2021.get(self.owasp) if self.owasp else None

    def finding(
        self,
        *,
        url: str,
        confidence: Confidence = Confidence.FIRM,
        severity: Severity | None = None,
        title: str | None = None,
        description: str | None = None,
        references: list[str] | None = None,
        **kwargs: Any,
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            detector=self.detector,
            title=title or self.title,
            severity=severity or self.severity,
            confidence=confidence,
            cwe=self.cwe,
            owasp=self.owasp_name,
            url=url,
            description=description or self.description,
            remediation=self.remediation,
            references=references if references is not None else list(self.references),
            **kwargs,
        )


RULES: dict[str, Rule] = {}


def register(*rules: Rule) -> None:
    for rule in rules:
        if rule.id in RULES and RULES[rule.id] != rule:
            raise ValueError(f"duplicate rule id {rule.id}")
        RULES[rule.id] = rule
