"""Core data model shared by the crawler, the detectors and the reporters."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from pydantic import BaseModel, ConfigDict, Field, computed_field, model_validator

from webprobe.redact import redact_body, redact_headers, redact_text

SCHEMA_VERSION = "1.0"


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    @classmethod
    def from_cvss(cls, score: float) -> Severity:
        """Map a CVSS base score to a severity using the CVSS v3 qualitative scale."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0:
            return cls.LOW
        return cls.INFO


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

# Default "security-severity" scores used in SARIF when no CVSS score is known.
SEVERITY_SCORE = {
    Severity.INFO: 0.0,
    Severity.LOW: 3.0,
    Severity.MEDIUM: 5.5,
    Severity.HIGH: 8.0,
    Severity.CRITICAL: 9.5,
}


class Confidence(StrEnum):
    TENTATIVE = "tentative"
    FIRM = "firm"


class ParamLocation(StrEnum):
    QUERY = "query"
    FORM = "form"
    JSON = "json"
    HASH = "hash"  # query string inside a client-side route: /#/search?q=


class InjectionPoint(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    location: ParamLocation


class RequestTemplate(BaseModel):
    """A request the scanner discovered and can replay with modified parameters."""

    model_config = ConfigDict(frozen=True)

    method: str = "GET"
    url: str  # scheme://host[:port]/path, without query string or fragment
    query: dict[str, str] = Field(default_factory=dict)
    form: dict[str, str] | None = None
    json_body: dict[str, Any] | None = None
    source: str = "crawler"

    @classmethod
    def from_url(cls, url: str, method: str = "GET", source: str = "crawler") -> RequestTemplate:
        parts = urlsplit(url)
        base = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        query = dict(parse_qsl(parts.query, keep_blank_values=True))
        return cls(method=method.upper(), url=base, query=query, source=source)

    @property
    def full_url(self) -> str:
        if not self.query:
            return self.url
        return f"{self.url}?{urlencode(self.query)}"

    def key(self) -> str:
        """Identity used to deduplicate endpoints: same method, path and parameter names."""
        names = sorted(self.query)
        body = sorted(self.form or {}) or sorted((self.json_body or {}).keys())
        return f"{self.method} {self.url} q={','.join(names)} b={','.join(body)}"

    def injection_points(self) -> list[InjectionPoint]:
        points = [InjectionPoint(name=n, location=ParamLocation.QUERY) for n in self.query]
        if self.form is not None:
            points += [InjectionPoint(name=n, location=ParamLocation.FORM) for n in self.form]
        if self.json_body is not None:
            points += [
                InjectionPoint(name=n, location=ParamLocation.JSON)
                for n, v in self.json_body.items()
                if isinstance(v, str | int | float) and not isinstance(v, bool)
            ]
        return points

    def value_of(self, point: InjectionPoint) -> str:
        if point.location is ParamLocation.QUERY:
            return self.query.get(point.name, "")
        if point.location is ParamLocation.FORM:
            return (self.form or {}).get(point.name, "")
        if point.location is ParamLocation.JSON:
            return str((self.json_body or {}).get(point.name, ""))
        return ""

    def with_value(self, point: InjectionPoint, value: str) -> RequestTemplate:
        if point.location is ParamLocation.QUERY:
            return self.model_copy(update={"query": {**self.query, point.name: value}})
        if point.location is ParamLocation.FORM:
            return self.model_copy(update={"form": {**(self.form or {}), point.name: value}})
        if point.location is ParamLocation.JSON:
            return self.model_copy(
                update={"json_body": {**(self.json_body or {}), point.name: value}}
            )
        raise ValueError(f"cannot inject into {point.location}")

    def to_curl(self) -> str:
        parts = ["curl", "-i", "-X", self.method, _shell_quote(self.full_url)]
        if self.form is not None:
            parts += ["--data", _shell_quote(urlencode(self.form))]
        elif self.json_body is not None:
            parts += [
                "-H",
                "'Content-Type: application/json'",
                "--data",
                _shell_quote(json.dumps(self.json_body)),
            ]
        return " ".join(parts)


def _shell_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def shell_join(args: list[str]) -> str:
    """A shell command line where every argument is single-quoted (safe to copy and paste)."""
    return " ".join(a if a.replace("-", "").isalnum() else _shell_quote(a) for a in args)


class Page(BaseModel):
    """A response the crawler fetched, kept for passive checks."""

    url: str
    status: int
    headers: list[tuple[str, str]]
    body: str
    content_type: str = ""

    def header(self, name: str) -> str | None:
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    def header_values(self, name: str) -> list[str]:
        name = name.lower()
        return [value for key, value in self.headers if key.lower() == name]

    @property
    def is_html(self) -> bool:
        return "html" in self.content_type


class HttpExchange(BaseModel):
    """A trimmed request/response pair attached to a finding as evidence."""

    method: str
    url: str
    request_body: str | None = None
    status: int | None = None
    response_headers: list[tuple[str, str]] = Field(default_factory=list)
    response_excerpt: str | None = None


class PackageRef(BaseModel):
    ecosystem: str  # OSV ecosystem name: npm, PyPI
    name: str
    version: str
    source: str  # lockfile path or URL of the script the version was read from
    line: int | None = None
    direct: bool | None = None


class Finding(BaseModel):
    rule_id: str
    detector: str
    title: str
    severity: Severity
    confidence: Confidence = Confidence.FIRM
    cwe: int | None = None
    owasp: str | None = None
    url: str
    method: str = "GET"
    parameter: str | None = None
    location: ParamLocation | None = None
    payload: str | None = None
    description: str
    remediation: str
    evidence: str = ""
    references: list[str] = Field(default_factory=list)
    exchange: HttpExchange | None = None
    reproduce: str | None = None
    package: PackageRef | None = None
    vuln_id: str | None = None
    aliases: list[str] = Field(default_factory=list)
    fixed_versions: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str | None = None

    @model_validator(mode="after")
    def _redact(self) -> Finding:
        """Mask session cookies, tokens and passwords in the evidence (see webprobe.redact)."""
        self.evidence = redact_text(self.evidence)
        if self.reproduce:
            self.reproduce = redact_text(self.reproduce)
        if self.exchange is not None:
            ex = self.exchange
            self.exchange = ex.model_copy(
                update={
                    "request_body": redact_body(ex.request_body) if ex.request_body else None,
                    "response_headers": redact_headers(ex.response_headers),
                    "response_excerpt": (
                        redact_text(ex.response_excerpt) if ex.response_excerpt else None
                    ),
                }
            )
        return self

    @computed_field  # type: ignore[prop-decorator]
    @property
    def fingerprint(self) -> str:
        """Stable identity across scans, used for deduplication, baselines and suppressions."""
        if self.package is not None:
            basis = (
                f"{self.rule_id}|{self.package.ecosystem}|{self.package.name}|"
                f"{self.package.version}|{self.vuln_id}"
            )
        else:
            basis = f"{self.rule_id}|{self.method}|{normalize_url(self.url)}|{self.parameter}"
        return hashlib.sha256(basis.encode()).hexdigest()[:16]


def normalize_url(url: str) -> str:
    """Lower-case scheme and host, drop default ports, keep only parameter names."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    port = parts.port
    if port and not (
        (parts.scheme == "http" and port == 80) or (parts.scheme == "https" and port == 443)
    ):
        host = f"{host}:{port}"
    names = sorted({k for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    query = "&".join(names)
    path = parts.path.rstrip("/") or "/"
    fragment = parts.fragment.split("?", 1)[0] if parts.fragment else ""
    out = f"{parts.scheme.lower()}://{host}{path}"
    if query:
        out += f"?{query}"
    if fragment:
        out += f"#{fragment}"
    return out


class DetectorRun(BaseModel):
    """What one check did during a scan, so "0 findings" can be told apart from "0 tested"."""

    requests: int = 0
    errors: int = 0
    findings: int = 0
    duration_seconds: float = 0.0
    crashed: bool = False


class ScanStats(BaseModel):
    requests: int = 0  # every request sent, by the HTTP client and by the browser
    browser_requests: int = 0
    pages: int = 0
    endpoints: int = 0
    injection_points: int = 0
    skipped_endpoints: int = 0  # discovered, but not tested in this scan mode
    duration_seconds: float = 0.0
    browser: bool = False
    errors: int = 0  # transport errors plus detector crashes
    mode: str = "standard"
    complete: bool = True  # False when the budget ran out or the scan stopped early
    detectors: dict[str, DetectorRun] = Field(default_factory=dict)


class ScanResult(BaseModel):
    schema_version: str = SCHEMA_VERSION
    scanner: str = "webprobe"
    scanner_version: str
    target: str
    kind: str = "web"  # "web" for a DAST scan, "deps" for a dependency scan
    started_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finished_at: datetime | None = None
    stats: ScanStats = Field(default_factory=ScanStats)
    endpoints: list[RequestTemplate] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)

    def counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts
