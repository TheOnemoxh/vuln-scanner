"""SQL injection: error-based, boolean-based and time-based checks.

Payloads only read or compare data. None of them write, update or delete anything.
"""

from __future__ import annotations

import html
import re
import statistics
from collections.abc import Iterable

import httpx

from webprobe.detectors.base import Detector, ScanContext, similarity
from webprobe.http import BudgetExceededError, Response
from webprobe.models import Confidence, Finding, InjectionPoint, RequestTemplate, Severity
from webprobe.rules import Rule
from webprobe.scope import OutOfScopeError

D = "sqli"
REFS = (
    "https://owasp.org/www-community/attacks/SQL_Injection",
    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
)
REMEDIATION = (
    "Use parameterized queries (prepared statements) or an ORM's query builder for every "
    "query that includes user input. Never build SQL by concatenating strings. Run the "
    "application with a database account that has only the permissions it needs."
)
DESCRIPTION = (
    "User input changes the structure of a SQL query. An attacker can read data they should "
    "not see (other users, password hashes), bypass login checks and, depending on the "
    "database, modify data or run commands."
)

SQLI_ERROR = Rule(
    "sqli-error", D, "SQL injection (error-based)", Severity.HIGH, 89, "A03",
    DESCRIPTION + " Here a quote character made the database return a syntax error.",
    REMEDIATION, REFS,
)  # fmt: skip
SQLI_BOOLEAN = Rule(
    "sqli-boolean", D, "SQL injection (boolean-based)", Severity.HIGH, 89, "A03",
    DESCRIPTION + " Here an always-true condition returned the normal page and an "
    "always-false condition returned a different one.",
    REMEDIATION, REFS,
)  # fmt: skip
SQLI_TIME = Rule(
    "sqli-time", D, "SQL injection (time-based blind)", Severity.HIGH, 89, "A03",
    DESCRIPTION + " Here a database sleep function delayed the response by exactly the "
    "requested time.",
    REMEDIATION, REFS,
)  # fmt: skip

DB_ERRORS: dict[str, list[re.Pattern[str]]] = {
    "SQLite": [
        re.compile(r"SQLITE_ERROR"),
        re.compile(r"sqlite3\.OperationalError"),
        re.compile(r"unrecognized token: "),
        re.compile(r"near \\?\"[^\"\\]*\\?\": syntax error"),
        re.compile(r"SQLite/JDBCDriver|System\.Data\.SQLite\.SQLiteException"),
    ],
    "PostgreSQL": [
        re.compile(r"syntax error at or near \""),
        re.compile(r"unterminated quoted string at or near"),
        re.compile(r"PG::SyntaxError|psycopg2?\.errors\.|org\.postgresql\.util\.PSQLException"),
        re.compile(r"invalid input syntax for (?:type )?integer"),
    ],
    "MySQL": [
        re.compile(r"You have an error in your SQL syntax"),
        re.compile(r"Warning: mysqli?_"),
        re.compile(r"MySqlException|com\.mysql\.jdbc|SQLSTATE\[42000\]"),
        re.compile(r"check the manual that (?:corresponds to|fits) your (?:MySQL|MariaDB) server version"),
    ],
    "Microsoft SQL Server": [
        re.compile(r"Unclosed quotation mark after the character string"),
        re.compile(r"Incorrect syntax near"),
        re.compile(r"System\.Data\.SqlClient\.SqlException|Microsoft OLE DB Provider for SQL Server"),
    ],
    "Oracle": [
        re.compile(r"\bORA-0\d{4}\b"),
        re.compile(r"quoted string not properly terminated"),
    ],
    "Generic": [
        re.compile(r"SequelizeDatabaseError"),
        re.compile(r"sequelize/lib/dialects/\w+/query\.js"),
        re.compile(r"node_modules/(?:mysql2?|pg|sqlite3|better-sqlite3|tedious)/lib/"),
        re.compile(r"sqlalchemy\.exc\.\w+Error|django\.db\.utils\.\w+Error|java\.sql\.SQLException"),
        re.compile(r"SQL syntax.*?error", re.IGNORECASE),
    ],
}  # fmt: skip

ERROR_PAYLOADS = ("'", '"', "')", "\\")

SLEEP_PAYLOADS = {
    "MySQL": ("' AND SLEEP({d})-- -", " AND SLEEP({d})"),
    "PostgreSQL": ("' AND 1=(SELECT 1 FROM pg_sleep({d}))-- -", " AND 1=(SELECT 1 FROM pg_sleep({d}))"),
    "Microsoft SQL Server": ("'; WAITFOR DELAY '0:0:{d}'-- -", "; WAITFOR DELAY '0:0:{d}'-- -"),
}  # fmt: skip


def match_db_error(text: str) -> tuple[str, str] | None:
    for database, patterns in DB_ERRORS.items():
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                return database, match.group(0)
    return None


def _strip(text: str, *payloads: str) -> str:
    for payload in payloads:
        for variant in {payload, html.escape(payload), html.escape(payload, quote=False)}:
            if variant:
                text = text.replace(variant, "")
    return text


def _boolean_pairs(value: str) -> list[tuple[str, str, str, str]]:
    """(true payload, false payload, confirming true, confirming false)."""
    pairs = [
        (f"{value}' AND '7'='7", f"{value}' AND '7'='8", f"{value}' AND '3'='3", f"{value}' AND '3'='4"),
        (f"{value}' AND 7=7-- -", f"{value}' AND 7=8-- -", f"{value}' AND 3=3-- -", f"{value}' AND 3=4-- -"),
        (f"{value}') AND ('7'='7", f"{value}') AND ('7'='8", f"{value}') AND ('3'='3", f"{value}') AND ('3'='4"),
    ]  # fmt: skip
    if re.fullmatch(r"-?\d+", value or ""):
        pairs.insert(
            0, (f"{value} AND 7=7", f"{value} AND 7=8", f"{value} AND 3=3", f"{value} AND 3=4")
        )
    return pairs


class SqliDetector(Detector):
    id = "sqli"
    name = "SQL injection"
    kind = "active"
    rules = (SQLI_ERROR, SQLI_BOOLEAN, SQLI_TIME)

    async def scan_endpoint(self, template: RequestTemplate, ctx: ScanContext) -> Iterable[Finding]:
        baseline = await ctx.baseline(template)
        if baseline is None:
            return []
        findings: list[Finding] = []
        for point in template.injection_points():
            try:
                finding = await self._error_based(template, point, baseline, ctx)
                finding = finding or await self._boolean_based(template, point, baseline, ctx)
                if finding is None and ctx.options.time_based:
                    finding = await self._time_based(template, point, ctx)
            except BudgetExceededError:
                raise
            except (httpx.HTTPError, OutOfScopeError):
                continue
            if finding is not None:
                findings.append(finding)
        return findings

    async def _send(self, ctx: ScanContext, template: RequestTemplate) -> Response:
        return await ctx.client.send(template)

    async def _error_based(
        self, template: RequestTemplate, point: InjectionPoint, baseline: Response, ctx: ScanContext
    ) -> Finding | None:
        if match_db_error(baseline.text):
            return None  # the normal page already shows a database error; nothing to compare
        original = template.value_of(point)
        for suffix in ERROR_PAYLOADS:
            attack = template.with_value(point, original + suffix)
            response = await self._send(ctx, attack)
            hit = match_db_error(response.text)
            if hit is None:
                continue
            database, message = hit
            return SQLI_ERROR.finding(
                url=template.url,
                method=template.method,
                parameter=point.name,
                location=point.location,
                payload=original + suffix,
                evidence=f"{database} error message after appending {suffix!r}: {message}. "
                "The unmodified request shows no database error.",
                exchange=response.exchange(message),
                reproduce=attack.to_curl(),
            )
        return None

    async def _boolean_based(
        self, template: RequestTemplate, point: InjectionPoint, baseline: Response, ctx: ScanContext
    ) -> Finding | None:
        again = await self._send(ctx, template)
        if again.status != baseline.status or similarity(again.text, baseline.text) < 0.98:
            return None  # the page changes on its own; boolean comparison would be guesswork
        original = template.value_of(point)
        for true_p, false_p, true_c, false_c in _boolean_pairs(original):
            outcome = await self._compare(template, point, baseline, true_p, false_p, ctx)
            if outcome is None:
                continue
            confirm = await self._compare(template, point, baseline, true_c, false_c, ctx)
            if confirm is None:
                continue
            true_response, false_response = outcome
            attack = template.with_value(point, true_p)
            return SQLI_BOOLEAN.finding(
                url=template.url,
                method=template.method,
                parameter=point.name,
                location=point.location,
                payload=f"{true_p}  /  {false_p}",
                evidence=(
                    f"True condition: status {true_response.status}, "
                    f"{similarity(_strip(true_response.text, true_p), baseline.text):.0%} similar "
                    f"to the normal page. False condition: status {false_response.status}, "
                    f"{similarity(_strip(false_response.text, false_p), baseline.text):.0%} similar. "
                    "Confirmed with a second pair of conditions."
                ),
                exchange=false_response.exchange(),
                reproduce=attack.to_curl(),
            )
        return None

    async def _compare(
        self,
        template: RequestTemplate,
        point: InjectionPoint,
        baseline: Response,
        true_payload: str,
        false_payload: str,
        ctx: ScanContext,
    ) -> tuple[Response, Response] | None:
        true_response = await self._send(ctx, template.with_value(point, true_payload))
        true_text = _strip(true_response.text, true_payload)
        if true_response.status != baseline.status or similarity(true_text, baseline.text) < 0.95:
            return None
        false_response = await self._send(ctx, template.with_value(point, false_payload))
        false_text = _strip(false_response.text, false_payload)
        differs = (
            false_response.status != true_response.status or similarity(false_text, true_text) < 0.9
        )
        return (true_response, false_response) if differs else None

    async def _time_based(
        self, template: RequestTemplate, point: InjectionPoint, ctx: ScanContext
    ) -> Finding | None:
        delay = ctx.options.time_delay
        samples = [(await self._send(ctx, template)).elapsed for _ in range(3)]
        normal = max(samples)
        jitter = statistics.pstdev(samples)
        if jitter > delay / 2:
            return None  # too noisy to measure reliably
        original = template.value_of(point)
        numeric = bool(re.fullmatch(r"-?\d+", original or ""))
        for database, (string_form, number_form) in SLEEP_PAYLOADS.items():
            forms = [string_form] + ([number_form] if numeric else [])
            for form in forms:
                timings: list[float] = []
                for seconds in (delay, delay * 2, 0):
                    payload = original + form.format(d=_fmt(seconds))
                    response = await self._send(ctx, template.with_value(point, payload))
                    timings.append(response.elapsed)
                    expected = seconds * 0.85
                    if seconds and response.elapsed - normal < expected:
                        break
                    if not seconds and response.elapsed > normal + delay * 0.5:
                        break
                else:
                    payload = original + form.format(d=_fmt(delay))
                    attack = template.with_value(point, payload)
                    return SQLI_TIME.finding(
                        url=template.url,
                        method=template.method,
                        parameter=point.name,
                        location=point.location,
                        payload=payload,
                        confidence=Confidence.FIRM,
                        evidence=(
                            f"{database}-style sleep. Normal response time up to {normal:.2f}s; "
                            f"sleep({_fmt(delay)}) took {timings[0]:.2f}s, "
                            f"sleep({_fmt(delay * 2)}) took {timings[1]:.2f}s, "
                            f"sleep(0) took {timings[2]:.2f}s."
                        ),
                        reproduce=attack.to_curl(),
                    )
        return None


def _fmt(seconds: float) -> str:
    return str(int(seconds)) if float(seconds).is_integer() else f"{seconds:g}"
