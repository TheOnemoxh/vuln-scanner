"""Command line interface."""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Annotated, Any

import httpx
import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from webprobe import __version__, detectors
from webprobe import report as reports
from webprobe.baseline import (
    Comparison,
    SuppressionFile,
    apply_suppressions,
    compare,
    failing,
)
from webprobe.detectors.base import ScanOptions
from webprobe.engine import LoginFailedError, Scanner
from webprobe.har import HarRecorder
from webprobe.http import current_detector
from webprobe.models import ScanResult, ScanStats, Severity
from webprobe.rules import RULES
from webprobe.sca.osv import OfflineDb, OsvApi, VulnerabilitySource
from webprobe.sca.scanner import scan_path
from webprobe.scope import OutOfScopeError, Scope
from webprobe.store import DEFAULT_DB, History

app = typer.Typer(
    help="Webprobe: web vulnerability scanner for applications you own or are authorized to test.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console(stderr=True)

COLORS = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _split(values: list[str] | None) -> list[str]:
    return [v.strip() for value in values or [] for v in value.split(",") if v.strip()]


def _formats(values: list[str] | None, default: list[str]) -> list[str]:
    fmts = _split(values) or default
    unknown = sorted(set(fmts) - set(reports.FORMATS))
    if unknown:
        raise typer.BadParameter(
            f"unknown formats: {', '.join(unknown)} (choose from {', '.join(reports.FORMATS)})",
            param_hint="--format",
        )
    return fmts


class JsonFormatter(logging.Formatter):
    """One JSON object per line, with the running check, for log shippers and CI."""

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, Any] = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "check": current_detector.get(),
            "message": record.getMessage(),
        }
        if record.exc_info:
            entry["error"] = self.formatException(record.exc_info)
        return json.dumps(entry, ensure_ascii=False)


def _configure_logging(verbose: bool, log_file: Path | None, log_format: str) -> None:
    handler: logging.Handler
    if log_file is not None:
        log_file.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_file, encoding="utf-8")
    else:
        handler = logging.StreamHandler()
    if log_format == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.DEBUG if verbose or log_file is not None else logging.WARNING)
    for noisy in ("httpx", "httpcore", "asyncio"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _parse_headers(values: list[str] | None) -> dict[str, str]:
    headers = {}
    for value in values or []:
        name, sep, content = value.partition(":")
        if not sep or not name.strip():
            raise typer.BadParameter(
                f"expected 'Name: value', got {value!r}", param_hint="--header"
            )
        headers[name.strip()] = content.strip()
    return headers


def _user_error(message: str) -> typer.Exit:
    console.print(f"[bold red]Error:[/] {escape(message)}")
    return typer.Exit(2)


def _load_scope(path: Path | None, overrides: dict[str, Any], headers: dict[str, str]) -> Scope:
    """Read the scope file and apply the command line options, validating the result."""
    try:
        data = Scope.load(path).model_dump()
        data.update({k: v for k, v in overrides.items() if v is not None})
        if headers:
            data["auth"]["headers"] = data["auth"]["headers"] | headers
        return Scope.model_validate(data)
    except yaml.YAMLError as exc:
        raise _user_error(f"{path} is not valid YAML: {exc}") from exc
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in err['loc']) or 'scope'}: {err['msg']}"
            for err in exc.errors()
        )
        raise _user_error(f"invalid scope: {problems}") from exc
    except (ValueError, OSError) as exc:
        raise _user_error(str(exc)) from exc


def _osv_source(offline_db: Path | None, no_osv: bool) -> VulnerabilitySource | None:
    if no_osv:
        return None
    if offline_db is not None:
        if not offline_db.exists():
            raise typer.BadParameter(f"{offline_db} does not exist; run `webprobe osv-sync` first")
        return OfflineDb(offline_db)
    return OsvApi()


def _print_summary(result: ScanResult, comparison: Comparison | None) -> None:
    table = Table(
        title=f"{len(result.findings)} findings for {escape(result.target)}", title_justify="left"
    )
    table.add_column("Severity")
    table.add_column("Conf.")
    table.add_column("Finding")
    table.add_column("Where", overflow="fold")
    new = {f.fingerprint for f in comparison.new} if comparison else set()
    for finding in result.findings:
        where = escape(finding.url + (f"  [{finding.parameter}]" if finding.parameter else ""))
        mark = " [bold magenta]NEW[/]" if finding.fingerprint in new else ""
        table.add_row(
            f"[{COLORS[finding.severity]}]{finding.severity.value}[/]",
            finding.confidence.value,
            escape(finding.title) + mark,
            where,
        )
    console.print(table)
    counts = result.counts()
    console.print(
        "  ".join(f"[{COLORS[s]}]{counts[s]} {s.value}[/]" for s in reversed(list(Severity)))
    )
    if comparison is not None:
        console.print(
            f"Baseline: {len(comparison.new)} new, {len(comparison.fixed)} fixed, "
            f"{len(comparison.unchanged)} unchanged"
        )
    for warning in result.warnings:
        console.print(f"[yellow]warning:[/] {escape(warning)}")


def _finish(
    result: ScanResult,
    *,
    formats: list[str],
    output_dir: Path,
    baseline: Path | None,
    ignore_file: Path | None,
    fail_on: Severity | None,
    history: bool,
    history_db: Path,
) -> None:
    try:
        if ignore_file is not None and ignore_file.exists():
            suppressed, warnings = apply_suppressions(result, SuppressionFile.load(ignore_file))
            result.warnings += warnings
            if suppressed:
                console.print(f"{len(suppressed)} findings suppressed by {ignore_file}")
        comparison = compare(result, reports.load(baseline)) if baseline is not None else None
    except (ValidationError, yaml.YAMLError, ValueError, OSError) as exc:
        raise _user_error(f"could not read the suppressions file or the baseline: {exc}") from exc
    written = reports.write(result, formats, output_dir, comparison=comparison)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(reports.render(result, "md", comparison))
    if history:
        with History(history_db) as store:
            scan_id = store.save(result)
        console.print(f"Saved as scan #{scan_id} in {history_db}")
    _print_summary(result, comparison)
    for path in written:
        console.print(f"Report: {path}")
    candidates = comparison.new if comparison is not None else result.findings
    blocking = failing(candidates, fail_on)
    if blocking:
        console.print(
            f"[bold red]{len(blocking)} finding(s) at or above {fail_on.value if fail_on else ''}"
            f"{' that are new' if comparison else ''}: failing[/]"
        )
        raise typer.Exit(1)


FormatOpt = Annotated[
    list[str] | None,
    typer.Option(
        "--format", "-f", help="Report formats: html, json, sarif, md (repeat or comma-separate)."
    ),
]
OutputOpt = Annotated[Path, typer.Option("--output-dir", "-o", help="Where to write reports.")]
BaselineOpt = Annotated[
    Path | None, typer.Option(help="Earlier JSON report; only new findings count for --fail-on.")
]
IgnoreOpt = Annotated[
    Path | None, typer.Option(help="Suppressions file (reason and expiry required).")
]
FailOpt = Annotated[
    Severity | None,
    typer.Option(help="Exit with code 1 if findings at or above this severity exist."),
]
HistoryOpt = Annotated[bool, typer.Option(help="Save the result in the local scan history.")]
HistoryDbOpt = Annotated[Path, typer.Option(help="History database.")]


@app.command()
def scan(
    target: Annotated[str, typer.Argument(help="Base URL, e.g. http://localhost:3000")],
    scope_file: Annotated[
        Path | None, typer.Option("--scope", "-s", help="Scope file (YAML).")
    ] = None,
    i_have_permission: Annotated[
        bool,
        typer.Option(
            "--i-have-permission",
            help="Confirm you are authorized to test non-local hosts in the scope file.",
        ),
    ] = False,
    checks: Annotated[
        list[str] | None, typer.Option("--checks", "-c", help="Only run these checks.")
    ] = None,
    skip: Annotated[
        list[str] | None, typer.Option("--skip", help="Do not run these checks.")
    ] = None,
    browser: Annotated[
        bool, typer.Option(help="Use headless Chromium (SPA crawl, DOM XSS, confirmation).")
    ] = True,
    time_based: Annotated[
        bool, typer.Option(help="Run time-based blind SQL injection tests.")
    ] = True,
    rate: Annotated[float | None, typer.Option(help="Requests per second.")] = None,
    max_requests: Annotated[int | None, typer.Option(help="Stop after this many requests.")] = None,
    max_pages: Annotated[int | None, typer.Option(help="Crawl at most this many pages.")] = None,
    depth: Annotated[int | None, typer.Option(help="Crawl depth.")] = None,
    concurrency: Annotated[int | None, typer.Option(help="Parallel requests.")] = None,
    mode: Annotated[
        str | None,
        typer.Option(
            help="safe (GET/HEAD/OPTIONS only), standard (adds POST; default) or aggressive "
            "(adds PUT/PATCH/DELETE; needs --allow-state-changes)."
        ),
    ] = None,
    allow_state_changes: Annotated[
        bool | None,
        typer.Option(
            "--allow-state-changes", help="Allow requests that may change data (aggressive mode)."
        ),
    ] = None,
    header: Annotated[
        list[str] | None,
        typer.Option("--header", "-H", help="Extra request header, 'Name: value' (repeatable)."),
    ] = None,
    proxy: Annotated[
        str | None, typer.Option(help="Send traffic through this proxy, e.g. Burp or ZAP.")
    ] = None,
    ca_bundle: Annotated[
        Path | None, typer.Option(help="PEM file with extra certificate authorities.")
    ] = None,
    insecure: Annotated[
        bool | None, typer.Option("--insecure", help="Do not verify TLS certificates.")
    ] = None,
    time_delay: Annotated[
        float, typer.Option(help="Seconds of delay used by time-based SQL injection payloads.")
    ] = 2.0,
    redact: Annotated[
        bool, typer.Option(help="Mask secrets (tokens, cookies, passwords) in reports.")
    ] = True,
    har: Annotated[
        Path | None, typer.Option(help="Save all HTTP traffic of the scan as a HAR file.")
    ] = None,
    offline_db: Annotated[
        Path | None, typer.Option(help="Use an offline OSV database for JavaScript library CVEs.")
    ] = None,
    no_osv: Annotated[bool, typer.Option("--no-osv", help="Do not look up library CVEs.")] = False,
    formats: FormatOpt = None,
    output_dir: OutputOpt = Path("reports"),
    baseline: BaselineOpt = None,
    ignore_file: IgnoreOpt = Path(".webprobe-ignore.yml"),
    fail_on: FailOpt = None,
    history: HistoryOpt = True,
    history_db: HistoryDbOpt = DEFAULT_DB,
    verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False,
    log_file: Annotated[Path | None, typer.Option(help="Write debug logs to this file.")] = None,
    log_format: Annotated[str, typer.Option(help="Log format: text or json.")] = "text",
) -> None:
    """Crawl a web application and test it for vulnerabilities."""
    if log_format not in ("text", "json"):
        raise typer.BadParameter("choose text or json", param_hint="--log-format")
    if not 0 < time_delay <= 30:
        raise typer.BadParameter("must be between 0 and 30 seconds", param_hint="--time-delay")
    _configure_logging(verbose, log_file, log_format)
    scope = _load_scope(
        scope_file,
        {
            "rate_limit": rate,
            "max_requests": max_requests,
            "max_pages": max_pages,
            "max_depth": depth,
            "concurrency": concurrency,
            "mode": mode,
            "allow_state_changes": allow_state_changes,
            "proxy": proxy,
            "ca_bundle": str(ca_bundle) if ca_bundle else None,
            "insecure": insecure,
            "permission_acknowledged": i_have_permission,
        },
        _parse_headers(header),
    )
    try:
        selected = detectors.select(_split(checks), _split(skip))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    fmts = _formats(formats, ["html", "json"])
    osv = _osv_source(offline_db, no_osv)
    options = ScanOptions(
        time_based=time_based, time_delay=time_delay, browser=browser, redact=redact
    )
    recorder = HarRecorder() if har is not None else None

    async def run() -> ScanResult:
        with console.status("Starting…") as status:
            scanner = Scanner(
                scope,
                selected,
                options=options,
                osv=osv,
                progress=lambda stage, detail: status.update(f"[bold]{stage}[/] {detail}"),
                observers=[recorder.observe] if recorder else None,
            )
            try:
                return await scanner.run(target)
            finally:
                if isinstance(osv, OsvApi):
                    await osv.aclose()
                elif isinstance(osv, OfflineDb):
                    osv.close()

    try:
        result = asyncio.run(run())
    except OutOfScopeError as exc:
        console.print(f"[bold red]Refusing to scan:[/] {escape(str(exc))}")
        raise typer.Exit(2) from exc
    except LoginFailedError as exc:
        raise _user_error(str(exc)) from exc
    if recorder is not None and har is not None:
        console.print(f"Traffic: {recorder.save(har)} ({len(recorder.entries)} requests)")
    _finish(
        result,
        formats=fmts,
        output_dir=output_dir,
        baseline=baseline,
        ignore_file=ignore_file,
        fail_on=fail_on,
        history=history,
        history_db=history_db,
    )


@app.command()
def deps(
    path: Annotated[
        Path, typer.Argument(help="Project directory or lockfile.", exists=True)
    ] = Path("."),
    offline_db: Annotated[Path | None, typer.Option(help="Use an offline OSV database.")] = None,
    formats: FormatOpt = None,
    output_dir: OutputOpt = Path("reports"),
    baseline: BaselineOpt = None,
    ignore_file: IgnoreOpt = Path(".webprobe-ignore.yml"),
    fail_on: FailOpt = None,
    history: HistoryOpt = False,
    history_db: HistoryDbOpt = DEFAULT_DB,
) -> None:
    """Check lockfiles (npm, yarn, pip, poetry, uv, pipenv) for known vulnerabilities."""
    fmts = _formats(formats, ["html", "json"])
    source = _osv_source(offline_db, False)
    if source is None:  # pragma: no cover - _osv_source only returns None for no_osv
        raise typer.Exit(2)

    async def run() -> ScanResult:
        result = ScanResult(scanner_version=__version__, target=str(path), kind="deps")
        loop = asyncio.get_running_loop()
        started = loop.time()
        with console.status("Looking up dependencies in OSV…"):
            try:
                findings, files, count = await scan_path(path, source)
            finally:
                if isinstance(source, OsvApi):
                    await source.aclose()
                elif isinstance(source, OfflineDb):
                    source.close()
        result.findings = sorted(findings, key=lambda f: (-f.severity.rank, f.title))
        result.stats = ScanStats(endpoints=count, duration_seconds=round(loop.time() - started, 2))
        if not files:
            result.warnings.append(f"no supported lockfiles found under {path}")
        else:
            console.print(f"Checked {count} packages from {len(files)} lockfile(s)")
        return result

    try:
        result = asyncio.run(run())
    except httpx.HTTPError as exc:
        console.print(
            f"[bold red]Could not reach OSV:[/] {exc}. "
            "Use --offline-db with a database from `webprobe osv-sync`."
        )
        raise typer.Exit(3) from exc
    _finish(
        result,
        formats=fmts,
        output_dir=output_dir,
        baseline=baseline,
        ignore_file=ignore_file,
        fail_on=fail_on,
        history=history,
        history_db=history_db,
    )


@app.command("osv-sync")
def osv_sync(
    ecosystem: Annotated[
        list[str] | None, typer.Option(help="OSV ecosystems to download (default: npm and PyPI).")
    ] = None,
    db: Annotated[Path, typer.Option(help="Offline database path.")] = Path.home()
    / ".webprobe"
    / "osv.db",
) -> None:
    """Download OSV vulnerability dumps for offline scans."""
    store = OfflineDb(db)
    try:
        for name in ecosystem or ["npm", "PyPI"]:
            with console.status(f"Downloading {name} advisories…"):
                count = asyncio.run(store.sync(name))
            console.print(f"{name}: {count} advisories")
    except httpx.HTTPError as exc:
        console.print(f"[bold red]Download failed:[/] {escape(str(exc))}")
        raise typer.Exit(3) from exc
    finally:
        store.close()
    console.print(f"Offline database: {db}")


@app.command()
def report(
    result_file: Annotated[
        Path, typer.Argument(help="JSON report from an earlier scan.", exists=True)
    ],
    formats: FormatOpt = None,
    output_dir: OutputOpt = Path("reports"),
) -> None:
    """Re-render a JSON result in other formats."""
    fmts = _formats(formats, ["html"])
    try:
        result = reports.load(result_file)
    except (ValueError, ValidationError) as exc:
        raise _user_error(f"{result_file} is not a Webprobe JSON report") from exc
    for written in reports.write(result, fmts, output_dir):
        console.print(f"Report: {written}")


@app.command("checks")
def list_checks() -> None:
    """List available checks and the rules each one reports."""
    table = Table()
    table.add_column("Check")
    table.add_column("Type")
    table.add_column("Rules")
    for check_id, cls in detectors.available().items():
        rules = ", ".join(r.id for r in cls.rules)
        table.add_row(check_id, cls.kind, rules)
    Console().print(table)
    Console().print(f"{len(RULES)} rules in total.")


@app.command("history")
def list_history(
    db: Annotated[Path, typer.Option(help="History database.")] = DEFAULT_DB,
    limit: int = 20,
) -> None:
    """Show recent scans."""
    table = Table()
    for column in ("#", "Target", "Kind", "Started", "Findings", "Worst"):
        table.add_column(column)
    with History(db) as store:
        for row in store.list(limit):
            table.add_row(*(escape(str(v)) if v is not None else "" for v in row))
    Console().print(table)


@app.command()
def diff(
    old: Annotated[int, typer.Argument(help="Earlier scan id.")],
    new: Annotated[int, typer.Argument(help="Later scan id.")],
    db: Annotated[Path, typer.Option(help="History database.")] = DEFAULT_DB,
) -> None:
    """Compare two scans from the history."""
    with History(db) as store:
        try:
            comparison = compare(store.get(new), store.get(old))
        except KeyError as exc:
            raise _user_error(f"scan #{exc.args[0]} is not in {db}") from exc
    out = Console()
    for label, items, style in (
        ("New", comparison.new, "red"),
        ("Fixed", comparison.fixed, "green"),
        ("Unchanged", comparison.unchanged, "dim"),
    ):
        out.print(f"[bold {style}]{label} ({len(items)})[/]")
        for finding in items:
            out.print(
                f"  [{style}]{finding.severity.value:8}[/] "
                f"{escape(finding.title)}  {escape(finding.url)}"
            )


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.")] = False,
) -> None:
    if version:
        Console().print(f"webprobe {__version__}")
        raise typer.Exit()
