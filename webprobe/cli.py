"""Command line interface."""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Annotated

import httpx
import typer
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
from webprobe.engine import Scanner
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
    if ignore_file is not None and ignore_file.exists():
        suppressed, warnings = apply_suppressions(result, SuppressionFile.load(ignore_file))
        result.warnings += warnings
        if suppressed:
            console.print(f"{len(suppressed)} findings suppressed by {ignore_file}")
    comparison = compare(result, reports.load(baseline)) if baseline is not None else None
    written = reports.write(result, formats, output_dir, comparison=comparison)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(reports.render(result, "md", comparison))
    if history:
        store = History(history_db)
        scan_id = store.save(result)
        store.close()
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
    depth: Annotated[int | None, typer.Option(help="Crawl depth.")] = None,
    concurrency: Annotated[int | None, typer.Option(help="Parallel requests.")] = None,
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
) -> None:
    """Crawl a web application and test it for vulnerabilities."""
    logging.basicConfig(level=logging.DEBUG if verbose else logging.WARNING)
    scope = Scope.load(scope_file)
    overrides = {
        "rate_limit": rate,
        "max_requests": max_requests,
        "max_depth": depth,
        "concurrency": concurrency,
    }
    scope = scope.model_copy(
        update={k: v for k, v in overrides.items() if v is not None}
        | {"permission_acknowledged": i_have_permission}
    )
    try:
        selected = detectors.select(_split(checks), _split(skip))
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    fmts = _split(formats) or ["html", "json"]
    unknown = set(fmts) - set(reports.FORMATS)
    if unknown:
        raise typer.BadParameter(f"unknown formats: {', '.join(sorted(unknown))}")
    osv = _osv_source(offline_db, no_osv)
    options = ScanOptions(time_based=time_based, browser=browser)

    async def run() -> ScanResult:
        with console.status("Starting…") as status:
            scanner = Scanner(
                scope,
                selected,
                options=options,
                osv=osv,
                progress=lambda stage, detail: status.update(f"[bold]{stage}[/] {detail}"),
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
        console.print(f"[bold red]Refusing to scan:[/] {exc}")
        raise typer.Exit(2) from exc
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
        formats=_split(formats) or ["html", "json"],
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
    for name in ecosystem or ["npm", "PyPI"]:
        with console.status(f"Downloading {name} advisories…"):
            count = asyncio.run(store.sync(name))
        console.print(f"{name}: {count} advisories")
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
    result = reports.load(result_file)
    for written in reports.write(result, _split(formats) or ["html"], output_dir):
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
    store = History(db)
    table = Table()
    for column in ("#", "Target", "Kind", "Started", "Findings", "Worst"):
        table.add_column(column)
    for row in store.list(limit):
        table.add_row(*(str(v) if v is not None else "" for v in row))
    store.close()
    Console().print(table)


@app.command()
def diff(
    old: Annotated[int, typer.Argument(help="Earlier scan id.")],
    new: Annotated[int, typer.Argument(help="Later scan id.")],
    db: Annotated[Path, typer.Option(help="History database.")] = DEFAULT_DB,
) -> None:
    """Compare two scans from the history."""
    store = History(db)
    comparison = compare(store.get(new), store.get(old))
    store.close()
    out = Console()
    for label, items, style in (
        ("New", comparison.new, "red"),
        ("Fixed", comparison.fixed, "green"),
        ("Unchanged", comparison.unchanged, "dim"),
    ):
        out.print(f"[bold {style}]{label} ({len(items)})[/]")
        for finding in items:
            out.print(f"  [{style}]{finding.severity.value:8}[/] {finding.title}  {finding.url}")


@app.callback(invoke_without_command=True)
def main(
    version: Annotated[bool, typer.Option("--version", help="Show the version and exit.")] = False,
) -> None:
    if version:
        Console().print(f"webprobe {__version__}")
        raise typer.Exit()
