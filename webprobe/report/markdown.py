"""Short Markdown summary for pull request comments and GitHub job summaries."""

from __future__ import annotations

from webprobe.baseline import Comparison
from webprobe.models import ScanResult, Severity

ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


def _cell(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def render(result: ScanResult, comparison: Comparison | None = None, limit: int = 25) -> str:
    counts = result.counts()
    lines = [f"## Webprobe: {result.target}", ""]
    lines.append(
        " · ".join(f"{ICON[s]} **{counts[s]}** {s.value}" for s in reversed(list(Severity)))
    )
    lines.append("")
    lines.append(
        f"{result.stats.requests} requests, {result.stats.endpoints} endpoints, "
        f"{result.stats.duration_seconds:.0f}s"
    )
    if comparison is not None:
        lines += [
            "",
            f"Compared with the baseline: **{len(comparison.new)} new**, "
            f"{len(comparison.fixed)} fixed, {len(comparison.unchanged)} unchanged.",
        ]
    shown = comparison.new if comparison is not None else result.findings
    title = "New findings" if comparison is not None else "Findings"
    if shown:
        lines += ["", f"### {title}", "", "| Severity | Finding | Where |", "| --- | --- | --- |"]
        for finding in shown[:limit]:
            where = finding.url + (f" `{finding.parameter}`" if finding.parameter else "")
            lines.append(
                f"| {ICON[finding.severity]} {finding.severity.value} | {_cell(finding.title)} "
                f"| {_cell(where)} |"
            )
        if len(shown) > limit:
            lines.append(f"\n…and {len(shown) - limit} more in the full report.")
    if result.warnings:
        lines += ["", "<details><summary>Warnings</summary>", ""]
        lines += [f"- {_cell(w)}" for w in result.warnings]
        lines += ["", "</details>"]
    return "\n".join(lines) + "\n"
