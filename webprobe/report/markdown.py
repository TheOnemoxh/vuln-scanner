"""Short Markdown summary for pull request comments and GitHub job summaries."""

from __future__ import annotations

import html
import re

from webprobe.baseline import Comparison
from webprobe.models import ScanResult, Severity

ICON = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()!|~])")


def _cell(text: str) -> str:
    """Make target-controlled text inert: no links, images, code spans or HTML."""
    text = html.escape(text, quote=False).replace("\r", " ").replace("\n", " ")
    return MD_SPECIAL.sub(r"\\\1", text)


def render(result: ScanResult, comparison: Comparison | None = None, limit: int = 25) -> str:
    counts = result.counts()
    lines = [f"## Webprobe: {_cell(result.target)}", ""]
    lines.append(
        " · ".join(f"{ICON[s]} **{counts[s]}** {s.value}" for s in reversed(list(Severity)))
    )
    lines.append("")
    lines.append(
        f"{result.stats.requests} requests, {result.stats.endpoints} endpoints, "
        f"{result.stats.duration_seconds:.0f}s"
        + ("" if result.stats.complete else " · **incomplete scan** (budget or limits reached)")
    )
    if comparison is not None:
        lines += [
            "",
            (
                f"Compared with the baseline: **{len(comparison.new)} new**, "
                f"{len(comparison.fixed)} fixed, {len(comparison.unchanged)} unchanged."
            ),
        ]
    shown = comparison.new if comparison is not None else result.findings
    title = "New findings" if comparison is not None else "Findings"
    if shown:
        lines += ["", f"### {title}", "", "| Severity | Finding | Where |", "| --- | --- | --- |"]
        for finding in shown[:limit]:
            where = _cell(finding.url)
            if finding.parameter:
                where += f" (parameter {_cell(finding.parameter)})"
            lines.append(
                f"| {ICON[finding.severity]} {finding.severity.value} | {_cell(finding.title)} "
                f"| {where} |"
            )
        if len(shown) > limit:
            lines.append(f"\n…and {len(shown) - limit} more in the full report.")
    if result.warnings:
        lines += ["", "<details><summary>Warnings</summary>", ""]
        lines += [f"- {_cell(w)}" for w in result.warnings]
        lines += ["", "</details>"]
    return "\n".join(lines) + "\n"
