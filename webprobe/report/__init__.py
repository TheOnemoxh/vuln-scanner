"""Report writers. Every format is rendered from the same :class:`ScanResult`."""

from __future__ import annotations

import json
from pathlib import Path

from webprobe.baseline import Comparison
from webprobe.models import ScanResult
from webprobe.report import html, markdown, sarif

FORMATS = ("html", "json", "sarif", "md")
EXTENSIONS = {"html": "html", "json": "json", "sarif": "sarif", "md": "md"}


def render(result: ScanResult, fmt: str, comparison: Comparison | None = None) -> str:
    if fmt == "json":
        return result.model_dump_json(indent=2)
    if fmt == "sarif":
        return json.dumps(sarif.render(result), indent=2)
    if fmt == "html":
        return html.render(result)
    if fmt == "md":
        return markdown.render(result, comparison)
    raise ValueError(f"unknown format {fmt!r}; choose from {', '.join(FORMATS)}")


def write(
    result: ScanResult,
    formats: list[str],
    directory: Path,
    stem: str = "webprobe-report",
    comparison: Comparison | None = None,
) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for fmt in formats:
        path = directory / f"{stem}.{EXTENSIONS[fmt]}"
        path.write_text(render(result, fmt, comparison), encoding="utf-8")
        written.append(path)
    return written


def load(path: Path) -> ScanResult:
    return ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
