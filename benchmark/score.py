"""Score a webprobe JSON result against a ground-truth file.

python -m benchmark.score lab/expected.yml reports/webprobe-report.json
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import yaml

from webprobe.models import Finding, ScanResult

INJECTION_PREFIXES = ("xss-", "sqli-", "open-redirect")


def _path(url: str) -> str:
    parts = urlsplit(url)
    path = parts.path.rstrip("/") or "/"
    if parts.fragment.startswith("/"):
        return f"{path.rstrip('/')}/#{parts.fragment.split('?')[0]}"
    return path


def matches(entry: dict[str, Any], finding: Finding) -> bool:
    rule = str(entry["rule"])
    if not fnmatch.fnmatch(finding.rule_id, rule):
        return False
    wanted = str(entry.get("path", "*"))
    if wanted != "*" and _path(finding.url) != (wanted.rstrip("/") or "/").replace("//#", "/#"):
        return False
    param = entry.get("param")
    if isinstance(param, list):
        return finding.parameter in param
    return param is None or finding.parameter == param


@dataclass
class Score:
    true_positives: list[dict[str, Any]] = field(default_factory=list)
    false_negatives: list[dict[str, Any]] = field(default_factory=list)
    false_positives: list[Finding] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)

    @property
    def precision(self) -> float:
        found = len(self.true_positives) + len(self.false_positives)
        return len(self.true_positives) / found if found else 1.0

    @property
    def recall(self) -> float:
        total = len(self.true_positives) + len(self.false_negatives)
        return len(self.true_positives) / total if total else 1.0


def score(truth: dict[str, Any], result: ScanResult, *, browser: bool, osv: bool) -> Score:
    out = Score()
    for entry in truth.get("expected", []):
        if (entry.get("browser") and not browser) or (entry.get("osv") and not osv):
            out.skipped.append(entry)
            continue
        hit = any(matches(entry, f) for f in result.findings)
        (out.true_positives if hit else out.false_negatives).append(entry)
    for finding in result.findings:
        if any(matches(entry, finding) for entry in truth.get("safe", [])):
            out.false_positives.append(finding)
            continue
        if finding.rule_id.startswith(INJECTION_PREFIXES) and not any(
            matches(entry, finding) for entry in truth.get("expected", [])
        ):
            out.false_positives.append(finding)
    return out


def markdown(name: str, result: ScanResult, s: Score) -> str:
    lines = [
        "| Target | Expected | Found | Missed | False positives | Precision | Recall |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
        (
            f"| {name} | {len(s.true_positives) + len(s.false_negatives)} | {len(s.true_positives)} "
            f"| {len(s.false_negatives)} | {len(s.false_positives)} | {s.precision:.0%} | {s.recall:.0%} |"
        ),
    ]
    if s.false_negatives:
        lines += [
            "",
            "Missed: " + ", ".join(f"`{e['rule']}` {e.get('path', '')}" for e in s.false_negatives),
        ]
    if s.false_positives:
        lines += [
            "",
            "False positives: " + ", ".join(f"`{f.rule_id}` {f.url}" for f in s.false_positives),
        ]
    if s.skipped:
        lines += ["", f"Skipped {len(s.skipped)} case(s) that need a browser or OSV access."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("truth", type=Path)
    parser.add_argument("result", type=Path)
    parser.add_argument("--osv", action="store_true", help="OSV lookups were enabled")
    parser.add_argument("--min-recall", type=float, default=0.0)
    parser.add_argument("--max-false-positives", type=int, default=-1)
    args = parser.parse_args(argv)
    truth = yaml.safe_load(args.truth.read_text())
    result = ScanResult.model_validate_json(args.result.read_text())
    s = score(truth, result, browser=result.stats.browser, osv=args.osv)
    print(markdown(truth.get("target", args.truth.stem), result, s))
    if s.recall < args.min_recall:
        print(f"recall {s.recall:.0%} is below {args.min_recall:.0%}", file=sys.stderr)
        return 1
    if args.max_false_positives >= 0 and len(s.false_positives) > args.max_false_positives:
        print(f"{len(s.false_positives)} false positives", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
