# ADR 0002: Boolean SQL injection by response similarity

**Status:** accepted

## Context

Boolean-based blind SQL injection compares the page for a true condition with the page for a
false one. Real pages change between requests (timestamps, CSRF tokens, ads), so exact
comparison gives false positives, and a single pair can match by chance.

## Decision

`webprobe/detectors/sqli.py` compares token-level similarity:

- The endpoint must be stable first: the same request twice must be at least **0.98** similar,
  otherwise the boolean test is skipped.
- The true payload must look like the original page (similarity **≥ 0.95**, same status), and the
  false payload must differ from the true one (similarity **< 0.9** or another status).
- The result must repeat with a second, different true/false pair before it is reported.
- Time-based checks send `delay`, `2 × delay` and `0`, require each delayed response to take at
  least **85 %** of the expected delay, and give up if the baseline jitter exceeds `delay / 2`.
- Soft-404 pages are recognised at **0.85** similarity to a known missing page.

## Consequences

- Zero false positives on the fixed twins in Vulnlab, at the cost of missing injections on very
  dynamic pages; error-based and time-based checks cover part of that gap.
- The thresholds are constants in the code, tested against the lab; changing one requires the
  benchmark to stay at 100 % recall and 0 false positives.
