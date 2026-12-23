## What and why

<!-- One or two sentences. Link the issue if there is one. -->

## How it was tested

- [ ] Unit tests (a regression test for a bug fix)
- [ ] `ruff check`, `ruff format --check`, `mypy webprobe`
- [ ] Vulnlab benchmark still at 100% recall and 0 false positives (new checks: vulnerable route and fixed twin added to `lab/expected.yml`)

## Checklist

- [ ] Requests only go through `ctx.client` / `ScanContext` (scope guard, mode, budget)
- [ ] `CHANGELOG.md` updated under *Unreleased*
- [ ] JSON schema regenerated if the report format changed
