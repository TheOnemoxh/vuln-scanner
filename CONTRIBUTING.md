# Contributing

Thanks for helping. Webprobe sends attack payloads, so every change is held to two rules: it must
stay inside the scope guard, and it must not add false positives on the benchmark.

## Setup

```bash
uv sync                                  # Python 3.11+, dev tools included
uv run playwright install chromium       # for the browser tests
WEBPROBE_BROWSER_TESTS=1 uv run pytest --cov=webprobe
uv run ruff check . && uv run ruff format --check . && uv run mypy webprobe
```

Only scan Vulnlab, Juice Shop or systems you own. Never point tests at public hosts.

## Adding a check

1. Create `webprobe/detectors/<name>.py` with a `Detector` subclass and its `Rule` objects
   (title, severity, CWE, OWASP category, description, fix, references). See
   [docs/plugins.md](docs/plugins.md) for the hooks.
2. Send requests only through `ScanContext` helpers or `ctx.client`; never create your own HTTP
   client, so the scope guard, scan mode, budget and rate limit apply.
3. Register it in `webprobe/detectors/__init__.py` (or ship it as a plugin).
4. Add a vulnerable route **and a fixed twin** to `lab/vulnlab/app.py`, and list them in
   `lab/expected.yml` under `expected` and `safe`.
5. Add unit tests, then run the benchmark:

```bash
uv run uvicorn lab.vulnlab.app:app --port 8765 &
uv run webprobe scan http://127.0.0.1:8765 -f json -o reports --no-history
uv run python -m benchmark.score lab/expected.yml reports/webprobe-report.json \
  --min-recall 1.0 --max-false-positives 0
```

If the change alters the JSON report, regenerate `docs/schema/scan-result-<version>.json`
(the schema test tells you how) and note it in the changelog.

## Pull requests

- Small, focused PRs with [Conventional Commits](https://www.conventionalcommits.org/)
  (`fix(scope): ...`, `feat(detectors): ...`).
- A regression test for every bug fix.
- Update `CHANGELOG.md` under *Unreleased*.
- CI must be green, including the benchmark gates.

Report security issues privately, as described in [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the [MIT license](LICENSE) and that
you follow the [Contributor Covenant](https://www.contributor-covenant.org/version/2/1/code_of_conduct/).
