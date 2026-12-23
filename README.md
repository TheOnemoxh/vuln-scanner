# Webprobe

*[Resumen en español](README.es.md)*

[![CI](https://github.com/TheOnemoxh/vuln-scanner/actions/workflows/ci.yml/badge.svg)](https://github.com/TheOnemoxh/vuln-scanner/actions/workflows/ci.yml)
[![Juice Shop benchmark](https://github.com/TheOnemoxh/vuln-scanner/actions/workflows/juice-shop.yml/badge.svg)](https://github.com/TheOnemoxh/vuln-scanner/actions/workflows/juice-shop.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![httpx async](https://img.shields.io/badge/httpx-async-4b8bbe)
![Playwright](https://img.shields.io/badge/Playwright-Chromium-2ead33)
![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-6e5494)
![License MIT](https://img.shields.io/badge/license-MIT-green)

**Webprobe is a web vulnerability scanner for applications you own.** It crawls a site (including single-page apps, with headless Chromium), tests every parameter it finds for cross-site scripting, SQL injection and open redirects, checks headers, cookies, CORS and exposed files, looks up the site's JavaScript libraries and your lockfiles in the [OSV](https://osv.dev) database, and writes reports for people (HTML, Markdown) and for tools (JSON, SARIF).

It is built to run in CI: a baseline turns "all findings" into "new findings", `--fail-on high` fails the build, and the SARIF output goes straight into GitHub code scanning. It also refuses, by design, to scan anything that is not local unless you list the host and confirm you are allowed to test it.

![Demo: scanning the bundled vulnerable lab, then opening the HTML report](docs/img/demo.gif)

> **Measured, not claimed.** Webprobe ships with its own deliberately vulnerable lab and a ground-truth file. CI scans the lab on every push and fails if recall drops below 100% or a single false positive appears. A weekly job applies the same two gates to OWASP Juice Shop. [Results below.](#benchmark)

## Why Webprobe

[OWASP ZAP](https://www.zaproxy.org/) and [Nuclei](https://github.com/projectdiscovery/nuclei) are mature and you should use them. Webprobe exists because I wanted to understand how a DAST scanner works end to end, and to build one with three properties I care about:

- **A strict scope guard.** Every request, including each redirect hop and every request the headless browser makes, goes through the same check, rate limit and budget. Public hosts need an explicit list and `--i-have-permission`; numeric IP tricks and local names that resolve to public addresses are refused.
- **Evidence before claims.** Reflected XSS is confirmed by an `alert()` that fires in Chromium; boolean SQL injection needs two consistent pairs; time-based checks rule out a slow server. Fixed twins of every vulnerable route in the lab keep false positives at zero in CI.
- **Built for CI.** Baselines, expiring suppressions, SARIF, a job summary, a published [JSON schema](docs/schema/scan-result-1.0.json) and coverage statistics that say whether "0 findings" means clean or incomplete.

## Highlights

| Area | What it does | How |
| --- | --- | --- |
| **Crawling** | Finds pages, forms, JSON APIs and SPA routes | An async HTML crawler (links, forms, `robots.txt`, scripts) plus a [Playwright crawl](webprobe/browser.py) that dismisses cookie and welcome dialogs, fills and submits forms, and records every XHR/fetch request with its JSON or form body as an injection point |
| **XSS** | Reflected and DOM-based | Context-aware payloads (HTML body, attribute, `<script>`, URL) with a check that the payload would actually [execute in that context](webprobe/detectors/xss.py), then **confirmation in a real browser** (`alert(marker)` must fire). DOM XSS hooks `innerHTML`, `document.write`, `eval` and friends before page scripts run |
| **SQL injection** | Error, boolean and time-based | Database error signatures (MySQL, PostgreSQL, SQLite, MSSQL, Oracle, ORM and driver stack frames); boolean pairs compared by token similarity and confirmed with a second pair; time-based checks with `delay`, `2×delay` and `0` to rule out a slow server |
| **Configuration** | Headers, cookies, CORS, CSRF, open redirects | CSP analysis (`unsafe-inline`, wildcards, missing `object-src`...), HSTS, framing, cookie flags on session cookies (checked on every response, including the login and API calls), CORS origin reflection with credentials and `null` origin, POST forms without an anti-CSRF token, open redirects including allow-list bypasses |
| **Exposure** | Files that should never be public | `.git/`, `.env`, backups and dumps, source maps, API docs, diagnostics endpoints, directory listings and stack traces, with **soft-404 detection** so a catch-all route does not become a hundred findings |
| **Dependencies** | Known CVEs in what you ship | Lockfile readers for npm (v1-v3), Yarn (classic and Berry), pip, Poetry, uv and Pipenv; version fingerprinting of JavaScript libraries served by the site; SemVer and PEP 440 range evaluation; a CVSS 3.x calculator; **offline mode** from the OSV data dumps |
| **Reports** | For people and for tools | Self-contained HTML (no external requests, strict CSP) with a coverage section per check, Markdown (also written to the GitHub job summary), JSON with a [schema](docs/schema/scan-result-1.0.json) and SARIF 2.1.0 with stable fingerprints; every finding has evidence, a `curl` reproduction, CWE, OWASP Top 10 category and a fix. Secrets seen during the scan are masked; `--har` saves the whole traffic |
| **CI** | Fail on what is new | Baselines, suppressions that require a reason and an expiry date, `--fail-on`, local scan history with `webprobe diff`, a [GitHub Action](action.yml) |
| **Safety** | Hard to misuse | A [scope guard](webprobe/scope.py) checks every request (including each redirect hop and browser traffic) before it is sent; rate limit, request budget and concurrency cap shared by the HTTP client and the browser; [scan modes](#scan-modes) that decide which HTTP methods may be sent; destructive paths like `/logout` and `/delete` are excluded by default |

## The report

One self-contained HTML file: no external requests, an inline script pinned by hash in its own CSP, and every value escaped. Filter by severity, confidence or text; each finding shows what it is, the evidence, the payload, the response, a `curl` command to reproduce it and how to fix it. **[Open the live sample report](https://webprobe-report.vercel.app)**, the same scan as the demo above (its source is in [`docs/sample-report/`](docs/sample-report/index.html)).

| Summary | Finding detail |
| --- | --- |
| ![Report summary](docs/img/report-summary.png) | ![Reflected XSS confirmed in Chromium](docs/img/report-finding.png) |

## Architecture

```mermaid
flowchart LR
    T[target URL<br/>+ scope.yml] --> G{Scope guard}
    G --> C1[HTML crawler]
    G --> C2[Playwright crawler<br/>SPA routes, XHR/fetch]
    C1 --> M[(pages, forms,<br/>request templates)]
    C2 --> M
    M --> P[passive checks<br/>headers, cookies, disclosure]
    M --> A[active checks<br/>XSS, SQLi, CORS, redirect, exposure]
    M --> B[browser checks<br/>DOM XSS, XSS confirmation]
    M --> S[library fingerprints]
    L[lockfiles] --> O
    S --> O[(OSV API or<br/>offline SQLite)]
    P & A & B & O --> D[dedupe + baseline<br/>+ suppressions]
    D --> R[HTML · Markdown · JSON · SARIF]
    D --> H[(scan history)]
```

Every outgoing request, from the HTTP client and from the browser, passes through one traffic policy: the scope guard, the scan mode's allowed methods, the request budget and the token-bucket rate limiter. Detectors are plugins: each declares its rules and implements any of the `scan_origin`, `scan_page`, `scan_endpoint`, `scan_site` and `observe` hooks, and third-party detectors can be added through the `webprobe.detectors` entry point ([guide](docs/plugins.md)). Design decisions are written down as [ADRs](docs/adr/).

## Quick start

The repository includes two targets you can attack safely: **Vulnlab**, a small FastAPI app with one vulnerable route and one fixed twin per bug class, and **OWASP Juice Shop**.

```bash
# Reports are written to ./reports as your own user
mkdir -p reports && export HOST_UID=$(id -u) HOST_GID=$(id -g)

# Start both targets on 127.0.0.1, wait until they are healthy, and scan Vulnlab
docker compose up -d --wait vulnlab juice-shop
docker compose run --rm webprobe scan http://vulnlab:8000
open reports/webprobe-report.html

# Juice Shop needs a few seeds for its client-side routes
docker compose run --rm webprobe scan http://juice-shop:3000 --scope benchmark/juice-shop.scope.yml
```

Or install it locally with [uv](https://docs.astral.sh/uv/):

```bash
uv tool install "webprobe[browser] @ git+https://github.com/TheOnemoxh/vuln-scanner"
playwright install chromium          # optional: SPA crawling, DOM XSS, XSS confirmation
webprobe scan http://localhost:3000
```

## Usage

```text
webprobe scan TARGET        crawl and test a web application
webprobe deps [PATH]        check lockfiles for known vulnerabilities
webprobe osv-sync           download OSV dumps for offline scans
webprobe report FILE.json   re-render a saved result in other formats
webprobe diff OLD_ID NEW_ID compare two scans from the history (new / fixed / unchanged)
webprobe history            list earlier scans
webprobe checks             list checks and the rules they report
```

Common options for `scan`:

| Option | Meaning |
| --- | --- |
| `--scope scope.yml` | Hosts, seeds, exclusions, limits and authentication (see below) |
| `--checks sqli,xss` / `--skip cors` | Run only some checks, or skip some (prefix match) |
| `--no-browser` | HTTP only; faster, but no SPA crawl, DOM XSS or browser confirmation |
| `--no-time-based` | Skip time-based blind SQL injection |
| `--mode safe` | Only GET, HEAD and OPTIONS (see [scan modes](#scan-modes)) |
| `--rate 5 --max-requests 2000 --max-pages 50` | Be gentle with the target |
| `-H "Authorization: Bearer ..."` | Extra request header (repeatable) |
| `--proxy http://127.0.0.1:8080` | Send traffic through Burp or ZAP |
| `--ca-bundle corp-ca.pem` / `--insecure` | Internal certificate authorities / skip TLS verification (warned about) |
| `--offline-db ~/.webprobe/osv.db` | Use the OSV dumps instead of the API |
| `-f html,json,sarif,md -o reports` | Report formats and output directory |
| `--baseline old.json --fail-on high` | Exit 1 only for new findings at or above `high` |
| `--har reports/scan.har` | Save every request and response (secrets masked) |
| `--no-redact` | Keep tokens and cookies in the reports (they are masked by default) |
| `--log-file scan.log --log-format json` | Debug logs to a file, one JSON object per line with the running check |

Exit codes: `0` no failing findings, `1` findings at or above `--fail-on`, `2` invalid input (scope file, options) or the scope guard refused the target, `3` (`deps`, `osv-sync`) OSV could not be reached. During a web scan an OSV outage is a warning, not a failure.

### Scan modes

| Mode | Methods sent | Use it for |
| --- | --- | --- |
| `safe` | GET, HEAD, OPTIONS | Shared or fragile environments: no forms are submitted, POST endpoints are listed as skipped |
| `standard` (default) | + POST | Test environments: forms and JSON APIs are tested; the browser does not click buttons labelled delete, remove, buy, pay, cancel... |
| `aggressive` | + PUT, PATCH, DELETE | Disposable environments only; needs `allow_state_changes: true` or `--allow-state-changes` |

The configured login request is always sent, whatever the mode.

### Scope and authentication

```yaml
# scope.yml
allowed_hosts: ["staging.example.com"]   # non-local hosts also need --i-have-permission
seeds: ["/#/login", "/#/search?q=test"]  # routes the crawler cannot reach by links
exclude_paths: ["/logout", "/admin/delete"]
exclude_urls: ['\?action=delete']        # regexes on the full URL
mode: standard            # safe | standard | aggressive (needs allow_state_changes: true)
max_pages: 150
max_requests: 5000
rate_limit: 10            # requests per second
concurrency: 8
limits:                   # per-check caps; a warning says when one truncated the scan
  browser_pages: 40
  scripts: 60
auth:
  login:                  # log in once, reuse the token for every request
    url: /rest/user/login  # relative to the target
    json_body: {email: "tester@example.test", password: "${TEST_PASSWORD}"}
    token_path: authentication.token
  required: true          # stop instead of scanning anonymously if the login fails
  # or fixed headers / cookies:
  # headers: {Authorization: "Bearer ${API_TOKEN}"}
```

`${NAME}` is replaced from the environment, so credentials can come from CI secrets instead of the file. The token and cookies are shared with the headless browser.

### Suppressions

Accepted risks go in `.webprobe-ignore.yml`. A reason and an expiry date are mandatory, so nothing is ignored forever:

```yaml
suppressions:
  - rule: missing-permissions-policy
    reason: Set by the CDN in production
    expires: 2027-03-31
  - fingerprint: 3f1c9a2e7b4d...
    reason: False positive, input is a numeric id validated upstream
    expires: 2027-01-15
```

## In CI

```yaml
- uses: actions/checkout@v5
- run: docker compose up -d --wait app     # start your app on localhost
- uses: TheOnemoxh/vuln-scanner@<commit-sha>   # pin a commit: there are no releases yet
  id: webprobe
  with:
    target: http://localhost:8080
    deps-path: .                           # also check lockfiles
    fail-on: high
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: ${{ steps.webprobe.outputs.sarif }}
```

The Markdown report is added to the job summary automatically, with target-controlled text escaped. Inputs are passed to the scanner through environment variables, never interpolated into shell code, and the action installs exactly the dependency versions locked in this repository's `uv.lock`.

## Benchmark

Ground truth lives in [`lab/expected.yml`](lab/expected.yml) and [`benchmark/juice-shop.expected.yml`](benchmark/juice-shop.expected.yml); [`benchmark/score.py`](benchmark/score.py) matches findings by rule, path and parameter. For Vulnlab, any injection finding on a fixed twin route (`/xss/search-safe`, `/sqli/item-safe`...) or anywhere else not listed counts as a false positive.

| Target | Expected issues | Found | Recall | False positives | Requests | Time |
| --- | --- | --- | --- | --- | --- | --- |
| Vulnlab (browser + OSV) | 23 | 23 | **100%** | **0** | 663 | 94 s |
| OWASP Juice Shop v20 | 9 | 9 | **100%** | **0** | 168 | 93 s |

What it finds in Juice Shop: SQL injection in product search and in the login form (found by the browser crawl, which submits the login request as JSON), DOM XSS in the search route, open redirect, directory listings under `/ftp`, public Prometheus metrics and API docs, stack traces, CORS and header issues.

These targets are small and known, so 100% here does not mean Webprobe finds everything; it means every bug class it claims to detect is detected end to end, with the fixed variants proving it does not cry wolf. The benchmark runs in CI so that stays true.

## Checks

| Check | Type | Rules |
| --- | --- | --- |
| `headers` | passive | `missing-csp`, `weak-csp`, `missing-hsts`, `weak-hsts`, `missing-x-content-type-options`, `missing-clickjacking-protection`, `missing-referrer-policy`, `missing-permissions-policy` |
| `cookies` | passive | `cookie-missing-httponly`, `cookie-missing-secure`, `cookie-missing-samesite` |
| `disclosure` | passive | `version-disclosure`, `stack-trace-disclosure`, `directory-listing` |
| `exposure` | active | `exposed-vcs-metadata`, `exposed-secrets-file`, `exposed-backup`, `exposed-diagnostics`, `exposed-api-docs`, `exposed-source-map`, `exposed-dependency-manifest` |
| `cors` | active | `cors-reflected-origin-credentials`, `cors-null-origin`, `cors-reflected-origin`, `cors-wildcard` |
| `csrf` | passive | `csrf-missing-token` (CWE-352, tentative: SameSite cookies or header checks may still protect the form) |
| `xss-reflected` | active | `xss-reflected` (CWE-79) |
| `xss-dom` | browser | `xss-dom` (CWE-79) |
| `sqli` | active | `sqli-error`, `sqli-boolean`, `sqli-time` (CWE-89) |
| `open-redirect` | active | `open-redirect` (CWE-601) |
| `js-libs` | dependencies | `vulnerable-dependency` (CWE-1395), also used by `webprobe deps` |

33 rules in total, each mapped to a CWE and an OWASP Top 10 (2021) category. Run `webprobe checks` for the full list.

## Legal and responsible use

Only scan systems you own or have **written permission** to test. Webprobe sends attack payloads; against a system you are not authorized to test that is illegal in most countries.

The tool helps you stay on the right side of that line:

- Without a scope file it only talks to `localhost`, private and link-local addresses, single-label Docker service names and reserved test domains (`.test`, `.local`, `.internal`...), and only if those names resolve to local addresses. Numeric spellings such as `0x7f000001` or `134744072` are refused.
- Any other host must be listed in `allowed_hosts` **and** you must pass `--i-have-permission`. The check runs before every request, including each redirect hop and requests made by the browser.
- Payloads are detection-only: markers, `alert()` with a random token, `SLEEP()` for a few seconds. They do not delete or exfiltrate data, but in the default `standard` mode forms are submitted, so a comment form will receive test comments. Use `--mode safe` where that is not acceptable; logout/delete paths and destructive buttons are skipped in every mode.
- Vulnlab and Juice Shop are bound to `127.0.0.1` in `docker-compose.yml`. Never expose them.

## Known limitations

- **Small, known benchmarks.** 100% recall on Vulnlab and Juice Shop proves each bug class works end to end, not that Webprobe finds everything. There are no checks yet for SSTI, XXE, SSRF, out-of-band (blind) injections, stored XSS or business logic.
- **SQL injection is tested against SQLite** in the lab; error signatures cover MySQL, PostgreSQL, MSSQL and Oracle but those engines are not exercised in CI.
- **DNS rebinding.** A local name is resolved and checked the first time it is seen, but the operating system resolves it again when connecting; a hostile DNS server could answer differently the second time. Use IP addresses when that matters.
- **One session.** A login runs once; if the session expires mid-scan the rest runs unauthenticated (use `auth.required` and short scans).
- **The browser crawl is capped** (`limits.browser_pages`) and does not explore every state of a large SPA.
- **No releases yet.** Install from git and pin the action to a commit.

## Development

```bash
uv sync                                  # Python 3.11+, dev tools included
uv run playwright install chromium       # for the browser tests
WEBPROBE_BROWSER_TESTS=1 uv run pytest --cov=webprobe
uv run ruff check . && uv run ruff format --check . && uv run mypy webprobe

# Run Vulnlab and score a scan against it
uv run uvicorn lab.vulnlab.app:app --port 8765 &
uv run webprobe scan http://127.0.0.1:8765 -f json -o reports
uv run python -m benchmark.score lab/expected.yml reports/webprobe-report.json
```

235 tests (including a regression test per fixed issue and Hypothesis property tests for the parsers), 94% line coverage, `mypy --strict` clean. CI runs lint and types, the test suite with headless Chromium on Python 3.11, 3.12 and 3.13, `pip-audit` plus Webprobe on its own lockfile, a cached Docker build of both images that runs the quick start above word for word and scores the Vulnlab benchmark, and a smoke test of the GitHub Action. Actions are pinned by commit and kept current by Dependabot. See [CONTRIBUTING.md](CONTRIBUTING.md) to add a check, [SECURITY.md](SECURITY.md) to report a vulnerability and [CHANGELOG.md](CHANGELOG.md) for what changed.

Project layout:

```text
webprobe/
  scope.py          scope guard: which hosts and paths may be touched
  http.py           async client and traffic policy: scope, mode, budget, rate limit
  redact.py         masking of secrets in findings, history and HAR
  crawler/          HTML crawler and form parsing
  browser.py        Playwright crawl, alert confirmation, DOM sink hooks
  detectors/        one module per check, plugin base class
  sca/              lockfiles, version ranges, CVSS, OSV API and offline DB
  engine.py         orchestration and deduplication
  report/           HTML, Markdown, JSON, SARIF
  baseline.py       baselines, suppressions, --fail-on
lab/vulnlab/        the deliberately vulnerable test app
benchmark/          ground truth and scoring
```

## License

[MIT](LICENSE)
