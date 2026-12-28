# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

Fixes from the technical review of 22 December 2026.

### Security

- The scope guard refuses numeric, octal, hex and IPv4-mapped spellings of public addresses, and
  local names that resolve to public addresses.
- One traffic policy for the HTTP client and the browser: scope, scan mode, budget and rate limit
  apply to every request, including each redirect hop and browser traffic.
- Scan modes `safe`, `standard` and `aggressive`; `aggressive` requires `allow_state_changes`.
  The browser no longer clicks destructive buttons.
- Secrets (cookies, tokens, passwords, JWTs) are masked in findings, history and HAR files;
  `--no-redact` turns it off. The history database is created with mode 0600.
- `${VAR}` in scope files is read from the environment.
- Scope values are validated (concurrency 0 and rate 0 used to hang or crash).
- Reproduction commands are shell-quoted and the Markdown summary escapes target-controlled text.
- The GitHub Action installs the dependency versions locked in `uv.lock`; actions are pinned by
  commit and updated by Dependabot.

### Fixed

- SARIF results for web findings point at a relative path (`host_port/path`) instead of the
  `http:` URL, which GitHub code scanning rejected for the whole upload; the URL stays in the
  message and the logical location.
- Relative login URLs are resolved against the target; `auth.required` stops the scan when the
  login fails. The login token and cookies are shared with the browser.
- Findings made before the request budget ran out are kept, and the scan is marked incomplete.
- Redirect loops stop; 307/308 keep the method and body.
- `javascript:` XSS payloads only count when they are the whole URL value.
- Anti-CSRF cookies (`XSRF-TOKEN`, `csrftoken`) are no longer reported as session cookies
  without HttpOnly; cookies set by any response, including the login, are checked.
- Browser confirmation reports "unknown" instead of "not executed" for requests it cannot replay.
- Clear errors (exit code 2) for invalid scope files, formats, headers, baselines and scan ids.
- CI benchmark steps fail when the score fails (`pipefail`); the Juice Shop job also gates on
  false positives.
- The Docker quick start writes reports as the host user and waits for healthy targets.

### Added

- `csrf-missing-token` rule for POST forms without a token field.
- CLI options `--mode`, `--allow-state-changes`, `-H/--header`, `--proxy`, `--ca-bundle`,
  `--insecure`, `--max-pages`, `--time-delay`, `--har`, `--log-file`, `--log-format json`.
- Per-check statistics and a coverage section in the HTML report; SARIF
  `executionSuccessful` is false for incomplete scans.
- Concurrent HTML crawl and sitemap parsing; per-check limits in `scope.limits`.
- OSV pagination, streamed offline sync with batched inserts, and the nearest fixed version in
  remediation advice. Local and workspace packages are skipped.
- JSON schema of the report in `docs/schema/`, plugin guide, ADRs, SECURITY, CONTRIBUTING and a
  Spanish summary.
- Python 3.11 and 3.12 support, tested in CI; CodeQL for public forks.

## [0.1.0] - 2026-12-18

First version: HTML and browser crawling, XSS, SQL injection, open redirect, CORS, headers,
cookies, exposure and disclosure checks, dependency CVEs from OSV, HTML/JSON/SARIF/Markdown
reports, baselines, suppressions, history, GitHub Action, Vulnlab and Juice Shop benchmarks.

[Unreleased]: https://github.com/TheOnemoxh/vuln-scanner/compare/8ae2bd5...HEAD
[0.1.0]: https://github.com/TheOnemoxh/vuln-scanner/commit/8ae2bd5
