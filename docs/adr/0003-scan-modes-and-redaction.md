# ADR 0003: Scan modes and redaction by default

**Status:** accepted (December 2026)

## Context

Submitting forms finds more bugs but writes data. Reports, history and CI artifacts are shared,
and they contained session cookies and tokens seen during the scan.

## Decision

- Three modes decide which methods the traffic policy lets through: `safe` (GET, HEAD,
  OPTIONS), `standard` (+ POST, the default, as most test environments expect form testing) and
  `aggressive` (+ PUT, PATCH, DELETE, only with `allow_state_changes`). The configured login is
  always sent. The browser never clicks buttons whose label looks destructive.
- Secrets are masked when a `Finding` is created and when HAR entries are written, so no later
  code path can leak them. `--no-redact` exists for local debugging.

## Consequences

- `safe` mode reports skipped endpoints so users know what was not tested.
- Masking can hide a value someone needed to reproduce a finding; the request shape and the
  payload are kept, so reproduction still works with your own session.
