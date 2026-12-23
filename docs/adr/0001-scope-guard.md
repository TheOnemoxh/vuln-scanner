# ADR 0001: One traffic policy guards every request

**Status:** accepted (revised December 2026)

## Context

A scanner that sends attack payloads to the wrong host causes real harm. The first version
checked the scope in the HTTP client, but the headless browser and followed redirects had
separate paths, and a host check by spelling accepted `0x7f000001`-style tricks and local names
that resolve to public addresses.

## Decision

- All traffic goes through one `TrafficPolicy` (`webprobe/http.py`), shared by the HTTP client
  and the browser's request interception. In order it checks: scope, the scan mode's methods,
  the request budget, then waits for the token-bucket rate limiter.
- Redirects are followed by hand, one hop at a time, so each hop is checked before it is sent.
- Without a scope file only canonical local IP addresses and local names (`localhost`, single
  labels, `.local`, `.internal`, `.test`...) are allowed, and a name must resolve only to local
  addresses. Non-canonical numeric hosts are refused outright.
- Public hosts need both `allowed_hosts` and `--i-have-permission`.

## Consequences

- One place to audit and test; the browser cannot bypass limits.
- The decision for a host is cached for the scan, so a DNS answer that changes later (rebinding)
  is not caught; this is documented as a known limitation.
- Every request pays a small cost for the checks, negligible next to network time.
