# Security policy

Webprobe is a security tool, so bugs in it can hurt the people who run it: a scope check that
can be bypassed, a payload that changes data, or a secret that ends up in a report.

## Reporting a vulnerability

Please report it privately through GitHub: open the **Security** tab of this repository and
choose **Report a vulnerability**. Do not open a public issue.

Include what you ran (command, scope file without secrets, Webprobe version), what happened and
what you expected. A minimal target that reproduces it (for example a route added to Vulnlab)
helps most.

You can expect an answer within 7 days and a fix or a plan within 30 days. Credit is given in the
changelog unless you prefer otherwise.

## What counts

In scope:

- Ways to make Webprobe send requests outside the configured scope (host checks, redirects,
  browser traffic, DNS tricks).
- Requests that change data in `safe` mode, or methods sent that the scan mode does not allow.
- Secrets that survive redaction in reports, the history database or HAR files.
- Code execution or injection through report rendering (HTML, Markdown, SARIF) or the GitHub
  Action inputs.

Out of scope: findings in Vulnlab (it is vulnerable on purpose) and false positives or missed
vulnerabilities in scanned applications (open a normal issue for those).

## Supported versions

Only the latest commit on `main` is supported until the first release.
