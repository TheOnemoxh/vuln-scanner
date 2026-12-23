# Writing a check (plugin)

A check is a `Detector` subclass. Webprobe loads the built-in checks and any class registered
under the `webprobe.detectors` entry point, so you can ship a check in its own package.

## Example: flag pages that load scripts over plain HTTP

```python
# webprobe_mixed_content/__init__.py
from collections.abc import Iterable

from selectolax.lexbor import LexborHTMLParser

from webprobe.detectors.base import Detector, ScanContext
from webprobe.models import Finding, Page, Severity
from webprobe.rules import Rule

MIXED_SCRIPT = Rule(
    "mixed-content-script",  # rule id, used in reports, baselines and suppressions
    "mixed-content",  # the check id that reports it
    "HTTPS page loads a script over HTTP",
    Severity.MEDIUM,
    319,  # CWE
    "A02",  # OWASP Top 10 2021 category
    "An attacker on the network can replace the script and run code in the page.",
    "Load every script over HTTPS.",
    ("https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content",),
)


class MixedContentDetector(Detector):
    id = "mixed-content"
    name = "Mixed content"
    kind = "passive"  # passive | active | browser | sca
    rules = (MIXED_SCRIPT,)

    async def scan_page(self, page: Page, ctx: ScanContext) -> Iterable[Finding]:
        if not page.url.startswith("https://") or not page.is_html:
            return []
        tree = LexborHTMLParser(page.body)
        return [
            MIXED_SCRIPT.finding(url=page.url, evidence=f"<script src={src}>")
            for node in tree.css("script[src]")
            if (src := node.attributes.get("src") or "").startswith("http://")
        ]
```

```toml
# pyproject.toml of the plugin package
[project.entry-points."webprobe.detectors"]
mixed-content = "webprobe_mixed_content:MixedContentDetector"
```

After `uv pip install` (or `uv tool install webprobe --with ./my-plugin`), `webprobe checks`
lists it and `--checks mixed-content` runs it alone. A plugin that fails to import is skipped
with a warning; it never stops the scan.

## Hooks

Override any of these; each returns the findings it made.

| Hook | Called | Typical use |
| --- | --- | --- |
| `scan_origin(origin, ctx)` | once per origin (`https://host:port/`) | exposed files, CORS, TLS-level checks |
| `scan_page(page, ctx)` | for every crawled page (headers and body, no new request) | passive checks |
| `scan_endpoint(template, ctx)` | for every request template (URL or form with parameters) | injections |
| `scan_site(ctx)` | once, after the other hooks | checks that need everything (DOM XSS, libraries) |
| `observe(response)` | synchronously, for every response of the scan | collect data from other checks' traffic |
| `reset()` | before each run | clear state kept in the instance |

## Rules for active checks

- Send requests through `ctx.client` or the `ScanContext` helpers (`baseline`, `get_cached`,
  `soft404`). They apply the scope guard, the scan mode, the request budget and the rate limit.
  Do not create your own HTTP client.
- Expect `RequestFailed` (`webprobe.detectors.base.RequestFailed`): a timeout, an out-of-scope
  redirect or a method the mode does not allow. Let other exceptions propagate; the engine
  reports them as a crashed check without stopping the scan.
- Respect `ctx.limits` and call `ctx.truncated(...)` when you stop early, so the report says the
  coverage was partial.
- Payloads must detect, not exploit: markers, `alert(marker)`, short delays.
- Add a vulnerable route and a fixed twin to Vulnlab and list both in `lab/expected.yml`.
