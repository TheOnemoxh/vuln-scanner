"""Self-contained HTML report.

Reports contain attack payloads, so the template auto-escapes everything and the page
ships its own Content-Security-Policy: only its one inline script (pinned by hash) may run.
"""

from __future__ import annotations

import base64
import hashlib
from collections import Counter

from jinja2 import Environment, PackageLoader, select_autoescape

from webprobe.models import ScanResult, Severity

SCRIPT = """
(() => {
  const findings = [...document.querySelectorAll('details.finding')];
  const buttons = [...document.querySelectorAll('#filters button[data-sev]')];
  const query = document.getElementById('q');
  const confidence = document.getElementById('confidence');
  const count = document.getElementById('count');
  const apply = () => {
    const on = new Set(buttons.filter(b => b.getAttribute('aria-pressed') === 'true').map(b => b.dataset.sev));
    const text = query.value.trim().toLowerCase();
    let shown = 0;
    for (const f of findings) {
      const ok = on.has(f.dataset.sev) && (!confidence.value || f.dataset.conf === confidence.value)
        && (!text || f.dataset.text.includes(text));
      f.hidden = !ok;
      if (ok) shown++;
    }
    count.textContent = `${shown} of ${findings.length} shown`;
  };
  buttons.forEach(b => b.addEventListener('click', () => {
    b.setAttribute('aria-pressed', b.getAttribute('aria-pressed') === 'true' ? 'false' : 'true');
    apply();
  }));
  query.addEventListener('input', apply);
  confidence.addEventListener('change', apply);
  document.querySelectorAll('button.copy').forEach(b => b.addEventListener('click', e => {
    e.preventDefault();
    const text = b.parentElement.textContent.replace(/^Copy/, '');
    navigator.clipboard.writeText(text).then(() => { b.textContent = 'Copied'; setTimeout(() => b.textContent = 'Copy', 1200); });
  }));
  apply();
})();
""".strip()

_env = Environment(
    loader=PackageLoader("webprobe.report", "templates"),
    autoescape=select_autoescape(["html", "j2"], default=True),
    trim_blocks=True,
    lstrip_blocks=True,
)


def script_hash(script: str) -> str:
    digest = hashlib.sha256(script.encode()).digest()
    return "sha256-" + base64.b64encode(digest).decode()


def render(result: ScanResult) -> str:
    counts = result.counts()
    severities = list(reversed(list(Severity)))
    by_owasp = Counter(f.owasp for f in result.findings if f.owasp)
    by_rule = Counter(f.rule_id for f in result.findings)
    return _env.get_template("report.html.j2").render(
        result=result,
        counts=counts,
        total=sum(counts.values()),
        severities=severities,
        by_owasp=sorted(by_owasp.items()),
        by_rule=by_rule.most_common(),
        script=SCRIPT,
        script_hash=script_hash(SCRIPT),
    )
