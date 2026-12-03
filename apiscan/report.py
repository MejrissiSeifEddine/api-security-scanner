"""Write the scan result as JSON, as HTML, or as text on the terminal."""
import json
from collections import Counter
from datetime import datetime, timezone

from jinja2 import Environment

from . import __version__
from .models import SEVERITIES

# autoescape matters: evidence strings contain data that came back from the
# scanned API, and must never be able to inject markup into the report.
_ENV = Environment(autoescape=True)

_HTML = _ENV.from_string("""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>apiscan report - {{ r.base_url }}</title>
<style>
body{font-family:system-ui,Arial,sans-serif;margin:2rem auto;max-width:60rem;padding:0 1rem;color:#1a1a1a}
h1{font-size:1.4rem} .meta{color:#555;font-size:.9rem}
.f{border:1px solid #ddd;border-left-width:6px;border-radius:4px;padding:.6rem 1rem;margin:1rem 0}
.critical{border-left-color:#7b1fa2}.high{border-left-color:#c62828}.medium{border-left-color:#ef6c00}
.low{border-left-color:#f9a825}.info{border-left-color:#607d8b}
.sev{font-weight:bold;text-transform:uppercase;font-size:.8rem}
code{background:#f4f4f4;padding:.1rem .3rem;border-radius:3px}
dt{font-weight:bold;margin-top:.4rem} dd{margin:0}
</style></head><body>
<h1>API security scan report</h1>
<p class="meta">Target: <code>{{ r.base_url }}</code> &middot; {{ generated }} &middot;
{{ r.operations }} operations in the spec &middot; {{ r.requests_sent }} requests sent &middot; apiscan {{ version }}</p>
<p>{% for s in severities %}<span class="sev">{{ s }}</span>: {{ counts.get(s, 0) }}{% if not loop.last %} &nbsp;|&nbsp; {% endif %}{% endfor %}</p>
{% if r.skipped %}<p class="meta">Not run: {{ r.skipped | join('; ') }}.</p>{% endif %}
{% for f in r.findings %}
<div class="f {{ f.severity }}">
<span class="sev">{{ f.severity }}</span> &middot; {{ f.owasp }}
<h2 style="font-size:1.05rem;margin:.3rem 0">{{ f.title }}</h2>
<code>{{ f.method }} {{ f.path }}</code>
<dl><dt>Evidence</dt><dd>{{ f.evidence }}</dd><dt>Fix</dt><dd>{{ f.remediation }}</dd></dl>
</div>
{% else %}<p>No findings.</p>{% endfor %}
<p class="meta">An automated scan finds only what its checks look for. An empty report does not prove the API is secure.</p>
</body></html>
""")


def _counts(result) -> Counter:
    return Counter(f.severity for f in result.findings)


def to_json(result) -> str:
    return json.dumps({
        "tool": "apiscan", "version": __version__,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "target": result.base_url,
        "operations": result.operations,
        "requests_sent": result.requests_sent,
        "summary": {s: _counts(result).get(s, 0) for s in SEVERITIES},
        "skipped": result.skipped,
        "findings": [f.to_dict() for f in result.findings],
    }, indent=2)


def to_html(result) -> str:
    return _HTML.render(
        r=result, counts=_counts(result), severities=list(reversed(SEVERITIES)), version=__version__,
        generated=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))


def to_text(result) -> str:
    lines = [f"Target {result.base_url} - {result.operations} operations, {result.requests_sent} requests sent"]
    for f in result.findings:
        lines.append(f"[{f.severity.upper():8}] {f.title}")
        lines.append(f"           {f.method} {f.path}  ({f.owasp})")
        lines.append(f"           {f.evidence}")
    for note in result.skipped:
        lines.append(f"[not run ] {note}")
    counts = _counts(result)
    lines.append("Summary: " + ", ".join(f"{counts.get(s, 0)} {s}" for s in reversed(SEVERITIES)))
    return "\n".join(lines)
