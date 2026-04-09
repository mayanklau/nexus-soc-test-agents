"""HTML report rendering."""
from __future__ import annotations

from pathlib import Path

from jinja2 import Template

from harness.runner import RunReport

_TEMPLATE = Template(
    """<!doctype html>
<html><head><meta charset="utf-8"><title>NEXUS-SOC Test Report {{ r.run_id }}</title>
<style>
 body{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;margin:32px;color:#111;background:#f8fafc}
 h1{margin-bottom:0}.meta{color:#64748b;font-size:13px;margin-bottom:24px}
 table{border-collapse:collapse;width:100%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.06);margin-bottom:24px}
 th,td{padding:10px 12px;border-bottom:1px solid #e2e8f0;text-align:left;font-size:13px}
 th{background:#f1f5f9;font-weight:600}
 .pass{color:#16a34a;font-weight:600}.fail{color:#dc2626;font-weight:600}
 .slo{color:#b45309;font-size:12px}
 .agent{margin-top:32px}.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px}
 .b-pass{background:#dcfce7;color:#166534}.b-fail{background:#fee2e2;color:#991b1b}
 details{margin-top:8px}summary{cursor:pointer;color:#2563eb;font-size:12px}
 code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-size:12px}
</style></head><body>
<h1>NEXUS-SOC Test Report</h1>
<div class="meta">Run <code>{{ r.run_id }}</code> · {{ r.duration_s }}s · {{ r.agents|length }} agents</div>

<table>
<tr><th>Agent</th><th>Total</th><th>Passed</th><th>Failed</th><th>Pass rate</th>
<th>Precision</th><th>Recall</th><th>F1</th><th>p95 (ms)</th><th>SLO</th></tr>
{% for a in r.agents %}{% set s = a.summary %}
<tr>
 <td><strong>{{ s.agent }}</strong></td>
 <td>{{ s.total }}</td>
 <td class="pass">{{ s.passed }}</td>
 <td class="{{ 'fail' if s.failed else '' }}">{{ s.failed }}</td>
 <td>{{ (s.pass_rate * 100) | round(1) }}%</td>
 <td>{{ s.confusion.precision }}</td>
 <td>{{ s.confusion.recall }}</td>
 <td>{{ s.confusion.f1 }}</td>
 <td>{{ s.latency.p95_ms if s.latency.count else '—' }}</td>
 <td>{% if s.slo_breaches %}<span class="badge b-fail">BREACH</span>{% else %}<span class="badge b-pass">OK</span>{% endif %}</td>
</tr>
{% endfor %}
</table>

{% for a in r.agents %}{% set s = a.summary %}
<div class="agent">
<h2>{{ s.agent }} <span class="badge {{ 'b-fail' if s.failed else 'b-pass' }}">
{{ s.passed }}/{{ s.total }}</span></h2>
{% if s.slo_breaches %}<div class="slo">SLO breaches: {{ s.slo_breaches | join('; ') }}</div>{% endif %}
<table>
<tr><th>Case</th><th>Result</th><th>Latency</th><th>Reasons</th></tr>
{% for c in a.cases %}
<tr>
 <td><code>{{ c.case_id }}</code></td>
 <td class="{{ 'pass' if c.passed else 'fail' }}">{{ 'PASS' if c.passed else 'FAIL' }}</td>
 <td>{{ c.latency_ms | round(1) }} ms</td>
 <td>{{ c.reasons | join('; ') }}</td>
</tr>
{% endfor %}
</table>
</div>
{% endfor %}
</body></html>"""
)


def render_html(report: RunReport, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    html = _TEMPLATE.render(r=report.to_dict())
    path = out_dir / f"{report.run_id}.html"
    path.write_text(html)
    return path
