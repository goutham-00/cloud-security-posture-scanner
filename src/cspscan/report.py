"""JSON and HTML report generation."""

from __future__ import annotations

import html
import json
from datetime import datetime, timezone

from .models import Finding
from .scoring import counts, grade, score

_COLORS = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
    "LOW": "#1d4ed8",
}


def build_summary(findings: list[Finding], meta: dict | None = None) -> dict:
    value = score(findings)
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "score": value,
        "grade": grade(value),
        "counts": counts(findings),
        "total_findings": len(findings),
        "meta": meta or {},
    }


def to_json(findings: list[Finding], meta: dict | None = None) -> str:
    payload = {
        "summary": build_summary(findings, meta),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def to_html(findings: list[Finding], meta: dict | None = None) -> str:
    summary = build_summary(findings, meta)
    esc = html.escape

    rows = []
    for f in findings:
        color = _COLORS[f.severity.name]
        rows.append(
            "<tr>"
            f'<td><span class="sev" style="background:{color}">{esc(f.severity.name)}</span></td>'
            f"<td>{esc(f.check_id)}</td>"
            f"<td>{esc(f.resource)}</td>"
            f"<td><strong>{esc(f.title)}</strong><br>{esc(f.detail)}</td>"
            f"<td>{esc(f.remediation)}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="5">No findings. Nice work.</td></tr>')

    chips = "".join(
        f'<span class="chip" style="border-color:{_COLORS[name]}">{esc(name)}: {n}</span>'
        for name, n in summary["counts"].items()
    )
    meta_line = " | ".join(f"{esc(str(k))}: {esc(str(v))}" for k, v in summary["meta"].items())

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Cloud Security Posture Report</title>
<style>
  body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 1100px; padding: 0 1rem; color: #111; }}
  h1 {{ margin-bottom: .25rem; }}
  .muted {{ color: #555; font-size: .9rem; }}
  .score {{ font-size: 3rem; font-weight: 700; margin: 1rem 0 .25rem; }}
  .chip {{ display: inline-block; border: 2px solid; border-radius: 999px; padding: .15rem .7rem; margin: 0 .4rem .4rem 0; font-size: .85rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 1.5rem; font-size: .9rem; }}
  th, td {{ border-bottom: 1px solid #ddd; text-align: left; padding: .6rem; vertical-align: top; }}
  th {{ background: #f4f4f5; }}
  .sev {{ color: #fff; padding: .15rem .5rem; border-radius: 4px; font-size: .75rem; font-weight: 600; }}
  @media (prefers-color-scheme: dark) {{
    body {{ background: #111; color: #eee; }}
    th {{ background: #222; }} th, td {{ border-color: #333; }}
    .muted {{ color: #aaa; }}
  }}
</style>
</head>
<body>
<h1>Cloud Security Posture Report</h1>
<div class="muted">Generated {esc(summary["generated_at"])} {("| " + meta_line) if meta_line else ""}</div>
<div class="score">{summary["score"]}/100 &nbsp;Grade {esc(summary["grade"])}</div>
<div>{chips}</div>
<table>
<thead><tr><th>Severity</th><th>Check</th><th>Resource</th><th>Finding</th><th>How to fix</th></tr></thead>
<tbody>
{chr(10).join(rows)}
</tbody>
</table>
</body>
</html>
"""
