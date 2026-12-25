"""Report renderers: text, JSON, Markdown, standalone HTML, SARIF."""
from __future__ import annotations

import html
import json

from .models import ScanReport, Severity
from .rules import RULES

_SEVERITY_ICON = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "info": "INFO",
}
_SEVERITY_COLOR = {
    "critical": "#b91c1c", "high": "#ea580c", "medium": "#d97706",
    "low": "#2563eb", "info": "#64748b",
}


def render_text(report: ScanReport) -> str:
    lines = [
        "Agent Skill Security Scanner",
        "=" * 32,
        f"Score: {report.score}/100 (grade {report.grade})  "
        f"Files: {len(report.files)}  Findings: {len(report.findings)}",
        "Counts: " + ", ".join(f"{k}={v}" for k, v in report.counts.items()),
        "",
    ]
    for file in report.files:
        lines.append(f"{file.path}  score {file.score}/100 ({file.grade})")
        if not file.findings:
            lines.append("  No findings. This skill passed every enabled rule.")
        for finding in file.findings:
            lines.append(
                f"  [{_SEVERITY_ICON[finding.severity.value]}] {finding.rule_id} "
                f"line {finding.line}: {finding.title}"
            )
            lines.append(f"      evidence: {finding.evidence}")
            lines.append(f"      fix: {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: ScanReport) -> str:
    lines = [
        "# Agent Skill Security Report",
        "",
        f"**Score:** {report.score}/100 (grade {report.grade}) · "
        f"**Files scanned:** {len(report.files)} · "
        f"**Findings:** {len(report.findings)}",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in Severity:
        lines.append(f"| {severity.value} | {report.counts[severity.value]} |")
    lines.append("")
    if report.category_counts:
        lines += ["## Findings by category", "", "| Category | Count |", "| --- | ---: |"]
        for category, count in report.category_counts.items():
            lines.append(f"| {category} | {count} |")
        lines.append("")
    for file in report.files:
        lines += [f"## `{file.path}` — {file.score}/100 ({file.grade})", ""]
        if not file.findings:
            lines += ["No findings. This skill passed every enabled rule.", ""]
            continue
        lines += [
            "| Line | Severity | Rule | Finding | Evidence |",
            "| ---: | --- | --- | --- | --- |",
        ]
        for finding in file.findings:
            evidence = finding.evidence.replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| {finding.line} | {finding.severity.value} | {finding.rule_id} "
                f"| {finding.title} | `{evidence}` |"
            )
        lines.append("")
        lines.append("### Remediation")
        lines.append("")
        seen: set[str] = set()
        for finding in file.findings:
            if finding.rule_id in seen:
                continue
            seen.add(finding.rule_id)
            lines.append(f"- **{finding.rule_id} {finding.title}:** {finding.remediation}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_html(report: ScanReport) -> str:
    esc = html.escape
    circumference = 2 * 3.14159 * 52
    filled = circumference * report.score / 100
    score_color = "#16a34a" if report.score >= 75 else "#d97706" if report.score >= 40 else "#b91c1c"

    category_rows = "".join(
        f'<div class="bar-row"><span>{esc(cat)}</span>'
        f'<div class="bar"><i style="width:{min(100, count * 12)}%"></i></div>'
        f"<b>{count}</b></div>"
        for cat, count in report.category_counts.items()
    ) or '<p class="muted">No category findings.</p>'

    file_sections = []
    for file in report.files:
        if file.findings:
            rows = "".join(
                "<tr>"
                f"<td>{f.line}</td>"
                f'<td><span class="badge" style="background:{_SEVERITY_COLOR[f.severity.value]}">'
                f"{f.severity.value}</span></td>"
                f"<td><code>{esc(f.rule_id)}</code></td>"
                f"<td>{esc(f.title)}<div class='evidence'>{esc(f.evidence)}</div>"
                f"<div class='fix'>{esc(f.remediation)}</div></td></tr>"
                for f in file.findings
            )
            body = (
                "<table><thead><tr><th>Line</th><th>Severity</th><th>Rule</th>"
                f"<th>Finding</th></tr></thead><tbody>{rows}</tbody></table>"
            )
        else:
            body = '<p class="clean">No findings. This skill passed every enabled rule.</p>'
        file_sections.append(
            f'<section class="card"><h2>{esc(file.path)}</h2>'
            f'<p class="muted">Score {file.score}/100 · grade {esc(file.grade)} · '
            f"{len(file.findings)} findings</p>{body}</section>"
        )

    counts = "".join(
        f'<div class="stat"><b style="color:{_SEVERITY_COLOR[s.value]}">'
        f"{report.counts[s.value]}</b><span>{s.value}</span></div>"
        for s in Severity
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Agent Skill Security Report</title>
<style>
  :root {{ color-scheme: light; }}
  body {{ font-family: Inter, Segoe UI, system-ui, sans-serif; margin: 0;
         background: #f1f5f9; color: #0f172a; }}
  header {{ background: linear-gradient(120deg, #0f172a, #1e3a5f); color: #fff;
           padding: 36px 24px; }}
  header h1 {{ margin: 0 0 6px; font-size: 28px; }}
  header p {{ margin: 0; color: #cbd5e1; }}
  main {{ max-width: 1080px; margin: -24px auto 48px; padding: 0 20px; }}
  .grid {{ display: grid; grid-template-columns: 240px 1fr; gap: 18px; }}
  @media (max-width: 760px) {{ .grid {{ grid-template-columns: 1fr; }} }}
  .card {{ background: #fff; border-radius: 16px; padding: 22px;
          box-shadow: 0 8px 24px rgba(15,23,42,.08); margin-bottom: 18px; }}
  .ring {{ display: block; margin: 0 auto; }}
  .grade {{ text-align: center; font-size: 15px; color: #475569; }}
  .stats {{ display: flex; gap: 22px; flex-wrap: wrap; }}
  .stat b {{ font-size: 30px; display: block; }}
  .stat span {{ color: #64748b; text-transform: capitalize; }}
  .bar-row {{ display: grid; grid-template-columns: 180px 1fr 28px; gap: 10px;
             align-items: center; margin: 8px 0; font-size: 14px; }}
  .bar {{ background: #e2e8f0; border-radius: 99px; height: 10px; }}
  .bar i {{ display: block; height: 100%; border-radius: 99px;
           background: linear-gradient(90deg, #2563eb, #7c3aed); }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 9px 8px; border-bottom: 1px solid #e2e8f0;
           vertical-align: top; }}
  .badge {{ color: #fff; border-radius: 99px; padding: 2px 10px; font-size: 12px;
           font-weight: 600; text-transform: capitalize; }}
  .evidence {{ font-family: ui-monospace, Consolas, monospace; font-size: 12.5px;
              background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px;
              padding: 6px 8px; margin-top: 6px; word-break: break-word; }}
  .fix {{ color: #475569; margin-top: 6px; }}
  .muted {{ color: #64748b; }} .clean {{ color: #16a34a; font-weight: 600; }}
  footer {{ text-align: center; color: #94a3b8; font-size: 13px; padding-bottom: 32px; }}
</style>
</head>
<body>
<header>
  <h1>Agent Skill Security Report</h1>
  <p>Offline deterministic scan of AI agent skill files · {len(report.files)} file(s) · {len(report.findings)} finding(s)</p>
</header>
<main>
  <div class="grid">
    <section class="card">
      <svg class="ring" width="140" height="140" viewBox="0 0 140 140" role="img" aria-label="Score {report.score} of 100">
        <circle cx="70" cy="70" r="52" fill="none" stroke="#e2e8f0" stroke-width="14"/>
        <circle cx="70" cy="70" r="52" fill="none" stroke="{score_color}" stroke-width="14"
          stroke-linecap="round" stroke-dasharray="{filled:.1f} {circumference:.1f}"
          transform="rotate(-90 70 70)"/>
        <text x="70" y="70" text-anchor="middle" font-size="34" font-weight="700" fill="#0f172a">{report.score}</text>
        <text x="70" y="92" text-anchor="middle" font-size="13" fill="#64748b">of 100</text>
      </svg>
      <p class="grade">Grade <b>{esc(report.grade)}</b></p>
    </section>
    <section class="card">
      <div class="stats">{counts}</div>
      <h3>Findings by category</h3>
      {category_rows}
    </section>
  </div>
  {''.join(file_sections)}
</main>
<footer>Generated locally by agent-skill-security-scanner · no data left this machine</footer>
</body>
</html>
"""


def render_sarif(report: ScanReport) -> str:
    """SARIF 2.1.0 shaped output for code scanning dashboards."""
    level = {"critical": "error", "high": "error", "medium": "warning",
             "low": "note", "info": "note"}
    rules_meta = [
        {
            "id": rule.rule_id,
            "name": rule.title.replace(" ", ""),
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.remediation},
            "properties": {"category": rule.category, "severity": rule.severity.value},
        }
        for rule in RULES
    ]
    results = [
        {
            "ruleId": f.rule_id,
            "level": level[f.severity.value],
            "message": {"text": f"{f.title}. {f.remediation}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.path},
                    "region": {"startLine": f.line, "startColumn": f.column,
                               "snippet": {"text": f.evidence}},
                }
            }],
        }
        for f in report.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "agent-skill-security-scanner",
                "version": "1.0.0",
                "informationUri": "https://github.com/faryal-anum/agent-skill-security-scanner",
                "rules": rules_meta,
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False) + "\n"


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "markdown": render_markdown,
    "html": render_html,
    "sarif": render_sarif,
}
