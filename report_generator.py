"""HTML and plain-text security report generators with strict HTML escaping."""

from __future__ import annotations

import html
from typing import Any


def _esc(val: Any) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def _format_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def generate_text_report(report: dict[str, Any]) -> str:
    m = report["metadata"]
    lines = [
        "========================================================================",
        "ANDROID APK SECURITY ANALYZER - STATIC SECURITY REPORT",
        "========================================================================",
        f"Report ID:           {report['id']}",
        f"Analyzed At (UTC):   {report['analyzedAt']}",
        f"Overall Risk Score:  {report['riskScore']} / 100 ({report['riskLevel']})",
        "",
        "1. APPLICATION METADATA",
        "------------------------------------------------------------------------",
        f"Application Name:    {m['appName']}",
        f"Package Name:        {m['packageName']}",
        f"Filename:            {m['filename']}",
        f"Package Format:      {m.get('packageFormat', 'APK')}",
        f"File Size:           {_format_bytes(m['fileSize'])} ({m['fileSize']} bytes)",
        f"Version Name:        {m.get('versionName') or 'Not specified'}",
        f"Version Code:        {m.get('versionCode') or 'Not specified'}",
        f"Min SDK:             {m['minSdkLabel']}",
        f"Target SDK:          {m['targetSdkLabel']}",
        f"Debuggable Flag:     {'true (ENABLED)' if m['debuggable'] else 'false'}",
        f"Allow Backup:        {'Not specified' if m.get('allowBackup') is None else m['allowBackup']}",
        f"Cleartext Traffic:   {'Not specified' if m.get('usesCleartextTraffic') is None else m['usesCleartextTraffic']}",
        f"Signing Schemes:     {', '.join(m['signingSchemes']) if m['signingSchemes'] else 'None detected'}",
        f"DEX Files / ABIs:    {m['dexCount']} DEX / {', '.join(m['nativeAbis']) if m['nativeAbis'] else 'Pure Dalvik/ART'}",
        f"SHA-256 Hash:        {m['sha256']}",
        "",
        "2. RISK SCORE BREAKDOWN",
        "------------------------------------------------------------------------",
    ]
    for item in report["scoreBreakdown"]:
        lines.append(f"- {item['category']}: {item['points']} / {item['maxPoints']} pts ({item['summary']})")

    lines.extend(["", "3. SECURITY FINDINGS", "------------------------------------------------------------------------"])
    for f in report["findings"]:
        lines.append(f"[{f['severity'].upper()}] {f['title']} (+{f['scoreImpact']} pts)")
        lines.append(f"  Category:       {f['category']}")
        lines.append(f"  Evidence:       {f['evidence']}")
        lines.append(f"  Explanation:    {f['explanation']}")
        lines.append(f"  Why It Matters: {f['whyItMatters']}")
        lines.append(f"  Recommendation: {f['recommendation']}")
        lines.append("")

    lines.extend(["4. PERMISSION ANALYSIS", "------------------------------------------------------------------------"])
    if not report["permissions"]:
        lines.append("No <uses-permission> declarations found.")
    else:
        for p in report["permissions"]:
            lines.append(f"- [{p['tier']}] {p['name']} ({p['category']})")
            lines.append(f"    {p['description']}")
            lines.append(f"    Context: {p['contextualNote']}")

    lines.extend(["", "5. EXPORTED COMPONENTS", "------------------------------------------------------------------------"])
    if not report["exportedComponents"]:
        lines.append("No exported components detected.")
    else:
        for c in report["exportedComponents"]:
            lines.append(
                f"- [{c['riskLevel']}] {c['type'].upper()}: {c['name']} (Reason: {c['exportedReason']}, Permission: {c.get('permission') or 'None'})"
            )
            lines.append(f"    {c['note']}")

    lines.extend(["", "6. RECOMMENDED REMEDIATIONS", "------------------------------------------------------------------------"])
    for idx, rec in enumerate(report["recommendations"], start=1):
        lines.append(f"{idx}. {rec}")

    lines.extend([
        "",
        "DISCLAIMER: This report reflects static manifest and archive analysis only.",
        "It does not execute the APK or guarantee complete malware detection.",
    ])
    return "\n".join(lines)


def generate_html_report(report: dict[str, Any]) -> str:
    m = report["metadata"]
    risk_color = (
        "#DC2626"
        if report["riskLevel"] == "High Risk"
        else "#D97706"
        if report["riskLevel"] == "Medium Risk"
        else "#059669"
    )

    findings_html = "".join(
        f"""
        <div class="card">
          <div class="row-between">
            <strong>{_esc(f['title'])}</strong>
            <span class="sev sev-{_esc(f['severity'].lower())}">{_esc(f['severity'])} (+{_esc(f['scoreImpact'])} pts)</span>
          </div>
          <p class="meta">{_esc(f['category'])} · Evidence: <code>{_esc(f['evidence'])}</code></p>
          <p><strong>Explanation:</strong> {_esc(f['explanation'])}</p>
          <p><strong>Why It Matters:</strong> {_esc(f['whyItMatters'])}</p>
          <p><strong>Recommendation:</strong> {_esc(f['recommendation'])}</p>
        </div>
        """
        for f in report["findings"]
    )

    if not report["permissions"]:
        perms_html = "<p>No permissions declared.</p>"
    else:
        perm_rows = "".join(
            f"""
            <tr>
              <td><code>{_esc(p['shortName'])}</code><br><small>{_esc(p['name'])}</small></td>
              <td>{_esc(p['tier'])}</td>
              <td>{_esc(p['category'])}</td>
              <td>{_esc(p['contextualNote'])}</td>
            </tr>
            """
            for p in report["permissions"]
        )
        perms_html = f"""
        <table>
          <thead><tr><th>Permission</th><th>Tier</th><th>Category</th><th>Contextual Review</th></tr></thead>
          <tbody>{perm_rows}</tbody>
        </table>
        """

    if not report["exportedComponents"]:
        comps_html = "<p>No exported components detected.</p>"
    else:
        comp_rows = "".join(
            f"""
            <tr>
              <td>{_esc(c['type'])}</td>
              <td><code>{_esc(c['name'])}</code></td>
              <td>{_esc(c.get('permission') or 'None')}</td>
              <td><strong>{_esc(c['riskLevel'])}</strong> — {_esc(c['note'])}</td>
            </tr>
            """
            for c in report["exportedComponents"]
        )
        comps_html = f"""
        <table>
          <thead><tr><th>Type</th><th>Component Name</th><th>Permission Guard</th><th>Assessment</th></tr></thead>
          <tbody>{comp_rows}</tbody>
        </table>
        """

    recs_html = "".join(f"<li>{_esc(r)}</li>" for r in report["recommendations"])

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Report — {_esc(m['packageName'])}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px 16px; line-height: 1.55; }}
    .container {{ max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; }}
    h1 {{ margin: 0 0 6px; font-size: 24px; }}
    h2 {{ margin: 28px 0 12px; font-size: 18px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    .subtitle {{ color: #475569; font-size: 14px; margin-bottom: 24px; }}
    .score-box {{ display: flex; justify-content: space-between; align-items: center; padding: 16px 20px; border: 1px solid #cbd5e1; border-radius: 8px; background: #f8fafc; margin-bottom: 24px; }}
    .score-num {{ font-size: 32px; font-weight: 700; color: {risk_color}; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }}
    .kv {{ border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; }}
    .kv label {{ display: block; font-size: 11px; text-transform: uppercase; color: #64748b; margin-bottom: 4px; }}
    .kv span {{ font-size: 14px; font-weight: 600; word-break: break-word; }}
    .card {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }}
    .row-between {{ display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }}
    .meta {{ color: #475569; font-size: 13px; margin: 6px 0 10px; }}
    .sev {{ font-size: 12px; font-weight: 700; }}
    .sev-high {{ color: #dc2626; }}
    .sev-medium {{ color: #d97706; }}
    .sev-low {{ color: #0284c7; }}
    .sev-info {{ color: #059669; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }}
    th {{ background: #f1f5f9; font-weight: 600; }}
    code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; word-break: break-all; }}
    .footer {{ margin-top: 32px; padding-top: 16px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>Android APK Security Analyzer — Static Report</h1>
    <div class="subtitle">{_esc(m['appName'])} ({_esc(m['packageName'])}) · Analyzed {_esc(report['analyzedAt'])}</div>

    <div class="score-box">
      <div>
        <div style="font-size:13px;color:#475569;">Overall Static Security Risk Score</div>
        <div style="font-size:20px;font-weight:700;color:{risk_color};">{_esc(report['riskLevel'])}</div>
      </div>
      <div class="score-num">{_esc(report['riskScore'])} / 100</div>
    </div>

    <h2>1. APK Information &amp; Integrity</h2>
    <div class="grid">
      <div class="kv"><label>Filename</label><span>{_esc(m['filename'])}</span></div>
      <div class="kv"><label>Format</label><span>{_esc(m.get('packageFormat', 'APK'))}</span></div>
      <div class="kv"><label>File Size</label><span>{_esc(_format_bytes(m['fileSize']))}</span></div>
      <div class="kv"><label>Version</label><span>{_esc(m.get('versionName') or 'N/A')} (Code {_esc(m.get('versionCode') or 'N/A')})</span></div>
      <div class="kv"><label>Min / Target SDK</label><span>{_esc(m['minSdkLabel'])} / {_esc(m['targetSdkLabel'])}</span></div>
      <div class="kv"><label>Debuggable</label><span>{'true' if m['debuggable'] else 'false'}</span></div>
      <div class="kv"><label>Allow Backup</label><span>{_esc('Default' if m.get('allowBackup') is None else m['allowBackup'])}</span></div>
      <div class="kv"><label>Cleartext Traffic</label><span>{_esc('Default' if m.get('usesCleartextTraffic') is None else m['usesCleartextTraffic'])}</span></div>
    </div>
    <p style="margin-top:12px;"><strong>SHA-256:</strong> <code>{_esc(m['sha256'])}</code></p>

    <h2>2. Security Configuration Findings</h2>
    {findings_html}

    <h2>3. Permission Analysis ({_esc(len(report['permissions']))})</h2>
    {perms_html}

    <h2>4. Exported Components ({_esc(len(report['exportedComponents']))})</h2>
    {comps_html}

    <h2>5. Recommendations</h2>
    <ol>{recs_html}</ol>

    <div class="footer">
      Generated by Android APK Security Analyzer. Static analysis inspects manifest and archive structures without executing application code and does not guarantee complete malware detection.
    </div>
  </div>
</body>
</html>"""
