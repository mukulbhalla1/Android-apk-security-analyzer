import type { ApkAnalysisReport } from '../src/types/analysis.ts';

function escapeHtml(value: string | number | boolean | null | undefined): string {
  const str = String(value ?? '');
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function generateTextReport(report: ApkAnalysisReport): string {
  const m = report.metadata;
  const lines: string[] = [];

  lines.push('========================================================================');
  lines.push('ANDROID APK SECURITY ANALYZER - STATIC SECURITY REPORT');
  lines.push('========================================================================');
  lines.push(`Report ID:           ${report.id}`);
  lines.push(`Analyzed At (UTC):   ${report.analyzedAt}`);
  lines.push(`Overall Risk Score:  ${report.riskScore} / 100 (${report.riskLevel})`);
  lines.push('');
  lines.push('1. APPLICATION METADATA');
  lines.push('------------------------------------------------------------------------');
  lines.push(`Application Name:    ${m.appName}`);
  lines.push(`Package Name:        ${m.packageName}`);
  lines.push(`APK Filename:        ${m.filename}`);
  lines.push(`File Size:           ${formatBytes(m.fileSize)} (${m.fileSize} bytes)`);
  lines.push(`Version Name:        ${m.versionName ?? 'Not specified'}`);
  lines.push(`Version Code:        ${m.versionCode ?? 'Not specified'}`);
  lines.push(`Min SDK:             ${m.minSdkLabel}`);
  lines.push(`Target SDK:          ${m.targetSdkLabel}`);
  lines.push(`Debuggable Flag:     ${m.debuggable ? 'true (ENABLED)' : 'false'}`);
  lines.push(`Allow Backup:        ${m.allowBackup === null ? 'Not specified' : String(m.allowBackup)}`);
  lines.push(
    `Cleartext Traffic:   ${m.usesCleartextTraffic === null ? 'Not specified' : String(m.usesCleartextTraffic)}`,
  );
  lines.push(
    `Signing Schemes:     ${m.signingSchemes.length > 0 ? m.signingSchemes.join(', ') : 'None detected'}`,
  );
  lines.push(`DEX Files / ABIs:    ${m.dexCount} DEX / ${m.nativeAbis.join(', ') || 'Pure Dalvik/ART'}`);
  lines.push(`SHA-256 Hash:        ${m.sha256}`);
  lines.push('');
  lines.push('2. RISK SCORE BREAKDOWN');
  lines.push('------------------------------------------------------------------------');
  for (const item of report.scoreBreakdown) {
    lines.push(`- ${item.category}: ${item.points} / ${item.maxPoints} pts (${item.summary})`);
  }
  lines.push('');
  lines.push('3. SECURITY FINDINGS');
  lines.push('------------------------------------------------------------------------');
  for (const f of report.findings) {
    lines.push(`[${f.severity.toUpperCase()}] ${f.title} (+${f.scoreImpact} pts)`);
    lines.push(`  Category:       ${f.category}`);
    lines.push(`  Evidence:       ${f.evidence}`);
    lines.push(`  Explanation:    ${f.explanation}`);
    lines.push(`  Why It Matters: ${f.whyItMatters}`);
    lines.push(`  Recommendation: ${f.recommendation}`);
    lines.push('');
  }
  lines.push('4. PERMISSION ANALYSIS');
  lines.push('------------------------------------------------------------------------');
  if (report.permissions.length === 0) {
    lines.push('No <uses-permission> declarations found.');
  } else {
    for (const p of report.permissions) {
      lines.push(`- [${p.tier}] ${p.name} (${p.category})`);
      lines.push(`    ${p.description}`);
      lines.push(`    Context: ${p.contextualNote}`);
    }
  }
  lines.push('');
  lines.push('5. EXPORTED COMPONENTS');
  lines.push('------------------------------------------------------------------------');
  if (report.exportedComponents.length === 0) {
    lines.push('No exported components detected.');
  } else {
    for (const c of report.exportedComponents) {
      lines.push(
        `- [${c.riskLevel}] ${c.type.toUpperCase()}: ${c.name} (Reason: ${c.exportedReason}, Permission: ${c.permission ?? 'None'})`,
      );
      lines.push(`    ${c.note}`);
    }
  }
  lines.push('');
  lines.push('6. RECOMMENDED REMEDIATIONS');
  lines.push('------------------------------------------------------------------------');
  report.recommendations.forEach((rec, idx) => {
    lines.push(`${idx + 1}. ${rec}`);
  });
  lines.push('');
  lines.push('DISCLAIMER: This report reflects static manifest and archive analysis only.');
  lines.push('It does not execute the APK or guarantee complete malware detection.');

  return lines.join('\n');
}

export function generateHtmlReport(report: ApkAnalysisReport): string {
  const m = report.metadata;
  const riskColor =
    report.riskLevel === 'High Risk'
      ? '#DC2626'
      : report.riskLevel === 'Medium Risk'
        ? '#D97706'
        : '#059669';

  const findingsHtml = report.findings
    .map(
      (f) => `
      <div class="card">
        <div class="row-between">
          <strong>${escapeHtml(f.title)}</strong>
          <span class="sev sev-${escapeHtml(f.severity.toLowerCase())}">${escapeHtml(f.severity)} (+${escapeHtml(f.scoreImpact)} pts)</span>
        </div>
        <p class="meta">${escapeHtml(f.category)} · Evidence: <code>${escapeHtml(f.evidence)}</code></p>
        <p><strong>Explanation:</strong> ${escapeHtml(f.explanation)}</p>
        <p><strong>Why It Matters:</strong> ${escapeHtml(f.whyItMatters)}</p>
        <p><strong>Recommendation:</strong> ${escapeHtml(f.recommendation)}</p>
      </div>`,
    )
    .join('');

  const permissionsHtml =
    report.permissions.length === 0
      ? '<p>No permissions declared.</p>'
      : `<table>
          <thead>
            <tr><th>Permission</th><th>Tier</th><th>Category</th><th>Contextual Review</th></tr>
          </thead>
          <tbody>
            ${report.permissions
              .map(
                (p) => `
              <tr>
                <td><code>${escapeHtml(p.shortName)}</code><br><small>${escapeHtml(p.name)}</small></td>
                <td>${escapeHtml(p.tier)}</td>
                <td>${escapeHtml(p.category)}</td>
                <td>${escapeHtml(p.contextualNote)}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>`;

  const componentsHtml =
    report.exportedComponents.length === 0
      ? '<p>No exported components detected.</p>'
      : `<table>
          <thead>
            <tr><th>Type</th><th>Component Name</th><th>Permission Guard</th><th>Assessment</th></tr>
          </thead>
          <tbody>
            ${report.exportedComponents
              .map(
                (c) => `
              <tr>
                <td>${escapeHtml(c.type)}</td>
                <td><code>${escapeHtml(c.name)}</code></td>
                <td>${escapeHtml(c.permission ?? 'None')}</td>
                <td><strong>${escapeHtml(c.riskLevel)}</strong> — ${escapeHtml(c.note)}</td>
              </tr>`,
              )
              .join('')}
          </tbody>
        </table>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Security Report — ${escapeHtml(m.packageName)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px 16px; line-height: 1.55; }
    .container { max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; }
    h1 { margin: 0 0 6px; font-size: 24px; }
    h2 { margin: 28px 0 12px; font-size: 18px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }
    .subtitle { color: #475569; font-size: 14px; margin-bottom: 24px; }
    .score-box { display: flex; justify-content: space-between; align-items: center; padding: 16px 20px; border: 1px solid #cbd5e1; border-radius: 8px; background: #f8fafc; margin-bottom: 24px; }
    .score-num { font-size: 32px; font-weight: 700; color: ${riskColor}; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; }
    .kv { border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px 12px; }
    .kv label { display: block; font-size: 11px; text-transform: uppercase; color: #64748b; margin-bottom: 4px; }
    .kv span { font-size: 14px; font-weight: 600; word-break: break-word; }
    .card { border: 1px solid #e2e8f0; border-radius: 8px; padding: 14px 16px; margin-bottom: 12px; }
    .row-between { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; }
    .meta { color: #475569; font-size: 13px; margin: 6px 0 10px; }
    .sev { font-size: 12px; font-weight: 700; }
    .sev-high { color: #dc2626; }
    .sev-medium { color: #d97706; }
    .sev-low { color: #0284c7; }
    .sev-info { color: #059669; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 8px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 600; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; word-break: break-all; }
    .footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid #e2e8f0; font-size: 12px; color: #64748b; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Android APK Security Analyzer — Static Report</h1>
    <div class="subtitle">${escapeHtml(m.appName)} (${escapeHtml(m.packageName)}) · Analyzed ${escapeHtml(report.analyzedAt)}</div>

    <div class="score-box">
      <div>
        <div style="font-size:13px;color:#475569;">Overall Static Security Risk Score</div>
        <div style="font-size:20px;font-weight:700;color:${riskColor};">${escapeHtml(report.riskLevel)}</div>
      </div>
      <div class="score-num">${escapeHtml(report.riskScore)} / 100</div>
    </div>

    <h2>1. APK Information &amp; Integrity</h2>
    <div class="grid">
      <div class="kv"><label>Filename</label><span>${escapeHtml(m.filename)}</span></div>
      <div class="kv"><label>File Size</label><span>${escapeHtml(formatBytes(m.fileSize))}</span></div>
      <div class="kv"><label>Version</label><span>${escapeHtml(m.versionName ?? 'N/A')} (Code ${escapeHtml(m.versionCode ?? 'N/A')})</span></div>
      <div class="kv"><label>Min / Target SDK</label><span>${escapeHtml(m.minSdkLabel)} / ${escapeHtml(m.targetSdkLabel)}</span></div>
      <div class="kv"><label>Debuggable</label><span>${escapeHtml(m.debuggable ? 'true' : 'false')}</span></div>
      <div class="kv"><label>Allow Backup</label><span>${escapeHtml(m.allowBackup === null ? 'Default' : String(m.allowBackup))}</span></div>
      <div class="kv"><label>Cleartext Traffic</label><span>${escapeHtml(m.usesCleartextTraffic === null ? 'Default' : String(m.usesCleartextTraffic))}</span></div>
      <div class="kv"><label>Signing Schemes</label><span>${escapeHtml(m.signingSchemes.join(', ') || 'None detected')}</span></div>
    </div>
    <p style="margin-top:12px;"><strong>SHA-256:</strong> <code>${escapeHtml(m.sha256)}</code></p>

    <h2>2. Security Configuration Findings</h2>
    ${findingsHtml}

    <h2>3. Permission Analysis (${escapeHtml(report.permissions.length)})</h2>
    ${permissionsHtml}

    <h2>4. Exported Components (${escapeHtml(report.exportedComponents.length)})</h2>
    ${componentsHtml}

    <h2>5. Recommendations</h2>
    <ol>
      ${report.recommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}
    </ol>

    <div class="footer">
      Generated by Android APK Security Analyzer. Static analysis inspects manifest and archive structures without executing application code and does not guarantee complete malware detection.
    </div>
  </div>
</body>
</html>`;
}
