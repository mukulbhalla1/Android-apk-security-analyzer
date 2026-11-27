import {
  AlertTriangle,
  ArrowLeft,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileText,
  Info,
  Printer,
  ShieldAlert,
} from 'lucide-react';
import { useState } from 'react';
import type {
  ApkAnalysisReport,
  ExportedComponent,
  PermissionAnalysis,
  SecurityFinding,
  Severity,
} from '../types/analysis.ts';
import { formatBytes, formatDate, getSeverityColor } from '../utils/format.ts';
import { RiskGauge } from './RiskGauge.tsx';

interface AnalysisReportViewProps {
  report: ApkAnalysisReport;
  onBack: () => void;
}

function SeverityLabel({ severity }: { severity: Severity }) {
  const Icon =
    severity === 'High'
      ? ShieldAlert
      : severity === 'Medium'
        ? AlertTriangle
        : severity === 'Low'
          ? Info
          : CheckCircle2;

  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${getSeverityColor(severity)}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{severity}</span>
    </span>
  );
}

function FindingAccordionItem({
  finding,
  defaultExpanded,
}: {
  finding: SecurityFinding;
  defaultExpanded: boolean;
}) {
  const [expanded, setExpanded] = useState(defaultExpanded);

  return (
    <div className="border-b border-slate-800/80 last:border-b-0">
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        aria-expanded={expanded}
        className="flex min-h-[56px] w-full items-start justify-between gap-4 py-4 text-left transition-colors hover:bg-slate-800/20 px-1"
      >
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <SeverityLabel severity={finding.severity} />
            <span className="text-xs text-slate-400">{finding.category}</span>
            {finding.scoreImpact > 0 && (
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                +{finding.scoreImpact} risk pts
              </span>
            )}
          </div>
          <h3 className="mt-1.5 text-sm font-semibold text-slate-100 sm:text-base">
            {finding.title}
          </h3>
        </div>
        <span className="mt-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-slate-400">
          {expanded ? <ChevronUp className="h-4 w-4" /> : <ChevronDown className="h-4 w-4" />}
        </span>
      </button>

      {expanded && (
        <div className="space-y-3 pb-5 pl-1 pr-2 text-sm leading-relaxed text-slate-300">
          <div>
            <span className="text-xs font-semibold text-slate-400">Detected Evidence: </span>
            <code className="break-all rounded bg-[#0B101B] px-1.5 py-0.5 font-mono text-xs text-cyan-300">
              {finding.evidence}
            </code>
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-400">Explanation</div>
            <p className="mt-0.5 text-slate-200">{finding.explanation}</p>
          </div>
          <div>
            <div className="text-xs font-semibold text-slate-400">Why It Matters</div>
            <p className="mt-0.5 text-slate-300">{finding.whyItMatters}</p>
          </div>
          <div>
            <div className="text-xs font-semibold text-emerald-400">
              Recommended Security Improvement
            </div>
            <p className="mt-0.5 text-slate-200">{finding.recommendation}</p>
          </div>
        </div>
      )}
    </div>
  );
}

export function AnalysisReportView({ report, onBack }: AnalysisReportViewProps) {
  const [copiedHash, setCopiedHash] = useState(false);
  const [permFilter, setPermFilter] = useState<'all' | 'sensitive'>('all');
  const [showDownloadMenu, setShowDownloadMenu] = useState(false);
  const m = report.metadata;

  const filteredPermissions: PermissionAnalysis[] =
    permFilter === 'sensitive'
      ? report.permissions.filter((p) => p.tier !== 'Standard')
      : report.permissions;

  const handleCopySha256 = async () => {
    try {
      await navigator.clipboard.writeText(m.sha256);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  const componentGroups: Array<{ label: string; type: ExportedComponent['type']; total: number }> = [
    { label: 'Exported Activities', type: 'activity', total: report.componentTotals.activities },
    { label: 'Exported Services', type: 'service', total: report.componentTotals.services },
    {
      label: 'Exported Broadcast Receivers',
      type: 'receiver',
      total: report.componentTotals.receivers,
    },
    {
      label: 'Exported Content Providers',
      type: 'provider',
      total: report.componentTotals.providers,
    },
  ];

  return (
    <div className="space-y-6">
      {/* Top Action Bar */}
      <div className="no-print flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex min-h-[44px] items-center gap-2 self-start rounded-lg border border-slate-800 bg-[#101725] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-slate-700 hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          <span>Back to Dashboard</span>
        </button>

        <div className="relative flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowDownloadMenu((prev) => !prev)}
            className="inline-flex min-h-[44px] w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 sm:w-auto whitespace-nowrap shrink-0"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            <span>Download Security Report</span>
            <ChevronDown className="h-4 w-4" aria-hidden="true" />
          </button>

          {showDownloadMenu && (
            <div className="absolute right-0 top-12 z-30 w-60 rounded-lg border border-slate-700 bg-[#101725] p-1.5 shadow-xl">
              <a
                href={`/api/analyses/${encodeURIComponent(report.id)}/report?format=html`}
                download
                onClick={() => setShowDownloadMenu(false)}
                className="flex min-h-[44px] items-center gap-2.5 rounded-md px-3 py-2 text-sm text-slate-200 hover:bg-slate-800"
              >
                <FileText className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                <span>Download HTML Report</span>
              </a>
              <a
                href={`/api/analyses/${encodeURIComponent(report.id)}/report?format=txt`}
                download
                onClick={() => setShowDownloadMenu(false)}
                className="flex min-h-[44px] items-center gap-2.5 rounded-md px-3 py-2 text-sm text-slate-200 hover:bg-slate-800"
              >
                <FileText className="h-4 w-4 text-cyan-400" aria-hidden="true" />
                <span>Download TXT Report</span>
              </a>
              <button
                type="button"
                onClick={() => {
                  setShowDownloadMenu(false);
                  window.print();
                }}
                className="flex min-h-[44px] w-full items-center gap-2.5 rounded-md px-3 py-2 text-left text-sm text-slate-200 hover:bg-slate-800"
              >
                <Printer className="h-4 w-4 text-slate-300" aria-hidden="true" />
                <span>Print / Save as PDF</span>
              </button>
            </div>
          )}
        </div>
      </div>

      {/* 1. Header & Overall Security Risk Score */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <div className="border-b border-slate-800 pb-5">
          <h1 className="text-xl font-bold tracking-tight text-slate-100 sm:text-2xl">
            {m.appName}
          </h1>
          <div className="mt-1.5 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-xs text-slate-400">
            <span className="font-mono text-slate-300">{m.packageName}</span>
            <span aria-hidden="true">·</span>
            <span>
              Version {m.versionName ?? 'N/A'} (Code {m.versionCode ?? 'N/A'})
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Analyzed {formatDate(report.analyzedAt)}</span>
          </div>
        </div>

        <div className="mt-6 grid grid-cols-1 gap-8 lg:grid-cols-12 lg:items-center">
          <div className="lg:col-span-5">
            <RiskGauge score={report.riskScore} level={report.riskLevel} />
          </div>

          <div className="space-y-4 lg:col-span-7">
            <h2 className="text-sm font-semibold text-slate-200">Score Breakdown</h2>
            {report.scoreBreakdown.map((item) => {
              const pct =
                item.maxPoints > 0 ? Math.min(100, (item.points / item.maxPoints) * 100) : 0;
              return (
                <div key={item.category}>
                  <div className="flex items-baseline justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-200">{item.category}</span>
                    <span className="font-mono text-slate-300 tabular-nums">
                      {item.points} / {item.maxPoints} pts
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className="h-full bg-cyan-400 transition-all duration-300"
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{item.summary}</p>
                </div>
              );
            })}
          </div>
        </div>
      </section>

      {/* 2. APK Information & SHA-256 */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <h2 className="text-lg font-semibold text-slate-100">01. APK Information &amp; Integrity</h2>

        <div className="mt-4 grid grid-cols-1 gap-x-6 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">APK Filename</div>
            <div className="mt-1 truncate font-mono text-sm font-medium text-slate-100">
              {m.filename}
            </div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">File Size</div>
            <div className="mt-1 font-mono text-sm font-medium text-slate-100 tabular-nums">
              {formatBytes(m.fileSize)}
            </div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Minimum Android SDK</div>
            <div className="mt-1 text-sm font-medium text-slate-100">{m.minSdkLabel}</div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Target Android SDK</div>
            <div className="mt-1 text-sm font-medium text-slate-100">{m.targetSdkLabel}</div>
          </div>

          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Debuggable Flag</div>
            <div
              className={`mt-1 font-mono text-sm font-semibold ${
                m.debuggable ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {m.debuggable ? 'true (Enabled)' : 'false'}
            </div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Allow Backup</div>
            <div className="mt-1 font-mono text-sm font-medium text-slate-100">
              {m.allowBackup === null ? 'Not set (default)' : String(m.allowBackup)}
            </div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Cleartext Traffic</div>
            <div className="mt-1 font-mono text-sm font-medium text-slate-100">
              {m.usesCleartextTraffic === null
                ? 'Not set (default)'
                : String(m.usesCleartextTraffic)}
            </div>
          </div>
          <div className="border-b border-slate-800/70 pb-3">
            <div className="text-xs text-slate-400">Code Signing &amp; DEX</div>
            <div className="mt-1 text-sm font-medium text-slate-100">
              {m.signingSchemes.length > 0 ? m.signingSchemes.join(' + ') : 'No signature'} ·{' '}
              <span className="tabular-nums">{m.dexCount} DEX</span>
            </div>
          </div>
        </div>

        <div className="mt-5 flex flex-col gap-3 rounded-lg border border-slate-800 bg-[#0B101B] p-4 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <div className="text-xs font-medium text-slate-400">SHA-256 Cryptographic Hash</div>
            <div className="mt-1 break-all font-mono text-xs text-slate-200">{m.sha256}</div>
          </div>
          <button
            type="button"
            onClick={handleCopySha256}
            className="no-print inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-slate-700 bg-[#101725] px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-emerald-500/50 hover:text-emerald-300"
          >
            {copiedHash ? (
              <>
                <Check className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span>Copied</span>
              </>
            ) : (
              <>
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Copy Hash</span>
              </>
            )}
          </button>
        </div>

        {m.packageFormat === 'XAPK' && (
          <p className="mt-3 text-xs text-slate-400">
            Package Format: <span className="font-semibold text-cyan-300">XAPK Bundle</span> ·{' '}
            <span className="tabular-nums">{m.xapkSplitCount ?? 1} embedded APK(s)</span>
            {m.xapkSplits && m.xapkSplits.length > 0 && (
              <>
                {' '}
                (
                <span className="font-mono text-slate-300">
                  {m.xapkSplits.slice(0, 6).join(', ')}
                  {m.xapkSplits.length > 6 ? `, +${m.xapkSplits.length - 6} more` : ''}
                </span>
                )
              </>
            )}
          </p>
        )}

        {m.nativeAbis.length > 0 && (
          <p className="mt-3 text-xs text-slate-400">
            Native JNI libraries detected for ABIs:{' '}
            <span className="font-mono text-slate-200">{m.nativeAbis.join(', ')}</span>
          </p>
        )}
      </section>

      {/* 3. Security Configuration Findings */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-baseline sm:justify-between">
          <h2 className="text-lg font-semibold text-slate-100">
            02. Security Configuration Findings ({report.findings.length})
          </h2>
          <span className="text-xs text-slate-400">Tap any finding to expand remediation</span>
        </div>

        <div className="mt-3 divide-y divide-slate-800/80">
          {report.findings.map((finding, idx) => (
            <FindingAccordionItem
              key={finding.id}
              finding={finding}
              defaultExpanded={idx < 2 || finding.severity === 'High'}
            />
          ))}
        </div>
      </section>

      {/* 4. Permission Analysis */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-lg font-semibold text-slate-100">
              03. Permission Analysis ({report.permissions.length})
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Dangerous permissions are not automatically vulnerabilities; evaluate each permission
              against the application&apos;s documented purpose.
            </p>
          </div>

          <div
            className="no-print inline-flex self-start rounded-lg border border-slate-800 bg-[#0B101B] p-1"
            role="tablist"
            aria-label="Filter permissions"
          >
            <button
              type="button"
              role="tab"
              aria-selected={permFilter === 'all'}
              onClick={() => setPermFilter('all')}
              className={`min-h-[36px] rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                permFilter === 'all' ? 'bg-slate-800 text-slate-100' : 'text-slate-400'
              }`}
            >
              All ({report.permissions.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={permFilter === 'sensitive'}
              onClick={() => setPermFilter('sensitive')}
              className={`min-h-[36px] rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap ${
                permFilter === 'sensitive' ? 'bg-slate-800 text-slate-100' : 'text-slate-400'
              }`}
            >
              Sensitive Only ({report.permissions.filter((p) => p.tier !== 'Standard').length})
            </button>
          </div>
        </div>

        {filteredPermissions.length === 0 ? (
          <p className="mt-5 text-sm text-slate-400">
            No permissions match the current filter.
          </p>
        ) : (
          <>
            <div className="mt-4 hidden overflow-x-auto md:block">
              <table className="w-full border-collapse text-left text-sm">
                <thead>
                  <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                    <th className="py-3 pr-4">Permission</th>
                    <th className="py-3 px-4">Risk Tier</th>
                    <th className="py-3 px-4">Category</th>
                    <th className="py-3 pl-4">Contextual Review</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {filteredPermissions.map((p) => (
                    <tr key={p.name} className="align-top">
                      <td className="py-3.5 pr-4">
                        <div className="font-mono text-xs font-semibold text-slate-100">
                          {p.shortName}
                        </div>
                        <div className="mt-0.5 break-all font-mono text-[11px] text-slate-500">
                          {p.name}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 whitespace-nowrap">
                        <span
                          className={`text-xs font-semibold ${
                            p.tier === 'High'
                              ? 'text-rose-400'
                              : p.tier === 'Medium'
                                ? 'text-amber-400'
                                : 'text-slate-400'
                          }`}
                        >
                          {p.tier}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-xs text-slate-300 whitespace-nowrap">
                        {p.category}
                      </td>
                      <td className="py-3.5 pl-4 text-xs leading-relaxed text-slate-300">
                        <span className="text-slate-200">{p.description}</span>{' '}
                        <span className="text-slate-400">{p.contextualNote}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="mt-4 divide-y divide-slate-800/80 md:hidden">
              {filteredPermissions.map((p) => (
                <div key={p.name} className="py-3.5">
                  <div className="flex items-baseline justify-between gap-2">
                    <span className="break-all font-mono text-xs font-semibold text-slate-100">
                      {p.shortName}
                    </span>
                    <span
                      className={`shrink-0 text-xs font-semibold ${
                        p.tier === 'High'
                          ? 'text-rose-400'
                          : p.tier === 'Medium'
                            ? 'text-amber-400'
                            : 'text-slate-400'
                      }`}
                    >
                      {p.tier}
                    </span>
                  </div>
                  <div className="mt-0.5 text-xs text-slate-400">{p.category}</div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                    {p.description} {p.contextualNote}
                  </p>
                </div>
              ))}
            </div>
          </>
        )}
      </section>

      {/* 5. Exported Components */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <h2 className="text-lg font-semibold text-slate-100">04. Exported Components Surface</h2>
        <p className="mt-0.5 text-xs text-slate-400">
          Components reachable by other applications via explicit exports, intent filters, or legacy
          provider defaults.
        </p>

        <div className="mt-5 space-y-6">
          {componentGroups.map((group) => {
            const list = report.exportedComponents.filter((c) => c.type === group.type);
            return (
              <div key={group.type} className="border-t border-slate-800/80 pt-4 first:border-t-0 first:pt-0">
                <div className="flex items-baseline justify-between gap-2">
                  <h3 className="text-sm font-semibold text-slate-200">{group.label}</h3>
                  <span className="font-mono text-xs text-slate-400 tabular-nums">
                    {list.length} exported of {group.total} declared
                  </span>
                </div>

                {list.length === 0 ? (
                  <p className="mt-2 text-xs text-slate-500">None exported.</p>
                ) : (
                  <div className="mt-3 divide-y divide-slate-800/60">
                    {list.map((comp, idx) => (
                      <div key={`${comp.name}-${idx}`} className="py-3">
                        <div className="flex flex-wrap items-baseline justify-between gap-2">
                          <code className="break-all font-mono text-xs font-semibold text-slate-100">
                            {comp.name}
                          </code>
                          <span
                            className={`text-xs font-semibold ${
                              comp.riskLevel === 'High'
                                ? 'text-rose-400'
                                : comp.riskLevel === 'Medium'
                                  ? 'text-amber-400'
                                  : comp.riskLevel === 'Expected'
                                    ? 'text-emerald-400'
                                    : 'text-cyan-400'
                            }`}
                          >
                            {comp.riskLevel}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-x-2 text-xs text-slate-400">
                          <span>Export trigger: {comp.exportedReason}</span>
                          <span aria-hidden="true">·</span>
                          <span>Permission guard: {comp.permission ?? 'None'}</span>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed text-slate-300">{comp.note}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* 6. Security Recommendations */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <h2 className="text-lg font-semibold text-slate-100">05. Security Recommendations</h2>
        <ol className="mt-4 list-decimal space-y-2.5 pl-5 text-sm leading-relaxed text-slate-200">
          {report.recommendations.map((rec, idx) => (
            <li key={idx}>{rec}</li>
          ))}
        </ol>
        <p className="mt-6 border-t border-slate-800 pt-4 text-xs leading-relaxed text-slate-400">
          Limitation Notice: Static analysis inspects APK packaging, manifest configurations, and
          declared components without executing bytecode. It does not guarantee complete malware
          detection or cover runtime server-side logic.
        </p>
      </section>
    </div>
  );
}
