import { ArrowLeft, Check, Copy } from 'lucide-react';
import { useState } from 'react';
import type { ApkAnalysisReport } from '../types/analysis.ts';
import { formatBytes, formatDate } from '../utils/format.ts';
import { RiskGauge } from './RiskGauge.tsx';

interface AnalysisReportViewProps {
  report: ApkAnalysisReport;
  onBack: () => void;
}

export function AnalysisReportView({ report, onBack }: AnalysisReportViewProps) {
  const [copiedHash, setCopiedHash] = useState(false);
  const m = report.metadata;

  const handleCopySha256 = async () => {
    try {
      await navigator.clipboard.writeText(m.sha256);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Action Bar */}
      <div className="no-print flex items-center justify-between">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex min-h-[44px] items-center gap-2 self-start rounded-lg border border-slate-800 bg-[#101725] px-4 py-2 text-sm font-medium text-slate-200 transition-colors hover:border-slate-700 hover:text-white"
        >
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          <span>Back to Dashboard</span>
        </button>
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

      {/* 2. Security Recommendations */}
      <section className="print-surface rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-7">
        <h2 className="text-lg font-semibold text-slate-100">02. Security Recommendations</h2>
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
