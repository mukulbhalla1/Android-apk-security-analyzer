import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  FileSearch,
  Search,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { useState } from 'react';
import type { AnalysisHistoryItem, RiskLevel } from '../types/analysis.ts';
import { formatBytes, formatDate, getRiskTextColor } from '../utils/format.ts';

interface HistorySectionProps {
  items: AnalysisHistoryItem[];
  isLoading: boolean;
  searchQuery: string;
  riskFilter: string;
  onSearchChange: (value: string) => void;
  onRiskFilterChange: (value: string) => void;
  onOpenReport: (id: string) => void;
  onDeleteReport: (id: string) => Promise<void>;
  onSelectApkClick: () => void;
}

const FILTER_OPTIONS = ['All', 'High Risk', 'Medium Risk', 'Low Risk'] as const;

function RiskLabel({ level }: { level: RiskLevel }) {
  const Icon =
    level === 'High Risk' ? ShieldAlert : level === 'Medium Risk' ? AlertTriangle : CheckCircle2;
  return (
    <span className={`inline-flex items-center gap-1.5 text-xs font-semibold ${getRiskTextColor(level)}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{level}</span>
    </span>
  );
}

export function HistorySection({
  items,
  isLoading,
  searchQuery,
  riskFilter,
  onSearchChange,
  onRiskFilterChange,
  onOpenReport,
  onDeleteReport,
  onSelectApkClick,
}: HistorySectionProps) {
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);

  const handleDelete = async (id: string) => {
    if (confirmDeleteId !== id) {
      setConfirmDeleteId(id);
      return;
    }
    setDeletingId(id);
    try {
      await onDeleteReport(id);
    } finally {
      setDeletingId(null);
      setConfirmDeleteId(null);
    }
  };

  return (
    <section
      id="history-section"
      className="rounded-xl border border-slate-800 bg-[#101725] p-5 sm:p-6"
    >
      <div className="flex flex-col gap-4 md:flex-row md:items-center md:justify-between">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">Recent Analysis History</h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Metadata and static findings stored in SQLite · Uploaded APK binaries are never retained
          </p>
        </div>

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          <div className="relative flex-1 sm:w-64">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder="Search filename or package..."
              aria-label="Search analysis history"
              className="h-11 w-full rounded-lg border border-slate-700 bg-[#0B101B] pl-9 pr-3 text-sm text-slate-100 placeholder:text-slate-500 focus:border-emerald-500 focus:outline-none"
            />
          </div>

          <div
            className="flex items-center gap-1 overflow-x-auto rounded-lg border border-slate-800 bg-[#0B101B] p-1"
            role="tablist"
            aria-label="Filter by risk classification"
          >
            {FILTER_OPTIONS.map((option) => {
              const active = riskFilter === option;
              return (
                <button
                  key={option}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => onRiskFilterChange(option)}
                  className={`min-h-[36px] rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {option}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {isLoading ? (
        <div className="mt-5 space-y-2.5">
          {[1, 2, 3].map((row) => (
            <div
              key={row}
              className="h-12 w-full animate-pulse rounded-lg border border-slate-800/70 bg-[#0B101B]"
            />
          ))}
        </div>
      ) : items.length === 0 ? (
        <div className="mt-6 rounded-lg border border-slate-800/80 bg-[#0B101B] px-6 py-10 text-center">
          <FileSearch className="mx-auto h-8 w-8 text-slate-500" aria-hidden="true" />
          <h3 className="mt-3 text-sm font-semibold text-slate-200">
            {searchQuery || riskFilter !== 'All'
              ? 'No matching APK analyses found'
              : 'No APKs analyzed yet'}
          </h3>
          <p className="mx-auto mt-1 max-w-md text-xs text-slate-400">
            {searchQuery || riskFilter !== 'All'
              ? 'Try clearing your search filter or switching risk classification.'
              : 'Select an Android .apk file above to inspect its manifest, permissions, and security posture.'}
          </p>
          {!searchQuery && riskFilter === 'All' && (
            <button
              type="button"
              onClick={onSelectApkClick}
              className="mt-4 inline-flex min-h-[44px] items-center justify-center rounded-lg border border-slate-700 bg-[#141D2F] px-4 py-2 text-xs font-semibold text-emerald-400 transition-colors hover:border-emerald-500/50 hover:text-emerald-300"
            >
              Select First APK
            </button>
          )}
        </div>
      ) : (
        <>
          {/* Desktop Data Table */}
          <div className="mt-5 hidden overflow-x-auto md:block">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-slate-800 text-xs font-medium text-slate-400">
                  <th className="py-3 pr-4">APK Filename</th>
                  <th className="py-3 px-4">Package Name</th>
                  <th className="py-3 px-4">Analysis Date</th>
                  <th className="py-3 px-4 text-right">Score</th>
                  <th className="py-3 px-4">Classification</th>
                  <th className="py-3 pl-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {items.map((item) => (
                  <tr
                    key={item.id}
                    className="transition-colors hover:bg-[#161F31]/70"
                  >
                    <td className="py-3.5 pr-4">
                      <button
                        type="button"
                        onClick={() => onOpenReport(item.id)}
                        className="text-left font-medium text-slate-100 hover:text-emerald-400"
                      >
                        <div className="max-w-[210px] truncate font-mono text-xs">
                          {item.filename}
                        </div>
                        <div className="mt-0.5 text-xs text-slate-400">
                          {item.appName} · {formatBytes(item.fileSize)}
                        </div>
                      </button>
                    </td>
                    <td className="py-3.5 px-4">
                      <span className="block max-w-[220px] truncate font-mono text-xs text-slate-300">
                        {item.packageName}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 text-xs text-slate-400 tabular-nums whitespace-nowrap">
                      {formatDate(item.analyzedAt)}
                    </td>
                    <td className="py-3.5 px-4 text-right font-mono text-sm font-semibold text-slate-100 tabular-nums">
                      {item.riskScore}/100
                    </td>
                    <td className="py-3.5 px-4 whitespace-nowrap">
                      <RiskLabel level={item.riskLevel} />
                    </td>
                    <td className="py-3.5 pl-4 text-right">
                      <div className="inline-flex items-center justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => onOpenReport(item.id)}
                          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-slate-700 bg-[#0B101B] px-3 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:border-cyan-500/60 hover:text-cyan-300 whitespace-nowrap"
                        >
                          <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                          <span>View Report</span>
                        </button>
                        <button
                          type="button"
                          disabled={deletingId === item.id}
                          onClick={() => handleDelete(item.id)}
                          onBlur={() => {
                            if (confirmDeleteId === item.id) setConfirmDeleteId(null);
                          }}
                          className={`inline-flex min-h-[36px] items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                            confirmDeleteId === item.id
                              ? 'border-rose-500 bg-rose-500/20 text-rose-200'
                              : 'border-slate-800 bg-transparent text-slate-400 hover:border-rose-500/40 hover:text-rose-300'
                          }`}
                          aria-label={`Delete ${item.filename}`}
                        >
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                          {confirmDeleteId === item.id && <span>Confirm</span>}
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Mobile Touch-Friendly Card Rows */}
          <div className="mt-4 divide-y divide-slate-800/80 md:hidden">
            {items.map((item) => (
              <div key={item.id} className="py-4 first:pt-2 last:pb-0">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 flex-1">
                    <p className="truncate font-mono text-xs font-semibold text-slate-100">
                      {item.filename}
                    </p>
                    <p className="mt-0.5 truncate text-xs text-slate-400">
                      {item.packageName}
                    </p>
                  </div>
                  <div className="shrink-0 text-right">
                    <span className="font-mono text-sm font-bold text-slate-100 tabular-nums">
                      {item.riskScore}/100
                    </span>
                  </div>
                </div>

                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                  <RiskLabel level={item.riskLevel} />
                  <span className="tabular-nums">{formatDate(item.analyzedAt)}</span>
                </div>

                <div className="mt-3 flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => onOpenReport(item.id)}
                    className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-lg border border-slate-700 bg-[#0B101B] px-3 py-2 text-xs font-semibold text-slate-100 active:bg-slate-800"
                  >
                    <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Open Report</span>
                  </button>
                  <button
                    type="button"
                    disabled={deletingId === item.id}
                    onClick={() => handleDelete(item.id)}
                    className={`inline-flex min-h-[44px] items-center justify-center gap-1.5 rounded-lg border px-4 py-2 text-xs font-semibold ${
                      confirmDeleteId === item.id
                        ? 'border-rose-500 bg-rose-500/20 text-rose-200'
                        : 'border-slate-800 bg-[#0B101B] text-slate-400'
                    }`}
                  >
                    <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{confirmDeleteId === item.id ? 'Confirm' : 'Delete'}</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </section>
  );
}
