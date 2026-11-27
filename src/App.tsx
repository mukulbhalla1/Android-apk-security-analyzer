import { Shield } from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { AnalysisReportView } from './components/AnalysisReportView.tsx';
import { ApkUploader } from './components/ApkUploader.tsx';
import { HistorySection } from './components/HistorySection.tsx';
import type {
  AnalysisHistoryItem,
  ApkAnalysisReport,
  DashboardStats,
} from './types/analysis.ts';

export default function App() {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const [stats, setStats] = useState<DashboardStats>({
    total: 0,
    highRisk: 0,
    mediumRisk: 0,
    lowRisk: 0,
  });
  const [history, setHistory] = useState<AnalysisHistoryItem[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState(true);
  const [searchQuery, setSearchQuery] = useState('');
  const [riskFilter, setRiskFilter] = useState('All');
  const [activeReport, setActiveReport] = useState<ApkAnalysisReport | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);

  const fetchDashboardData = useCallback(async (search: string, risk: string) => {
    setIsLoadingHistory(true);
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set('search', search.trim());
      if (risk !== 'All') params.set('risk', risk);

      const [statsRes, historyRes] = await Promise.all([
        fetch('/api/stats'),
        fetch(`/api/analyses?${params.toString()}`),
      ]);

      if (statsRes.ok) {
        setStats((await statsRes.json()) as DashboardStats);
      }
      if (historyRes.ok) {
        setHistory((await historyRes.json()) as AnalysisHistoryItem[]);
      }
    } catch {
      // Keep existing state on transient network failure
    } finally {
      setIsLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    const timer = setTimeout(() => {
      void fetchDashboardData(searchQuery, riskFilter);
    }, 150);
    return () => clearTimeout(timer);
  }, [fetchDashboardData, searchQuery, riskFilter]);

  const handleAnalysisComplete = (report: ApkAnalysisReport) => {
    setReportError(null);
    setActiveReport(report);
    void fetchDashboardData(searchQuery, riskFilter);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleOpenReport = async (id: string) => {
    setReportError(null);
    try {
      const res = await fetch(`/api/analyses/${encodeURIComponent(id)}`);
      if (!res.ok) {
        setReportError('Could not load the selected security report.');
        return;
      }
      const report = (await res.json()) as ApkAnalysisReport;
      setActiveReport(report);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } catch {
      setReportError('Network error while retrieving report.');
    }
  };

  const handleDeleteReport = async (id: string) => {
    const res = await fetch(`/api/analyses/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (res.ok) {
      if (activeReport?.id === id) {
        setActiveReport(null);
      }
      await fetchDashboardData(searchQuery, riskFilter);
    }
  };

  const triggerApkPicker = () => {
    if (activeReport) {
      setActiveReport(null);
      setTimeout(() => {
        fileInputRef.current?.click();
      }, 60);
    } else {
      fileInputRef.current?.click();
    }
  };

  const scrollToHistory = () => {
    if (activeReport) {
      setActiveReport(null);
      setTimeout(() => {
        document.getElementById('history-section')?.scrollIntoView({ behavior: 'smooth' });
      }, 60);
    } else {
      document.getElementById('history-section')?.scrollIntoView({ behavior: 'smooth' });
    }
  };

  return (
    <div className="min-h-screen bg-[#090D16] text-slate-100">
      {/* 3-Zone Single-Row Top Bar */}
      <header className="sticky top-0 z-40 h-14 border-b border-slate-800/90 bg-[#090D16]/90 backdrop-blur-md">
        <div className="mx-auto flex h-full max-w-6xl items-center justify-between gap-4 px-4 sm:px-6 lg:gap-8">
          <button
            type="button"
            onClick={() => {
              setActiveReport(null);
              window.scrollTo({ top: 0, behavior: 'smooth' });
            }}
            className="flex items-center gap-2.5 text-left text-sm font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 sm:text-base"
          >
            <Shield className="h-5 w-5 text-emerald-400 shrink-0" aria-hidden="true" />
            <span>APK Security Analyzer</span>
          </button>

          <nav className="hidden items-center gap-6 text-sm font-medium text-slate-400 md:flex">
            <button
              type="button"
              onClick={() => {
                setActiveReport(null);
                window.scrollTo({ top: 0, behavior: 'smooth' });
              }}
              className={`transition-colors hover:text-slate-100 whitespace-nowrap shrink-0 ${
                !activeReport ? 'text-slate-100 underline decoration-emerald-400 underline-offset-8' : ''
              }`}
            >
              Dashboard
            </button>
            <button
              type="button"
              onClick={scrollToHistory}
              className="transition-colors hover:text-slate-100 whitespace-nowrap shrink-0"
            >
              History
            </button>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={triggerApkPicker}
              className="inline-flex min-h-[40px] items-center justify-center rounded-lg bg-emerald-500 px-3.5 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 whitespace-nowrap shrink-0"
            >
              Select APK
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6 sm:px-6 sm:py-8">
        {reportError && (
          <div
            role="alert"
            className="mb-6 rounded-lg border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
          >
            {reportError}
          </div>
        )}

        {activeReport ? (
          <AnalysisReportView report={activeReport} onBack={() => setActiveReport(null)} />
        ) : (
          <div className="space-y-6">
            {/* Hero Title & Subtitle */}
            <section className="pt-1">
              <h1 className="text-2xl font-bold tracking-tight text-slate-100 sm:text-3xl text-balance">
                Android APK Security Analyzer
              </h1>
              <p className="mt-1 text-sm text-slate-400 sm:text-base">
                Static Android Application Security Testing
              </p>
            </section>

            {/* Primary APK File Selection & Upload */}
            <ApkUploader
              fileInputRef={fileInputRef}
              onAnalysisComplete={handleAnalysisComplete}
            />

            {/* 4-Column KPI Summary Strip */}
            <section
              aria-label="Analysis Summary Statistics"
              className="grid grid-cols-2 gap-3 sm:gap-4 lg:grid-cols-4"
            >
              <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 sm:p-5">
                <div className="text-xs font-medium text-slate-400">Total APKs Analyzed</div>
                <div className="mt-2 font-mono text-2xl font-bold text-slate-100 tabular-nums sm:text-3xl">
                  {stats.total}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 sm:p-5">
                <div className="text-xs font-medium text-rose-400">High-Risk APKs</div>
                <div className="mt-2 font-mono text-2xl font-bold text-slate-100 tabular-nums sm:text-3xl">
                  {stats.highRisk}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 sm:p-5">
                <div className="text-xs font-medium text-amber-400">Medium-Risk APKs</div>
                <div className="mt-2 font-mono text-2xl font-bold text-slate-100 tabular-nums sm:text-3xl">
                  {stats.mediumRisk}
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-[#101725] p-4 sm:p-5">
                <div className="text-xs font-medium text-emerald-400">Low-Risk APKs</div>
                <div className="mt-2 font-mono text-2xl font-bold text-slate-100 tabular-nums sm:text-3xl">
                  {stats.lowRisk}
                </div>
              </div>
            </section>

            {/* Analysis History */}
            <HistorySection
              items={history}
              isLoading={isLoadingHistory}
              searchQuery={searchQuery}
              riskFilter={riskFilter}
              onSearchChange={setSearchQuery}
              onRiskFilterChange={setRiskFilter}
              onOpenReport={handleOpenReport}
              onDeleteReport={handleDeleteReport}
              onSelectApkClick={triggerApkPicker}
            />
          </div>
        )}
      </main>

      <footer className="no-print mt-12 border-t border-slate-800/80 py-6">
        <div className="mx-auto flex max-w-6xl flex-col gap-2 px-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Android APK Security Analyzer · Static Manifest &amp; Package Inspection</span>
          <span>Static analysis only; does not execute APKs or guarantee malware detection.</span>
        </div>
      </footer>
    </div>
  );
}
