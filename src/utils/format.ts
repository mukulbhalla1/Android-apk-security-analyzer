import type { RiskLevel, Severity } from '../types/analysis.ts';

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatDate(isoString: string): string {
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}

export function getRiskTextColor(level: RiskLevel): string {
  switch (level) {
    case 'High Risk':
      return 'text-rose-400';
    case 'Medium Risk':
      return 'text-amber-400';
    case 'Low Risk':
      return 'text-emerald-400';
  }
}

export function getRiskStrokeColor(level: RiskLevel): string {
  switch (level) {
    case 'High Risk':
      return '#FB7185';
    case 'Medium Risk':
      return '#FBBF24';
    case 'Low Risk':
      return '#34D399';
  }
}

export function getSeverityColor(severity: Severity): string {
  switch (severity) {
    case 'High':
      return 'text-rose-400';
    case 'Medium':
      return 'text-amber-400';
    case 'Low':
      return 'text-cyan-400';
    case 'Info':
      return 'text-emerald-400';
  }
}
