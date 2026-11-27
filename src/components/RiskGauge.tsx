import { AlertTriangle, CheckCircle2, ShieldAlert } from 'lucide-react';
import type { RiskLevel } from '../types/analysis.ts';
import { getRiskStrokeColor, getRiskTextColor } from '../utils/format.ts';

interface RiskGaugeProps {
  score: number;
  level: RiskLevel;
}

export function RiskGauge({ score, level }: RiskGaugeProps) {
  const clamped = Math.max(0, Math.min(100, score));
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;
  const strokeColor = getRiskStrokeColor(level);
  const textColor = getRiskTextColor(level);

  const RiskIcon =
    level === 'High Risk' ? ShieldAlert : level === 'Medium Risk' ? AlertTriangle : CheckCircle2;

  return (
    <div className="flex items-center gap-6">
      <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
        <svg className="h-32 w-32 -rotate-90" viewBox="0 0 128 128" aria-hidden="true">
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke="#1E293B"
            strokeWidth="10"
          />
          <circle
            cx="64"
            cy="64"
            r={radius}
            fill="none"
            stroke={strokeColor}
            strokeWidth="10"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={strokeDashoffset}
            className="transition-all duration-500 ease-out"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-3xl font-bold tracking-tight text-slate-100 tabular-nums">
            {clamped}
          </span>
          <span className="text-xs text-slate-400 tabular-nums">of 100</span>
        </div>
      </div>

      <div className="min-w-0">
        <div className="text-xs font-medium text-slate-400">Risk Classification</div>
        <div className={`mt-1 flex items-center gap-2 text-xl font-bold ${textColor}`}>
          <RiskIcon className="h-5 w-5 shrink-0" aria-hidden="true" />
          <span>{level}</span>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-slate-400">
          0–29 Low Risk · 30–59 Medium Risk · 60–100 High Risk
        </p>
      </div>
    </div>
  );
}
