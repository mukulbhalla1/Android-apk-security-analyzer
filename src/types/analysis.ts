export type RiskLevel = 'Low Risk' | 'Medium Risk' | 'High Risk';

export type Severity = 'High' | 'Medium' | 'Low' | 'Info';

export type PermissionTier = 'High' | 'Medium' | 'Standard';

export interface PermissionAnalysis {
  name: string;
  shortName: string;
  tier: PermissionTier;
  category: string;
  description: string;
  contextualNote: string;
  scoreImpact: number;
}

export interface ExportedComponent {
  type: 'activity' | 'service' | 'receiver' | 'provider';
  name: string;
  exportedReason: 'explicit' | 'intent-filter' | 'legacy-provider';
  permission: string | null;
  hasIntentFilter: boolean;
  intentActions: string[];
  isLauncher: boolean;
  riskLevel: 'High' | 'Medium' | 'Low' | 'Expected';
  note: string;
}

export interface SecurityFinding {
  id: string;
  title: string;
  severity: Severity;
  category: string;
  evidence: string;
  explanation: string;
  whyItMatters: string;
  recommendation: string;
  scoreImpact: number;
}

export interface ApkMetadata {
  filename: string;
  fileSize: number;
  sha256: string;
  appName: string;
  packageName: string;
  versionName: string | null;
  versionCode: number | null;
  minSdkVersion: number | null;
  targetSdkVersion: number | null;
  minSdkLabel: string;
  targetSdkLabel: string;
  debuggable: boolean;
  allowBackup: boolean | null;
  usesCleartextTraffic: boolean | null;
  networkSecurityConfig: string | null;
  networkSecurityFindings: string[];
  signingSchemes: string[];
  dexCount: number;
  nativeAbis: string[];
  totalEntries: number;
  packageFormat?: 'APK' | 'XAPK';
  xapkSplitCount?: number;
  xapkSplits?: string[];
}

export interface ScoreBreakdownItem {
  category: string;
  points: number;
  maxPoints: number;
  summary: string;
}

export interface ComponentTotals {
  activities: number;
  services: number;
  receivers: number;
  providers: number;
}

export interface ApkAnalysisReport {
  id: string;
  analyzedAt: string;
  metadata: ApkMetadata;
  riskScore: number;
  riskLevel: RiskLevel;
  scoreBreakdown: ScoreBreakdownItem[];
  permissions: PermissionAnalysis[];
  exportedComponents: ExportedComponent[];
  componentTotals: ComponentTotals;
  findings: SecurityFinding[];
  recommendations: string[];
}

export interface AnalysisHistoryItem {
  id: string;
  filename: string;
  fileSize: number;
  sha256: string;
  appName: string;
  packageName: string;
  versionName: string | null;
  riskScore: number;
  riskLevel: RiskLevel;
  analyzedAt: string;
}

export interface DashboardStats {
  total: number;
  highRisk: number;
  mediumRisk: number;
  lowRisk: number;
}
