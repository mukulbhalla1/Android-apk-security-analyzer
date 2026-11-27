import Database from 'better-sqlite3';
import fs from 'fs';
import path from 'path';
import type {
  AnalysisHistoryItem,
  ApkAnalysisReport,
  DashboardStats,
  RiskLevel,
} from '../src/types/analysis.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

const DB_PATH = path.join(DATA_DIR, 'analyzer.db');
const db = new Database(DB_PATH);

db.pragma('journal_mode = WAL');

db.exec(`
  CREATE TABLE IF NOT EXISTS analyses (
    id TEXT PRIMARY KEY,
    filename TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    app_name TEXT NOT NULL,
    package_name TEXT NOT NULL,
    version_name TEXT,
    version_code INTEGER,
    min_sdk INTEGER,
    target_sdk INTEGER,
    risk_score INTEGER NOT NULL,
    risk_level TEXT NOT NULL,
    report_json TEXT NOT NULL,
    analyzed_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_analyses_analyzed_at ON analyses (analyzed_at DESC);
  CREATE INDEX IF NOT EXISTS idx_analyses_risk_level ON analyses (risk_level);
`);

const insertStmt = db.prepare(`
  INSERT INTO analyses (
    id, filename, file_size, sha256, app_name, package_name,
    version_name, version_code, min_sdk, target_sdk,
    risk_score, risk_level, report_json, analyzed_at
  ) VALUES (
    @id, @filename, @fileSize, @sha256, @appName, @packageName,
    @versionName, @versionCode, @minSdk, @targetSdk,
    @riskScore, @riskLevel, @reportJson, @analyzedAt
  )
`);

const getByIdStmt = db.prepare('SELECT report_json FROM analyses WHERE id = ?');
const deleteByIdStmt = db.prepare('DELETE FROM analyses WHERE id = ?');
const statsStmt = db.prepare(`
  SELECT
    COUNT(*) as total,
    SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) as highRisk,
    SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) as mediumRisk,
    SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) as lowRisk
  FROM analyses
`);

export function saveAnalysisReport(report: ApkAnalysisReport): void {
  insertStmt.run({
    id: report.id,
    filename: report.metadata.filename,
    fileSize: report.metadata.fileSize,
    sha256: report.metadata.sha256,
    appName: report.metadata.appName,
    packageName: report.metadata.packageName,
    versionName: report.metadata.versionName,
    versionCode: report.metadata.versionCode,
    minSdk: report.metadata.minSdkVersion,
    targetSdk: report.metadata.targetSdkVersion,
    riskScore: report.riskScore,
    riskLevel: report.riskLevel,
    reportJson: JSON.stringify(report),
    analyzedAt: report.analyzedAt,
  });
}

export function getDashboardStats(): DashboardStats {
  const row = statsStmt.get() as {
    total: number;
    highRisk: number | null;
    mediumRisk: number | null;
    lowRisk: number | null;
  };
  return {
    total: row.total ?? 0,
    highRisk: row.highRisk ?? 0,
    mediumRisk: row.mediumRisk ?? 0,
    lowRisk: row.lowRisk ?? 0,
  };
}

export function listAnalyses(search?: string, riskFilter?: string): AnalysisHistoryItem[] {
  const conditions: string[] = [];
  const params: Record<string, string> = {};

  if (riskFilter && riskFilter !== 'All') {
    const normalized: Record<string, RiskLevel> = {
      High: 'High Risk',
      'High Risk': 'High Risk',
      Medium: 'Medium Risk',
      'Medium Risk': 'Medium Risk',
      Low: 'Low Risk',
      'Low Risk': 'Low Risk',
    };
    if (normalized[riskFilter]) {
      conditions.push('risk_level = @riskLevel');
      params.riskLevel = normalized[riskFilter];
    }
  }

  if (search && search.trim().length > 0) {
    conditions.push(
      '(LOWER(filename) LIKE @q OR LOWER(package_name) LIKE @q OR LOWER(app_name) LIKE @q)',
    );
    params.q = `%${search.trim().toLowerCase()}%`;
  }

  const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
  const query = `
    SELECT
      id,
      filename,
      file_size AS fileSize,
      sha256,
      app_name AS appName,
      package_name AS packageName,
      version_name AS versionName,
      risk_score AS riskScore,
      risk_level AS riskLevel,
      analyzed_at AS analyzedAt
    FROM analyses
    ${whereClause}
    ORDER BY analyzed_at DESC
    LIMIT 100
  `;

  return db.prepare(query).all(params) as AnalysisHistoryItem[];
}

export function getAnalysisById(id: string): ApkAnalysisReport | null {
  const row = getByIdStmt.get(id) as { report_json: string } | undefined;
  if (!row) return null;
  return JSON.parse(row.report_json) as ApkAnalysisReport;
}

export function deleteAnalysisById(id: string): boolean {
  const result = deleteByIdStmt.run(id);
  return result.changes > 0;
}
