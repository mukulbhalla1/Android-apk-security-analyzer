"""Parameterized SQLite persistence for APK/XAPK static analysis reports."""

from __future__ import annotations

import json
import os
import sqlite3
from typing import Any

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
os.makedirs(DATA_DIR, exist_ok=True)
DB_PATH = os.path.join(DATA_DIR, "analyzer.db")


def _get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_connection() as conn:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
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
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_analyses_analyzed_at ON analyses (analyzed_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_analyses_risk_level ON analyses (risk_level)"
        )


def save_analysis_report(report: dict[str, Any]) -> None:
    meta = report["metadata"]
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO analyses (
                id, filename, file_size, sha256, app_name, package_name,
                version_name, version_code, min_sdk, target_sdk,
                risk_score, risk_level, report_json, analyzed_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report["id"],
                meta["filename"],
                meta["fileSize"],
                meta["sha256"],
                meta["appName"],
                meta["packageName"],
                meta.get("versionName"),
                meta.get("versionCode"),
                meta.get("minSdkVersion"),
                meta.get("targetSdkVersion"),
                report["riskScore"],
                report["riskLevel"],
                json.dumps(report),
                report["analyzedAt"],
            ),
        )


def get_dashboard_stats() -> dict[str, int]:
    with _get_connection() as conn:
        row = conn.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN risk_level = 'High Risk' THEN 1 ELSE 0 END) AS highRisk,
                SUM(CASE WHEN risk_level = 'Medium Risk' THEN 1 ELSE 0 END) AS mediumRisk,
                SUM(CASE WHEN risk_level = 'Low Risk' THEN 1 ELSE 0 END) AS lowRisk
            FROM analyses
            """
        ).fetchone()
    return {
        "total": int(row["total"] or 0),
        "highRisk": int(row["highRisk"] or 0),
        "mediumRisk": int(row["mediumRisk"] or 0),
        "lowRisk": int(row["lowRisk"] or 0),
    }


def list_analyses(search: str = "", risk_filter: str = "All") -> list[dict[str, Any]]:
    conditions: list[str] = []
    params: list[Any] = []

    risk_map = {
        "High": "High Risk",
        "High Risk": "High Risk",
        "Medium": "Medium Risk",
        "Medium Risk": "Medium Risk",
        "Low": "Low Risk",
        "Low Risk": "Low Risk",
    }
    if risk_filter in risk_map:
        conditions.append("risk_level = ?")
        params.append(risk_map[risk_filter])

    cleaned_search = search.strip().lower()
    if cleaned_search:
        conditions.append("(LOWER(filename) LIKE ? OR LOWER(package_name) LIKE ? OR LOWER(app_name) LIKE ?)")
        pattern = f"%{cleaned_search}%"
        params.extend([pattern, pattern, pattern])

    where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    query = f"""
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
        {where_clause}
        ORDER BY analyzed_at DESC
        LIMIT 100
    """

    with _get_connection() as conn:
        rows = conn.execute(query, params).fetchall()
    return [dict(r) for r in rows]


def get_analysis_by_id(report_id: str) -> dict[str, Any] | None:
    with _get_connection() as conn:
        row = conn.execute("SELECT report_json FROM analyses WHERE id = ?", (report_id,)).fetchone()
    if not row:
        return None
    return json.loads(row["report_json"])


def delete_analysis_by_id(report_id: str) -> bool:
    with _get_connection() as conn:
        cur = conn.execute("DELETE FROM analyses WHERE id = ?", (report_id,))
        return cur.rowcount > 0
