"""Flask application for Android APK Security Analyzer."""

from __future__ import annotations

import os
import re
import tempfile
import uuid

from flask import Flask, Response, jsonify, render_template, request
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

from analyzer import ApkValidationError, analyze_package_file
from database import (
    delete_analysis_by_id,
    get_analysis_by_id,
    get_dashboard_stats,
    init_db,
    list_analyses,
    save_analysis_report,
)
from report_generator import generate_html_report, generate_text_report
from sample_apk import get_sample_demo_apk_bytes

MAX_UPLOAD_BYTES = 150 * 1024 * 1024  # 150 MB
UPLOAD_TMP_DIR = os.path.join(tempfile.gettempdir(), "apk-analyzer-uploads")
os.makedirs(UPLOAD_TMP_DIR, exist_ok=True)

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD_BYTES

init_db()


def _sanitize_download_name(raw_name: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]", "_", raw_name or "apk_report")
    cleaned = re.sub(r"\.+", ".", cleaned)
    return cleaned[:64] or "apk_security_report"


def _cleanup_temp_file(file_path: str | None) -> None:
    if not file_path:
        return
    resolved = os.path.realpath(file_path)
    base_dir = os.path.realpath(UPLOAD_TMP_DIR)
    if not resolved.startswith(base_dir + os.sep):
        return
    try:
        if os.path.exists(resolved):
            os.unlink(resolved)
    except OSError:
        pass


@app.errorhandler(RequestEntityTooLarge)
def handle_large_file(_err: RequestEntityTooLarge):
    return jsonify({"error": "Package file exceeds the 150 MB maximum upload limit."}), 413


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/api/health")
def health():
    return jsonify({"status": "ok"})


@app.get("/api/stats")
def stats():
    try:
        return jsonify(get_dashboard_stats())
    except Exception:
        return jsonify({"error": "Failed to retrieve analysis statistics."}), 500


@app.get("/api/analyses")
def analyses_list():
    try:
        search = request.args.get("search", "")
        risk = request.args.get("risk", "All")
        return jsonify(list_analyses(search=search, risk_filter=risk))
    except Exception:
        return jsonify({"error": "Failed to load analysis history."}), 500


@app.get("/api/analyses/<report_id>")
def analysis_detail(report_id: str):
    if not re.fullmatch(r"[a-zA-Z0-9-]+", report_id):
        return jsonify({"error": "Invalid report identifier."}), 400
    try:
        report = get_analysis_by_id(report_id)
        if not report:
            return jsonify({"error": "Analysis report not found."}), 404
        return jsonify(report)
    except Exception:
        return jsonify({"error": "Failed to load analysis report."}), 500


@app.delete("/api/analyses/<report_id>")
def analysis_delete(report_id: str):
    if not re.fullmatch(r"[a-zA-Z0-9-]+", report_id):
        return jsonify({"error": "Invalid report identifier."}), 400
    try:
        deleted = delete_analysis_by_id(report_id)
        if not deleted:
            return jsonify({"error": "Analysis report not found."}), 404
        return jsonify({"deleted": True})
    except Exception:
        return jsonify({"error": "Failed to delete analysis record."}), 500


@app.get("/api/analyses/<report_id>/report")
def analysis_download_report(report_id: str):
    if not re.fullmatch(r"[a-zA-Z0-9-]+", report_id):
        return jsonify({"error": "Invalid report identifier."}), 400
    fmt = "txt" if request.args.get("format") == "txt" else "html"
    try:
        report = get_analysis_by_id(report_id)
        if not report:
            return jsonify({"error": "Analysis report not found."}), 404
        safe_name = _sanitize_download_name(report["metadata"].get("packageName", "apk_report"))
        if fmt == "txt":
            content = generate_text_report(report)
            return Response(
                content,
                mimetype="text/plain; charset=utf-8",
                headers={
                    "Content-Disposition": f'attachment; filename="{safe_name}-security-report.txt"'
                },
            )
        content = generate_html_report(report)
        return Response(
            content,
            mimetype="text/html; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="{safe_name}-security-report.html"'
            },
        )
    except Exception:
        return jsonify({"error": "Failed to generate downloadable report."}), 500


@app.get("/api/sample-apk")
def sample_apk():
    apk_bytes = get_sample_demo_apk_bytes()
    return Response(
        apk_bytes,
        mimetype="application/vnd.android.package-archive",
        headers={"Content-Disposition": 'attachment; filename="campus-notes-demo.apk"'},
    )


@app.post("/api/analyze")
def analyze_upload():
    uploaded = request.files.get("apk")
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "No APK or XAPK file was provided."}), 400

    original_name = os.path.basename(secure_filename(uploaded.filename) or uploaded.filename)
    lower_name = original_name.lower()
    if not (lower_name.endswith(".apk") or lower_name.endswith(".xapk")):
        return jsonify({"error": "Only .apk and .xapk files are accepted for analysis."}), 400

    tmp_path = os.path.join(UPLOAD_TMP_DIR, f"{uuid.uuid4()}.pkg.tmp")
    try:
        uploaded.save(tmp_path)
        file_size = os.path.getsize(tmp_path)
        if file_size <= 0:
            return jsonify({"error": "The uploaded file is empty (0 bytes)."}), 400

        report = analyze_package_file(tmp_path, original_name, file_size, UPLOAD_TMP_DIR)
        save_analysis_report(report)
        return jsonify(report), 201
    except ApkValidationError as exc:
        return jsonify({"error": str(exc)}), 422
    except Exception:
        return jsonify({"error": "Static analysis failed while inspecting the uploaded package."}), 500
    finally:
        _cleanup_temp_file(tmp_path)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    app.run(host="0.0.0.0", port=port)
