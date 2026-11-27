# Android APK Security Analyzer

A web-based **Static Android Application Security Testing (SAST)** platform designed for cybersecurity demonstrations and mobile-friendly APK auditing. Users can select any `.apk` or `.xapk` file directly from their Android phone or desktop browser, inspect its compiled binary manifest, permissions, exported components, and signing metadata, and download a structured security report.

## Features

- **Mobile-First APK & XAPK Upload**: Standard HTML file picker (`accept=".apk,.xapk"`) compatible with Chrome on Android, featuring upload progress tracking, file-size display, and client/server validation.
- **Pure-Python Binary Static Analysis Engine**:
  - Parses compiled **Android Binary XML (AXML)** `AndroidManifest.xml` and `resources.arsc` string tables directly from `.apk` packages and `.xapk` split-APK bundles without requiring native C/Rust build tools or executing application code.
  - Extracts application name, package name, version name/code, minimum & target SDK versions, DEX count, native ABIs, and **SHA-256** cryptographic hash.
  - Detects APK v1 JAR signatures and APK Signature Scheme v2/v3 blocks.
  - Audits manifest flags (`android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic`, and `network_security_config.xml`).
  - Inventories exported Activities, Services, Broadcast Receivers, and Content Providers (both explicit `android:exported="true"` and implicit `<intent-filter>` exports) and checks for `android:permission` guards.
  - Classifies requested permissions (including `READ_SMS`, `SEND_SMS`, `READ_CONTACTS`, `RECORD_AUDIO`, `CAMERA`, `ACCESS_FINE_LOCATION`, `READ_CALL_LOG`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`, etc.) with contextual review guidance rather than blindly flagging permissions as exploits.
- **Deterministic Risk Scoring (0–100)**:
  - **0–29**: Low Risk
  - **30–59**: Medium Risk
  - **60–100**: High Risk
- **Downloadable Security Reports**: Export findings as self-contained **HTML**, plain **TXT**, or **Print / Save as PDF**.
- **SQLite Analysis History**: Stores scan summaries and reports in SQLite (`data/analyzer.db`) with live search, risk filtering, and single-entry deletion. Temporary uploaded files are deleted immediately after analysis.

## Project Structure (Python 3 / Flask)

- `app.py` — Flask routes, secure file upload handling, and report endpoints
- `analyzer.py` — Static `.apk` and `.xapk` inspection & risk scoring engine
- `axml_parser.py` — Pure-Python Android Binary XML (AXML) and `resources.arsc` parser
- `database.py` — Parameterized SQLite persistence layer
- `report_generator.py` — Escaped HTML and TXT security report generator
- `sample_apk.py` — Real binary `.apk` fixture builder for classroom testing
- `requirements.txt` — Pure-Python dependencies (`Flask`, `Werkzeug`, `gunicorn`)
- `templates/` & `static/` — Responsive dark cybersecurity frontend
- `render.yaml` & `Procfile` — Production deployment configuration

## Local Installation & Running (Python 3)

1. Create and activate a virtual environment (recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   ```
2. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Run the Flask server:
   ```bash
   python3 app.py
   ```
   Open `http://127.0.0.1:5000` in your browser.

## Permanent Deployment on Render (Python 3)

1. Push this project to GitHub.
2. On [Render](https://render.com), click **New + → Web Service** (or **New + → Blueprint** to auto-import `render.yaml`).
3. Fill in:
   - **Name:** `android-apk-security-analyzer`
   - **Language / Runtime:** `Python 3`
   - **Build Command:** `pip install -r requirements.txt`
   - **Start Command:** `gunicorn app:app --bind 0.0.0.0:$PORT --timeout 120`
   - **Environment Variable:** `PYTHON_VERSION` = `3.11.9`

## Security Safeguards

- Strict `.apk` / `.xapk` extension and ZIP magic-byte (`PK\x03\x04`) validation.
- 150 MB maximum upload limit with randomized temporary filenames in the OS temp directory.
- Zero permanent disk extraction of APK entries (prevents Zip Slip / path traversal); metadata is read into size-bounded buffers and temporary uploads are deleted immediately in a `finally` block.
- Parameterized SQLite queries (`?` placeholders) and escaped HTML report output.

## Security Limitations

This tool performs **static manifest, archive, and configuration analysis** only. It does **not** decompile or execute Dalvik bytecode (`classes.dex`), run dynamic behavioral instrumentation, or guarantee complete malware detection. Always pair static manifest checks with source/bytecode review and dynamic testing in an isolated environment.
