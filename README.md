# Android APK Security Analyzer

A web-based **Static Android Application Security Testing (SAST)** platform designed for cybersecurity demonstrations and mobile-friendly APK auditing. Users can select any `.apk` or `.xapk` file directly from their Android phone or desktop browser, inspect its compiled binary manifest, permissions, exported components, and signing metadata, and download a structured security report.

## Features

- **Mobile-First APK & XAPK Upload**: Standard HTML file picker (`accept=".apk,.xapk"`) compatible with Chrome on Android, featuring upload progress tracking, file-size display, and client/server validation.
- **Pure Binary Static Analysis Engine**:
  - Parses compiled **Android Binary XML (AXML)** `AndroidManifest.xml` and `resources.arsc` string tables directly from `.apk` packages and `.xapk` split-APK bundles without executing code or extracting files permanently onto disk.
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
- **SQLite Analysis History**: Stores scan summaries and reports in SQLite (`data/analyzer.db`) with live search, risk filtering, and single-entry deletion. Temporary uploaded `.apk` files are deleted immediately after analysis.

## Technology Stack

- **Frontend**: React 19, TypeScript, Tailwind CSS v4, Lucide Icons
- **Backend**: Node.js, Express, Multer, Yauzl (streaming ZIP reader)
- **APK Binary Parsing**: Custom TypeScript AXML & `resources.arsc` binary parsers
- **Database**: SQLite via `better-sqlite3`

## Local Installation & Running

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the development server (port `3000`):
   ```bash
   npm run dev
   ```
3. Build and run in production mode:
   ```bash
   npm run build
   npm start
   ```

## Permanent Deployment (Project-Named URL)

To host the app at a permanent URL with your project name (such as `https://android-apk-security-analyzer.onrender.com`):

1. Push this project to a GitHub repository.
2. **Option A — Render (uses included `render.yaml`)**:
   - Create a **New Web Service** (or **New Blueprint**) on [Render](https://render.com) connected to your GitHub repo.
   - Set the service name to `android-apk-security-analyzer`.
   - Build Command: `npm install && npm run build`
   - Start Command: `npm start`
   - Environment Variable: `NODE_ENV=production`
3. **Option B — Google Cloud Run / AI Studio Deploy**:
   - Click **Deploy** in the AI Studio toolbar to deploy directly to Cloud Run, where you can map a custom domain.

## Security Safeguards

- Strict `.apk` / `.xapk` extension and ZIP magic-byte (`PK\x03\x04`) validation.
- 150 MB maximum upload limit with randomized temporary filenames in the OS temp directory.
- Zero permanent disk extraction of APK entries (prevents Zip Slip / path traversal); metadata is read into size-bounded buffers and temporary uploads are deleted immediately in a `finally` block.
- Parameterized SQLite queries and escaped HTML report output.

## Security Limitations

This tool performs **static manifest, archive, and configuration analysis** only. It does **not** decompile or execute Dalvik bytecode (`classes.dex`), run dynamic behavioral instrumentation, or guarantee complete malware detection. Always pair static manifest checks with source/bytecode review and dynamic testing in an isolated environment.

## Future Improvements

- Dalvik bytecode (`classes.dex`) string and API-call inspection (e.g., hardcoded endpoints, weak crypto primitives, WebView `setJavaScriptEnabled` / `addJavascriptInterface` checks).
- X.509 signing certificate fingerprint and issuer extraction from `META-INF/*.RSA`.
- Side-by-side version comparison across two releases of the same package.
