(function () {
  const MAX_BYTES = 150 * 1024 * 1024;
  const LOCAL_CACHE_KEY = "apk_analyzer_reports_v1";
  const MAX_CACHED_REPORTS = 20;
  let selectedFile = null;
  let activeRiskFilter = "All";
  let currentReport = null;
  let confirmDeleteId = null;
  let confirmResetTimer = null;

  function loadCachedReports() {
    try {
      const raw = window.localStorage.getItem(LOCAL_CACHE_KEY);
      if (!raw) return {};
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === "object" ? parsed : {};
    } catch (_e) {
      return {};
    }
  }

  function saveCachedReport(report) {
    if (!report || !report.id) return;
    try {
      const cache = loadCachedReports();
      cache[report.id] = report;
      const ordered = Object.values(cache)
        .filter(function (item) { return item && item.id && item.metadata; })
        .sort(function (a, b) {
          return String(b.analyzedAt || "").localeCompare(String(a.analyzedAt || ""));
        })
        .slice(0, MAX_CACHED_REPORTS);
      const next = {};
      ordered.forEach(function (item) { next[item.id] = item; });
      window.localStorage.setItem(LOCAL_CACHE_KEY, JSON.stringify(next));
    } catch (_e) {
      // Ignore storage quota or private-mode errors
    }
  }

  function getCachedReport(id) {
    const cache = loadCachedReports();
    return cache[id] || null;
  }

  function deleteCachedReport(id) {
    try {
      const cache = loadCachedReports();
      if (cache[id]) {
        delete cache[id];
        window.localStorage.setItem(LOCAL_CACHE_KEY, JSON.stringify(cache));
      }
    } catch (_e) {
      // Ignore storage errors
    }
  }

  function cachedReportToSummary(report) {
    const m = report.metadata || {};
    return {
      id: report.id,
      filename: m.filename || "package.apk",
      fileSize: m.fileSize || 0,
      sha256: m.sha256 || "",
      appName: m.appName || "Unknown App",
      packageName: m.packageName || "unknown.package",
      versionName: m.versionName || "",
      riskScore: report.riskScore || 0,
      riskLevel: report.riskLevel || "Low Risk",
      analyzedAt: report.analyzedAt || "",
    };
  }

  const fileInput = document.getElementById("apkFileInput");
  const dropzone = document.getElementById("dropzone");
  const selectApkBtn = document.getElementById("selectApkBtn");
  const topSelectApkBtn = document.getElementById("topSelectApkBtn");
  const analyzeBtn = document.getElementById("analyzeBtn");
  const clearFileBtn = document.getElementById("clearFileBtn");
  const selectedFileCard = document.getElementById("selectedFileCard");
  const selectedFileName = document.getElementById("selectedFileName");
  const selectedFileSize = document.getElementById("selectedFileSize");
  const progressWrap = document.getElementById("progressWrap");
  const stageLabel = document.getElementById("stageLabel");
  const progressPct = document.getElementById("progressPct");
  const progressFill = document.getElementById("progressFill");
  const uploadError = document.getElementById("uploadError");

  const dashboardView = document.getElementById("dashboardView");
  const reportView = document.getElementById("reportView");
  const globalAlert = document.getElementById("globalAlert");
  const searchInput = document.getElementById("searchInput");
  const historyBody = document.getElementById("historyBody");

  function esc(val) {
    const div = document.createElement("div");
    div.textContent = val == null ? "" : String(val);
    return div.innerHTML;
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "0 B";
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
    return (bytes / (1024 * 1024)).toFixed(2) + " MB";
  }

  function formatDate(iso) {
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  }

  function riskClass(level) {
    if (level === "High Risk" || level === "High") return "text-high";
    if (level === "Medium Risk" || level === "Medium") return "text-med";
    if (level === "Low") return "text-info";
    return "text-low";
  }

  function showUploadError(msg) {
    if (!msg) {
      uploadError.classList.add("hidden");
      uploadError.textContent = "";
    } else {
      uploadError.textContent = msg;
      uploadError.classList.remove("hidden");
    }
  }

  function validateFile(file) {
    showUploadError(null);
    if (!file) {
      selectedFile = null;
      selectedFileCard.classList.add("hidden");
      analyzeBtn.classList.add("hidden");
      return;
    }
    const lower = file.name.toLowerCase();
    if (!lower.endsWith(".apk") && !lower.endsWith(".xapk")) {
      selectedFile = null;
      selectedFileCard.classList.add("hidden");
      analyzeBtn.classList.add("hidden");
      showUploadError('Invalid file "' + file.name + '". Please select a .apk or .xapk file.');
      return;
    }
    if (file.size === 0) {
      selectedFile = null;
      selectedFileCard.classList.add("hidden");
      analyzeBtn.classList.add("hidden");
      showUploadError("The selected package file is empty (0 bytes).");
      return;
    }
    if (file.size > MAX_BYTES) {
      selectedFile = null;
      selectedFileCard.classList.add("hidden");
      analyzeBtn.classList.add("hidden");
      showUploadError("File size (" + formatBytes(file.size) + ") exceeds the 150 MB upload limit.");
      return;
    }

    selectedFile = file;
    selectedFileName.textContent = file.name;
    selectedFileSize.textContent = formatBytes(file.size) + " · Ready for static scan";
    selectedFileCard.classList.remove("hidden");
    analyzeBtn.classList.remove("hidden");
  }

  function uploadAndAnalyze(file) {
    showUploadError(null);
    selectApkBtn.disabled = true;
    analyzeBtn.disabled = true;
    progressWrap.classList.remove("hidden");
    progressFill.style.width = "6%";
    progressPct.textContent = "0%";
    stageLabel.textContent = "Uploading package to static analyzer...";

    const fd = new FormData();
    fd.append("apk", file);

    const xhr = new XMLHttpRequest();
    xhr.upload.addEventListener("progress", function (ev) {
      if (ev.lengthComputable) {
        const pct = Math.round((ev.loaded / ev.total) * 100);
        progressPct.textContent = pct + "%";
        progressFill.style.width = Math.max(6, pct) + "%";
        if (pct >= 100) {
          stageLabel.textContent = "Parsing AndroidManifest.xml, permissions, and computing SHA-256...";
        }
      }
    });

    xhr.addEventListener("load", function () {
      selectApkBtn.disabled = false;
      analyzeBtn.disabled = false;
      progressWrap.classList.add("hidden");
      if (xhr.status >= 200 && xhr.status < 300) {
        try {
          const report = JSON.parse(xhr.responseText);
          saveCachedReport(report);
          validateFile(null);
          renderReport(report);
          refreshDashboard();
        } catch (_e) {
          showUploadError("Received an invalid response from the server.");
        }
      } else {
        try {
          const err = JSON.parse(xhr.responseText);
          showUploadError(err.error || "Analysis failed.");
        } catch (_e) {
          showUploadError("Analysis failed with status " + xhr.status + ".");
        }
      }
    });

    xhr.addEventListener("error", function () {
      selectApkBtn.disabled = false;
      analyzeBtn.disabled = false;
      progressWrap.classList.add("hidden");
      showUploadError("Network error while uploading package. Please retry.");
    });

    xhr.open("POST", "/api/analyze");
    xhr.send(fd);
  }

  function showDashboard() {
    currentReport = null;
    reportView.classList.add("hidden");
    reportView.innerHTML = "";
    dashboardView.classList.remove("hidden");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderReport(report) {
    currentReport = report;
    const m = report.metadata;
    const strokeColor =
      report.riskLevel === "High Risk"
        ? "#FB7185"
        : report.riskLevel === "Medium Risk"
        ? "#FBBF24"
        : "#34D399";
    const radius = 54;
    const circ = 2 * Math.PI * radius;
    const offset = circ - (Math.max(0, Math.min(100, report.riskScore)) / 100) * circ;

    const breakdownHtml = report.scoreBreakdown
      .map(function (b) {
        const pct = b.maxPoints > 0 ? Math.min(100, (b.points / b.maxPoints) * 100) : 0;
        return (
          '<div style="margin-bottom:14px;">' +
          '<div style="display:flex;justify-content:space-between;font-size:12px;">' +
          "<span>" + esc(b.category) + "</span>" +
          '<span class="mono tabular">' + esc(b.points) + " / " + esc(b.maxPoints) + " pts</span>" +
          "</div>" +
          '<div class="progress-track"><div style="height:100%;background:#22d3ee;width:' + pct + '%;"></div></div>' +
          '<div class="muted-sub">' + esc(b.summary) + "</div>" +
          "</div>"
        );
      })
      .join("");

    const xapkLine =
      m.packageFormat === "XAPK"
        ? '<p class="muted-sub" style="margin-top:12px;">Package Format: <strong class="text-info">XAPK Bundle</strong> · ' +
          esc(m.xapkSplitCount || 1) +
          " embedded APK(s) (" +
          esc((m.xapkSplits || []).slice(0, 6).join(", ")) +
          ")</p>"
        : "";

    reportView.innerHTML =
      '<div class="report-topbar no-print">' +
      '<button type="button" id="backDashBtn" class="btn btn-outline">← Back to Dashboard</button>' +
      "</div>" +
      '<section class="panel">' +
      '<div style="border-bottom:1px solid #1e293b;padding-bottom:16px;">' +
      '<h1 style="font-size:22px;">' + esc(m.appName) + "</h1>" +
      '<div class="muted-sub"><span class="mono">' + esc(m.packageName) + "</span> · Version " + esc(m.versionName || "N/A") + " (Code " + esc(m.versionCode || "N/A") + ") · Analyzed " + esc(formatDate(report.analyzedAt)) + "</div>" +
      "</div>" +
      '<div class="score-overview">' +
      '<div class="gauge-row">' +
      '<div style="position:relative;width:128px;height:128px;flex-shrink:0;">' +
      '<svg width="128" height="128" viewBox="0 0 128 128" style="transform:rotate(-90deg);">' +
      '<circle cx="64" cy="64" r="' + radius + '" fill="none" stroke="#1e293b" stroke-width="10"/>' +
      '<circle cx="64" cy="64" r="' + radius + '" fill="none" stroke="' + strokeColor + '" stroke-width="10" stroke-linecap="round" stroke-dasharray="' + circ + '" stroke-dashoffset="' + offset + '"/>' +
      "</svg>" +
      '<div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;">' +
      '<span class="mono tabular" style="font-size:28px;font-weight:700;">' + esc(report.riskScore) + "</span>" +
      '<span style="font-size:11px;color:#94a3b8;">of 100</span>' +
      "</div>" +
      "</div>" +
      "<div>" +
      '<div class="muted-sub">Risk Classification</div>' +
      '<div class="' + riskClass(report.riskLevel) + '" style="font-size:20px;font-weight:700;margin-top:4px;">' + esc(report.riskLevel) + "</div>" +
      '<div class="muted-sub">0–29 Low · 30–59 Medium · 60–100 High</div>' +
      "</div>" +
      "</div>" +
      "<div>" + breakdownHtml + "</div>" +
      "</div>" +
      "</section>" +
      '<section class="panel">' +
      "<h2>01. APK Information &amp; Integrity</h2>" +
      '<div class="kv-grid">' +
      '<div class="kv-cell"><div class="kv-label">Filename</div><div class="kv-val mono">' + esc(m.filename) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">File Size</div><div class="kv-val mono tabular">' + esc(formatBytes(m.fileSize)) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Min Android SDK</div><div class="kv-val">' + esc(m.minSdkLabel) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Target Android SDK</div><div class="kv-val">' + esc(m.targetSdkLabel) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Debuggable</div><div class="kv-val mono ' + (m.debuggable ? "text-high" : "text-low") + '">' + (m.debuggable ? "true (Enabled)" : "false") + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Allow Backup</div><div class="kv-val mono">' + esc(m.allowBackup == null ? "Not set (default)" : m.allowBackup) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Cleartext Traffic</div><div class="kv-val mono">' + esc(m.usesCleartextTraffic == null ? "Not set (default)" : m.usesCleartextTraffic) + "</div></div>" +
      '<div class="kv-cell"><div class="kv-label">Signing &amp; DEX</div><div class="kv-val">' + esc((m.signingSchemes || []).join(" + ") || "No signature") + " · " + esc(m.dexCount) + " DEX</div></div>" +
      "</div>" +
      '<div class="sha-box"><div><div class="kv-label">SHA-256 Cryptographic Hash</div><div class="sha-val mono">' + esc(m.sha256) + '</div></div><button type="button" id="copyShaBtn" class="btn btn-outline no-print">Copy Hash</button></div>' +
      xapkLine +
      (m.nativeAbis && m.nativeAbis.length ? '<p class="muted-sub" style="margin-top:10px;">Native ABIs: <span class="mono">' + esc(m.nativeAbis.join(", ")) + "</span></p>" : "") +
      "</section>" +
      '<section class="panel"><h2>02. Security Recommendations</h2><ol style="padding-left:20px;margin:14px 0 0;">' +
      report.recommendations.map(function (r) { return '<li style="margin-bottom:8px;">' + esc(r) + "</li>"; }).join("") +
      '</ol><p class="muted-sub" style="margin-top:16px;padding-top:12px;border-top:1px solid #1e293b;">Limitation Notice: Static analysis inspects manifest and archive structures without executing bytecode and does not guarantee complete malware detection.</p></section>';

    dashboardView.classList.add("hidden");
    reportView.classList.remove("hidden");
    window.scrollTo({ top: 0, behavior: "smooth" });

    document.getElementById("backDashBtn").addEventListener("click", showDashboard);
    document.getElementById("copyShaBtn").addEventListener("click", function () {
      if (navigator.clipboard) {
        navigator.clipboard.writeText(m.sha256).then(function () {
          document.getElementById("copyShaBtn").textContent = "Copied";
        });
      }
    });
  }

  function renderHistory(items) {
    if (!items.length) {
      historyBody.innerHTML =
        '<div class="empty-box">No APK analyses match the current view. Select a .apk or .xapk file above to begin.</div>';
      return;
    }

    const desktopRows = items
      .map(function (item) {
        return (
          "<tr>" +
          '<td><button type="button" class="link-btn" data-open="' + esc(item.id) + '" style="text-align:left;padding:0;display:block;"><div class="mono" style="font-weight:600;color:#f1f5f9;">' + esc(item.filename) + '</div><div class="muted-sub">' + esc(item.appName) + " · " + esc(formatBytes(item.fileSize)) + "</div></button></td>" +
          '<td class="mono" style="color:#cbd5e1;">' + esc(item.packageName) + "</td>" +
          '<td class="tabular" style="color:#94a3b8;white-space:nowrap;">' + esc(formatDate(item.analyzedAt)) + "</td>" +
          '<td class="mono tabular" style="font-weight:700;text-align:right;">' + esc(item.riskScore) + "/100</td>" +
          '<td style="white-space:nowrap;"><strong class="' + riskClass(item.riskLevel) + '">' + esc(item.riskLevel) + "</strong></td>" +
          '<td style="text-align:right;white-space:nowrap;">' +
          '<button type="button" class="btn btn-outline btn-sm" data-open="' + esc(item.id) + '">View Report</button> ' +
          '<button type="button" class="btn btn-danger-outline btn-sm" data-del="' + esc(item.id) + '">' + (confirmDeleteId === item.id ? "Confirm" : "Delete") + "</button>" +
          "</td>" +
          "</tr>"
        );
      })
      .join("");

    const mobileCards = items
      .map(function (item) {
        return (
          '<div class="mobile-item">' +
          '<div style="display:flex;justify-content:space-between;gap:10px;">' +
          '<div style="min-width:0;"><div class="mono" style="font-size:13px;font-weight:600;overflow:hidden;text-overflow:ellipsis;">' + esc(item.filename) + '</div><div class="muted-sub">' + esc(item.packageName) + "</div></div>" +
          '<div class="mono tabular" style="font-weight:700;">' + esc(item.riskScore) + "/100</div>" +
          "</div>" +
          '<div style="display:flex;justify-content:space-between;margin-top:8px;font-size:12px;">' +
          '<strong class="' + riskClass(item.riskLevel) + '">' + esc(item.riskLevel) + "</strong>" +
          '<span class="tabular" style="color:#94a3b8;">' + esc(formatDate(item.analyzedAt)) + "</span>" +
          "</div>" +
          '<div class="mobile-actions">' +
          '<button type="button" class="btn btn-outline" data-open="' + esc(item.id) + '">Open Report</button>' +
          '<button type="button" class="btn btn-danger-outline" data-del="' + esc(item.id) + '">' + (confirmDeleteId === item.id ? "Confirm" : "Delete") + "</button>" +
          "</div>" +
          "</div>"
        );
      })
      .join("");

    historyBody.innerHTML =
      '<div class="desktop-only" style="overflow-x:auto;"><table class="data-table"><thead><tr><th>APK Filename</th><th>Package Name</th><th>Analysis Date</th><th style="text-align:right;">Score</th><th>Classification</th><th style="text-align:right;">Actions</th></tr></thead><tbody>' +
      desktopRows +
      "</tbody></table></div>" +
      '<div class="mobile-only">' +
      mobileCards +
      "</div>";

    historyBody.querySelectorAll("[data-open]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const id = btn.getAttribute("data-open");
        confirmDeleteId = null;
        fetch("/api/analyses/" + encodeURIComponent(id))
          .then(function (r) {
            return r.json().then(function (data) {
              return { ok: r.ok, data: data };
            });
          })
          .then(function (res) {
            if (!res.ok || !res.data || res.data.error) {
              throw new Error((res.data && res.data.error) || "Report not found on server.");
            }
            saveCachedReport(res.data);
            globalAlert.classList.add("hidden");
            renderReport(res.data);
          })
          .catch(function () {
            const cached = getCachedReport(id);
            if (cached) {
              globalAlert.classList.add("hidden");
              renderReport(cached);
              return;
            }
            globalAlert.textContent = "This report is no longer on the server (Render free-tier containers reset local SQLite storage after inactivity). Please re-upload the APK to generate a fresh report.";
            globalAlert.classList.remove("hidden");
            globalAlert.scrollIntoView({ behavior: "smooth", block: "center" });
          });
      });
    });

    historyBody.querySelectorAll("[data-del]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const id = btn.getAttribute("data-del");
        if (confirmDeleteId !== id) {
          confirmDeleteId = id;
          btn.textContent = "Confirm";
          btn.classList.add("confirming");
          clearTimeout(confirmResetTimer);
          confirmResetTimer = setTimeout(function () {
            if (confirmDeleteId === id) {
              confirmDeleteId = null;
              btn.textContent = "Delete";
              btn.classList.remove("confirming");
            }
          }, 5000);
          return;
        }
        clearTimeout(confirmResetTimer);
        confirmDeleteId = null;
        deleteCachedReport(id);
        fetch("/api/analyses/" + encodeURIComponent(id), { method: "DELETE" })
          .catch(function () { return null; })
          .then(function () { refreshDashboard(); });
      });
    });
  }

  function refreshDashboard() {
    const searchVal = searchInput.value.trim();
    const params = new URLSearchParams();
    if (searchVal) params.set("search", searchVal);
    if (activeRiskFilter !== "All") params.set("risk", activeRiskFilter);

    Promise.all([
      fetch("/api/stats").then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }),
      fetch("/api/analyses?" + params.toString()).then(function (r) { return r.ok ? r.json() : []; }).catch(function () { return []; }),
    ]).then(function (results) {
      const serverStats = results[0];
      const serverItems = Array.isArray(results[1]) ? results[1] : [];

      const byId = new Map();
      serverItems.forEach(function (item) {
        if (item && item.id) byId.set(item.id, item);
      });

      const cache = loadCachedReports();
      const allCachedSummaries = Object.values(cache)
        .filter(function (rep) { return rep && rep.id && rep.metadata; })
        .map(cachedReportToSummary);

      allCachedSummaries.forEach(function (item) {
        if (!byId.has(item.id)) {
          const matchesRisk = activeRiskFilter === "All" || item.riskLevel === activeRiskFilter;
          const q = searchVal.toLowerCase();
          const matchesQuery =
            !q ||
            item.filename.toLowerCase().includes(q) ||
            item.packageName.toLowerCase().includes(q) ||
            item.appName.toLowerCase().includes(q);
          if (matchesRisk && matchesQuery) {
            byId.set(item.id, item);
          }
        }
      });

      const merged = Array.from(byId.values()).sort(function (a, b) {
        return String(b.analyzedAt || "").localeCompare(String(a.analyzedAt || ""));
      });

      if (serverStats && (serverStats.total || 0) >= allCachedSummaries.length) {
        document.getElementById("statTotal").textContent = serverStats.total ?? 0;
        document.getElementById("statHigh").textContent = serverStats.highRisk ?? 0;
        document.getElementById("statMed").textContent = serverStats.mediumRisk ?? 0;
        document.getElementById("statLow").textContent = serverStats.lowRisk ?? 0;
      } else {
        const allForStats = new Map();
        if (serverItems.length && activeRiskFilter === "All" && !searchVal) {
          serverItems.forEach(function (i) { allForStats.set(i.id, i); });
        }
        allCachedSummaries.forEach(function (i) {
          if (!allForStats.has(i.id)) allForStats.set(i.id, i);
        });
        const list = Array.from(allForStats.values());
        document.getElementById("statTotal").textContent = Math.max(serverStats ? (serverStats.total || 0) : 0, list.length);
        document.getElementById("statHigh").textContent = list.filter(function (i) { return i.riskLevel === "High Risk"; }).length;
        document.getElementById("statMed").textContent = list.filter(function (i) { return i.riskLevel === "Medium Risk"; }).length;
        document.getElementById("statLow").textContent = list.filter(function (i) { return i.riskLevel === "Low Risk"; }).length;
      }

      renderHistory(merged);
    });
  }

  selectApkBtn.addEventListener("click", function () { fileInput.click(); });
  topSelectApkBtn.addEventListener("click", function () {
    if (currentReport) showDashboard();
    fileInput.click();
  });
  document.getElementById("brandHomeBtn").addEventListener("click", showDashboard);
  document.getElementById("navDashboardBtn").addEventListener("click", showDashboard);
  document.getElementById("navHistoryBtn").addEventListener("click", function () {
    if (currentReport) showDashboard();
    document.getElementById("historySection").scrollIntoView({ behavior: "smooth" });
  });

  fileInput.addEventListener("change", function () {
    validateFile(fileInput.files[0] || null);
    fileInput.value = "";
  });

  clearFileBtn.addEventListener("click", function () { validateFile(null); });
  analyzeBtn.addEventListener("click", function () {
    if (selectedFile) uploadAndAnalyze(selectedFile);
  });

  dropzone.addEventListener("dragover", function (e) {
    e.preventDefault();
    dropzone.classList.add("dragging");
  });
  dropzone.addEventListener("dragleave", function () {
    dropzone.classList.remove("dragging");
  });
  dropzone.addEventListener("drop", function (e) {
    e.preventDefault();
    dropzone.classList.remove("dragging");
    validateFile((e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) || null);
  });

  let debounceTimer = null;
  searchInput.addEventListener("input", function () {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(refreshDashboard, 180);
  });

  document.querySelectorAll(".filter-tab").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".filter-tab").forEach(function (t) { t.classList.remove("active"); });
      tab.classList.add("active");
      activeRiskFilter = tab.getAttribute("data-risk") || "All";
      refreshDashboard();
    });
  });

  refreshDashboard();
})();
