(() => {
  const MOCK_STATUS = {
    appName: "HEAVN",
    dbVersion: "2026.12.12-1",
    signatureCount: 148,
    lastUpdatedAt: "2026-12-12T04:00:00Z",
    sandbox: { available: false, runtime: "none", image: "heavn-sandbox:alpine", imageReady: false },
    activeScanId: null,
  };

  const MOCK_FS = {
    "/home/user": {
      currentPath: "/home/user",
      parentPath: "/home",
      entries: [
        { name: "Downloads", path: "/home/user/Downloads", isDir: true },
        { name: "Projects", path: "/home/user/Projects", isDir: true },
      ],
    },
    "/home": {
      currentPath: "/home",
      parentPath: "/",
      entries: [{ name: "user", path: "/home/user", isDir: true }],
    },
  };

  const MOCK_SANDBOX_RESULT = {
    filePath: "/home/user/Downloads/dropper.sh",
    riskScore: 75,
    verdict: "MALICIOUS",
    durationMs: 2450,
    behaviors: [
      {
        ruleId: "SBX_NET_CONNECT",
        description: "Mencoba membuka koneksi jaringan keluar (diblokir sandbox)",
        points: 35,
        severity: "high",
      },
      {
        ruleId: "SBX_EXECVE_CHILD",
        description: "Menjalankan proses atau shell baru di dalam sistem",
        points: 25,
        severity: "high",
      },
      {
        ruleId: "SBX_SENSITIVE_READ",
        description: "Membaca informasi pengguna/sistem sensitif (/etc/passwd)",
        points: 15,
        severity: "medium",
      },
    ],
  };

  const elAppName = document.getElementById("app-name");
  const elDbStatus = document.getElementById("db-status");
  const elNotice = document.getElementById("global-notice");
  const secIdle = document.getElementById("state-idle");
  const secScanning = document.getElementById("state-scanning");
  const secResult = document.getElementById("state-result");

  const elCurrentPath = document.getElementById("current-path");
  const elDirList = document.getElementById("dir-list");
  const btnParent = document.getElementById("btn-parent");
  const btnScan = document.getElementById("btn-scan");
  const btnUpdateDb = document.getElementById("btn-update-db");
  const btnQuarantine = document.getElementById("btn-quarantine");

  const elScanTarget = document.getElementById("scan-target-label");
  const elScanBar = document.getElementById("scan-progress-bar");
  const elScanPercent = document.getElementById("scan-percent");
  const elScanCounters = document.getElementById("scan-counters");
  const elScanFile = document.getElementById("scan-current-file");
  const btnCancelScan = document.getElementById("btn-cancel-scan");

  const elResultTitle = document.getElementById("result-title");
  const elResultSummary = document.getElementById("result-summary");
  const elResultClean = document.getElementById("result-clean");
  const elFindingsWrap = document.getElementById("findings-wrap");
  const elFindingsBody = document.getElementById("findings-body");
  const btnNewScan = document.getElementById("btn-new-scan");

  const elSandboxModal = document.getElementById("sandbox-modal");
  const elSandboxFile = document.getElementById("sandbox-file-label");
  const elSandboxScore = document.getElementById("sandbox-score");
  const elSandboxVerdict = document.getElementById("sandbox-verdict");
  const elSandboxDuration = document.getElementById("sandbox-duration");
  const elSandboxBehaviors = document.getElementById("sandbox-behaviors");
  const btnCloseSandbox = document.getElementById("btn-close-sandbox");

  let state = { currentPath: "", parentPath: "", activeScanId: null, eventSource: null };

  function setScreen(name) {
    secIdle.hidden = name !== "idle";
    secScanning.hidden = name !== "scanning";
    secResult.hidden = name !== "result";
  }

  function showNotice(msg) {
    if (!msg) {
      elNotice.hidden = true;
      elNotice.textContent = "";
      return;
    }
    elNotice.hidden = false;
    elNotice.textContent = msg;
  }

  async function loadStatus() {
    let data = MOCK_STATUS;
    try {
      const res = await fetch("/api/v1/status");
      if (res.ok) data = await res.json();
    } catch {
      // Fallback to mock status.
    }
    elAppName.textContent = data.appName || "HEAVN";
    const ver = data.dbVersion || "0.0.0";
    const count = Number.isFinite(data.signatureCount) ? data.signatureCount : 0;
    elDbStatus.textContent = `DB: ${ver} • ${count} signature`;
  }

  function renderBrowse(data, fromMock) {
    state.currentPath = data.currentPath || "";
    state.parentPath = data.parentPath || "";
    elCurrentPath.textContent = state.currentPath || "/";
    elCurrentPath.title = state.currentPath;
    btnParent.disabled = !state.parentPath || state.parentPath === state.currentPath;

    elDirList.innerHTML = "";
    const entries = Array.isArray(data.entries) ? data.entries : [];
    if (entries.length === 0) {
      const li = document.createElement("li");
      li.className = "dir-empty";
      li.textContent = "Tidak ada subdirektori di folder ini.";
      elDirList.appendChild(li);
    } else {
      for (const entry of entries) {
        if (!entry.isDir) continue;
        const li = document.createElement("li");
        li.className = "dir-item";
        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = `📁 ${entry.name}`;
        btn.addEventListener("click", () => browse(entry.path));
        li.appendChild(btn);
        elDirList.appendChild(li);
      }
    }
    showNotice(fromMock ? "Mode mock JSON aktif (backend tidak terjangkau)." : "");
  }

  async function browse(targetPath) {
    const query = targetPath ? `?path=${encodeURIComponent(targetPath)}` : "";
    try {
      const res = await fetch(`/api/v1/fs/browse${query}`);
      const payload = await res.json();
      if (!res.ok) {
        showNotice(payload?.error?.message || `Gagal membuka folder (${res.status}).`);
        return;
      }
      renderBrowse(payload, false);
    } catch {
      const fallback = MOCK_FS[targetPath || "/home/user"] || {
        currentPath: targetPath || "/home/user",
        parentPath: "/home",
        entries: [],
      };
      renderBrowse(fallback, true);
    }
  }

  function updateProgress(p) {
    const pct = Math.max(0, Math.min(100, Number(p.percent) || 0));
    elScanBar.style.width = `${pct}%`;
    elScanPercent.textContent = `${pct}%`;
    elScanCounters.textContent = `${p.scannedFiles || 0} / ${p.totalFiles || 0} file • ${p.skippedFiles || 0} dilewati • ${p.infectedCount || 0} ancaman`;
    elScanFile.textContent = p.currentFile || "-";
  }

  function openSandboxModal(filePath, data) {
    elSandboxFile.textContent = filePath;
    elSandboxScore.textContent = `Skor: ${data.riskScore ?? 0}/100`;
    elSandboxVerdict.textContent = data.verdict || "SAFE";
    elSandboxVerdict.className = `badge badge-${data.verdict || "SAFE"}`;
    elSandboxDuration.textContent = `${data.durationMs ?? 0} ms`;
    elSandboxBehaviors.innerHTML = "";
    const behaviors = Array.isArray(data.behaviors) ? data.behaviors : [];
    if (behaviors.length === 0) {
      const li = document.createElement("li");
      li.textContent = "Tidak ada perilaku mencurigakan terdeteksi.";
      elSandboxBehaviors.appendChild(li);
    } else {
      for (const b of behaviors) {
        const li = document.createElement("li");
        li.textContent = `[+${b.points}] ${b.description} (${b.ruleId})`;
        elSandboxBehaviors.appendChild(li);
      }
    }
    elSandboxModal.hidden = false;
  }

  function renderResult(data) {
    setScreen("result");
    const isCancelled = data.status === "cancelled";
    elResultTitle.textContent = isCancelled ? "Pemindaian Dibatalkan" : "Hasil Pemindaian";
    elResultSummary.textContent = `Status: ${data.status} • Durasi: ${data.elapsedMs || 0} ms • Dipindai: ${data.scannedFiles || 0} • Dilewati: ${data.skippedFiles || 0} • Ancaman: ${data.infectedCount || 0}`;

    const findings = Array.isArray(data.findings) ? data.findings : [];
    elFindingsBody.innerHTML = "";
    if (findings.length === 0) {
      elResultClean.hidden = false;
      elFindingsWrap.hidden = true;
      return;
    }

    elResultClean.hidden = true;
    elFindingsWrap.hidden = false;
    for (const f of findings) {
      const tr = document.createElement("tr");

      const tdName = document.createElement("td");
      tdName.textContent = f.threatName || "-";

      const tdMethod = document.createElement("td");
      tdMethod.textContent = f.detectionMethod || "-";

      const tdPath = document.createElement("td");
      tdPath.className = "path-cell";
      tdPath.textContent = f.filePath || "-";

      const tdVerdict = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = `badge badge-${f.verdict || "SUSPICIOUS"}`;
      badge.textContent = `${f.score ?? 0} • ${f.verdict || "SUSPICIOUS"}`;
      tdVerdict.appendChild(badge);

      const tdActions = document.createElement("td");
      tdActions.className = "actions-cell";

      const btnQuar = document.createElement("button");
      btnQuar.type = "button";
      btnQuar.className = "btn btn-secondary btn-sm";
      btnQuar.textContent = "Karantina";
      btnQuar.addEventListener("click", () => {
        showNotice(`Karantina untuk ${f.fileName} akan aktif setelah T3.1 & T3.4.`);
      });

      const btnSbx = document.createElement("button");
      btnSbx.type = "button";
      btnSbx.className = "btn btn-secondary btn-sm";
      btnSbx.textContent = "Uji Sandbox";
      btnSbx.addEventListener("click", () => {
        openSandboxModal(f.filePath, { ...MOCK_SANDBOX_RESULT, filePath: f.filePath });
      });

      tdActions.append(btnQuar, btnSbx);
      tr.append(tdName, tdMethod, tdPath, tdVerdict, tdActions);
      elFindingsBody.appendChild(tr);
    }
  }

  function runMockScan(targetPath) {
    updateProgress({ totalFiles: 2, scannedFiles: 1, skippedFiles: 0, infectedCount: 0, percent: 50, currentFile: `${targetPath}/sample.txt` });
    setTimeout(() => {
      renderResult({
        status: "completed",
        elapsedMs: 120,
        scannedFiles: 2,
        skippedFiles: 0,
        infectedCount: 1,
        findings: [
          {
            filePath: `${targetPath}/dropper.sh`,
            fileName: "dropper.sh",
            threatName: "Heuristic.SuspiciousFile",
            detectionMethod: "heuristic",
            score: 60,
            verdict: "SUSPICIOUS",
          },
        ],
      });
    }, 300);
  }

  async function startScan() {
    showNotice("");
    const targetPath = state.currentPath;
    if (!targetPath) return;

    setScreen("scanning");
    elScanTarget.textContent = targetPath;
    updateProgress({ totalFiles: 0, scannedFiles: 0, skippedFiles: 0, infectedCount: 0, percent: 0, currentFile: "Memulai..." });

    try {
      const res = await fetch("/api/v1/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetPath }),
      });
      const payload = await res.json();
      if (!res.ok) {
        setScreen("idle");
        showNotice(payload?.error?.message || `Gagal memulai scan (${res.status}).`);
        return;
      }

      state.activeScanId = payload.scanId;
      const es = new EventSource(`/api/v1/scan/${encodeURIComponent(payload.scanId)}/stream`);
      state.eventSource = es;

      es.addEventListener("progress", (ev) => {
        updateProgress(JSON.parse(ev.data));
      });
      es.addEventListener("completed", (ev) => {
        es.close();
        state.eventSource = null;
        state.activeScanId = null;
        renderResult(JSON.parse(ev.data));
      });
      es.addEventListener("cancelled", (ev) => {
        es.close();
        state.eventSource = null;
        state.activeScanId = null;
        renderResult(JSON.parse(ev.data));
      });
      es.addEventListener("error", (ev) => {
        es.close();
        state.eventSource = null;
        state.activeScanId = null;
        if (ev.data) {
          const err = JSON.parse(ev.data);
          showNotice(err.message || "Terjadi kesalahan saat pemindaian.");
        }
        setScreen("idle");
      });
    } catch {
      runMockScan(targetPath);
    }
  }

  btnParent.addEventListener("click", () => {
    if (state.parentPath && state.parentPath !== state.currentPath) {
      browse(state.parentPath);
    }
  });

  btnScan.addEventListener("click", startScan);

  btnCancelScan.addEventListener("click", async () => {
    if (!state.activeScanId) return;
    try {
      await fetch(`/api/v1/scan/${encodeURIComponent(state.activeScanId)}/cancel`, { method: "POST" });
    } catch {
      // Ignore network error on cancel.
    }
  });

  btnNewScan.addEventListener("click", () => {
    showNotice("");
    setScreen("idle");
  });

  btnCloseSandbox.addEventListener("click", () => {
    elSandboxModal.hidden = true;
  });

  btnUpdateDb.addEventListener("click", async () => {
    btnUpdateDb.disabled = true;
    try {
      const res = await fetch("/api/v1/db/update", { method: "POST" });
      const payload = await res.json();
      if (!res.ok) {
        showNotice(payload?.error?.message || `Gagal update DB (${res.status}).`);
        return;
      }
      await loadStatus();
      showNotice(`DB diperbarui ke ${payload.currentVersion} (${payload.totalSignatures} signature aktif).`);
    } catch {
      showNotice("Gagal menghubungi server untuk update DB.");
    } finally {
      btnUpdateDb.disabled = false;
    }
  });

  btnQuarantine.addEventListener("click", () => {
    showNotice("Panel Karantina akan aktif setelah T3.1 & T3.4.");
  });

  loadStatus();
  browse("");
})();
