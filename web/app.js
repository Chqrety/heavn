(() => {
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

  const elQuarModal = document.getElementById("quarantine-modal");
  const elQuarEmpty = document.getElementById("quarantine-empty");
  const elQuarWrap = document.getElementById("quarantine-wrap");
  const elQuarBody = document.getElementById("quarantine-body");
  const btnCloseQuar = document.getElementById("btn-close-quarantine");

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

  async function apiJSON(url, options) {
    const res = await fetch(url, options);
    const payload = await res.json();
    if (!res.ok) {
      throw new Error(payload?.error?.message || `Permintaan gagal (${res.status}).`);
    }
    return payload;
  }

  async function loadStatus() {
    try {
      const data = await apiJSON("/api/v1/status");
      elAppName.textContent = data.appName || "HEAVN";
      const ver = data.dbVersion || "0.0.0";
      const count = Number.isFinite(data.signatureCount) ? data.signatureCount : 0;
      elDbStatus.textContent = `DB: ${ver} • ${count} signature`;
    } catch (err) {
      showNotice(err.message);
    }
  }

  function renderBrowse(data) {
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
      return;
    }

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

  async function browse(targetPath) {
    const query = targetPath ? `?path=${encodeURIComponent(targetPath)}` : "";
    try {
      const data = await apiJSON(`/api/v1/fs/browse${query}`);
      renderBrowse(data);
    } catch (err) {
      showNotice(err.message);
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

  async function quarantineFinding(f, tr, btn) {
    btn.disabled = true;
    try {
      await apiJSON("/api/v1/quarantine", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filePath: f.filePath,
          threatName: f.threatName,
          detectionMethod: f.detectionMethod,
        }),
      });
      tr.remove();
      showNotice(`File "${f.fileName}" dipindahkan ke karantina.`);
    } catch (err) {
      showNotice(err.message);
      btn.disabled = false;
    }
  }

  async function analyzeInSandbox(f, btn) {
    btn.disabled = true;
    const origText = btn.textContent;
    btn.textContent = "Menguji...";
    try {
      const data = await apiJSON("/api/v1/sandbox/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filePath: f.filePath, timeoutSec: 10 }),
      });
      openSandboxModal(f.filePath, data);
    } catch (err) {
      showNotice(err.message);
    } finally {
      btn.disabled = false;
      btn.textContent = origText;
    }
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
      btnQuar.addEventListener("click", () => quarantineFinding(f, tr, btnQuar));

      const btnSbx = document.createElement("button");
      btnSbx.type = "button";
      btnSbx.className = "btn btn-secondary btn-sm";
      btnSbx.textContent = "Uji Sandbox";
      btnSbx.addEventListener("click", () => analyzeInSandbox(f, btnSbx));

      tdActions.append(btnQuar, btnSbx);
      tr.append(tdName, tdMethod, tdPath, tdVerdict, tdActions);
      elFindingsBody.appendChild(tr);
    }
  }

  async function startScan() {
    showNotice("");
    const targetPath = state.currentPath;
    if (!targetPath) return;

    setScreen("scanning");
    elScanTarget.textContent = targetPath;
    updateProgress({ totalFiles: 0, scannedFiles: 0, skippedFiles: 0, infectedCount: 0, percent: 0, currentFile: "Memulai..." });

    try {
      const payload = await apiJSON("/api/v1/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ targetPath }),
      });

      state.activeScanId = payload.scanId;
      const es = new EventSource(`/api/v1/scan/${encodeURIComponent(payload.scanId)}/stream`);
      state.eventSource = es;

      es.addEventListener("progress", (ev) => updateProgress(JSON.parse(ev.data)));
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
        } else {
          showNotice("Koneksi stream pemindaian terputus.");
        }
        setScreen("idle");
      });
    } catch (err) {
      setScreen("idle");
      showNotice(err.message);
    }
  }

  async function loadQuarantineModal() {
    elQuarModal.hidden = false;
    elQuarBody.innerHTML = "";
    try {
      const data = await apiJSON("/api/v1/quarantine");
      const items = Array.isArray(data.items) ? data.items : [];
      if (items.length === 0) {
        elQuarEmpty.hidden = false;
        elQuarWrap.hidden = true;
        return;
      }

      elQuarEmpty.hidden = true;
      elQuarWrap.hidden = false;
      for (const item of items) {
        const tr = document.createElement("tr");

        const tdFile = document.createElement("td");
        tdFile.className = "path-cell";
        tdFile.textContent = item.originalPath;

        const tdThreat = document.createElement("td");
        tdThreat.textContent = item.threatName;

        const tdAct = document.createElement("td");
        tdAct.className = "actions-cell";

        const btnRestore = document.createElement("button");
        btnRestore.type = "button";
        btnRestore.className = "btn btn-secondary btn-sm";
        btnRestore.textContent = "Restore";
        btnRestore.addEventListener("click", async () => {
          btnRestore.disabled = true;
          try {
            const res = await apiJSON(`/api/v1/quarantine/${encodeURIComponent(item.id)}/restore`, { method: "POST" });
            showNotice(`File dikembalikan ke ${res.restoredPath}.`);
            await loadQuarantineModal();
          } catch (err) {
            showNotice(err.message);
            btnRestore.disabled = false;
          }
        });

        const btnDel = document.createElement("button");
        btnDel.type = "button";
        btnDel.className = "btn btn-danger btn-sm";
        btnDel.textContent = "Hapus Permanen";
        btnDel.addEventListener("click", async () => {
          btnDel.disabled = true;
          try {
            await apiJSON(`/api/v1/quarantine/${encodeURIComponent(item.id)}`, { method: "DELETE" });
            showNotice(`Item "${item.originalName}" dihapus permanen.`);
            await loadQuarantineModal();
          } catch (err) {
            showNotice(err.message);
            btnDel.disabled = false;
          }
        });

        tdAct.append(btnRestore, btnDel);
        tr.append(tdFile, tdThreat, tdAct);
        elQuarBody.appendChild(tr);
      }
    } catch (err) {
      showNotice(err.message);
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

  btnQuarantine.addEventListener("click", loadQuarantineModal);
  btnCloseQuar.addEventListener("click", () => {
    elQuarModal.hidden = true;
  });

  btnUpdateDb.addEventListener("click", async () => {
    btnUpdateDb.disabled = true;
    try {
      const payload = await apiJSON("/api/v1/db/update", { method: "POST" });
      await loadStatus();
      showNotice(`DB diperbarui ke ${payload.currentVersion} (${payload.totalSignatures} signature aktif).`);
    } catch (err) {
      showNotice(err.message);
    } finally {
      btnUpdateDb.disabled = false;
    }
  });

  loadStatus();
  browse("");
})();
