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
    "/home/user/Downloads": {
      currentPath: "/home/user/Downloads",
      parentPath: "/home/user",
      entries: [],
    },
    "/home/user/Projects": {
      currentPath: "/home/user/Projects",
      parentPath: "/home/user",
      entries: [{ name: "heavn", path: "/home/user/Projects/heavn", isDir: true }],
    },
  };

  const elAppName = document.getElementById("app-name");
  const elDbStatus = document.getElementById("db-status");
  const elCurrentPath = document.getElementById("current-path");
  const elDirList = document.getElementById("dir-list");
  const elNotice = document.getElementById("picker-notice");
  const btnParent = document.getElementById("btn-parent");
  const btnScan = document.getElementById("btn-scan");
  const btnUpdateDb = document.getElementById("btn-update-db");
  const btnQuarantine = document.getElementById("btn-quarantine");

  let state = { currentPath: "", parentPath: "" };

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
      // Fallback to mock status when running without backend.
    }
    elAppName.textContent = data.appName || "HEAVN";
    const ver = data.dbVersion || "uninitialized";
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
        const msg = payload?.error?.message || `Gagal membuka folder (${res.status}).`;
        showNotice(msg);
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

  btnParent.addEventListener("click", () => {
    if (state.parentPath && state.parentPath !== state.currentPath) {
      browse(state.parentPath);
    }
  });

  btnScan.addEventListener("click", () => {
    showNotice(`Siap memindai "${state.currentPath}" (aliran scan SSE akan aktif di T2.4).`);
  });

  btnUpdateDb.addEventListener("click", () => {
    showNotice("Fitur Update DB akan aktif setelah T2.5 & T3.4.");
  });

  btnQuarantine.addEventListener("click", () => {
    showNotice("Panel Karantina akan aktif setelah T3.1 & T3.4.");
  });

  loadStatus();
  browse("");
})();
