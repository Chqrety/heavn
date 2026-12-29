# TASKS.md — Pengujian & Revisi Sistem (Draft)

Dokumen ini berisi daftar tugas pengujian end-to-end dan pelacakan revisi setelah fase inisialisasi ([01-init-project.md](../done/01-init-project.md)).

**Referensi Kontrak & Guardrails:**
- [CONTRACTS.md](../../CONTRACTS.md) — Skema endpoint, error format, SSE, dan scoring.
- [AGENTS.md](../../AGENTS.md) — Guardrails keamanan sandbox, vault `0600`, dan aturan commit.
- [PRD.md](../../PRD.md) — Skenario uji `TC-01`..`TC-05` dan acceptance criteria.

---

## 1. Pengujian Unit & Environment

- [x] **`TEST-01` — Verifikasi Unit Test Backend (`internal/*`)**
  - Jalankan `python3 -m unittest discover -s internal -v` (18 test: `api`, `db`, `quarantine`, `sandbox`, `scanner`).
  - **Hasil Awal:** 18/18 test `OK` (`0.032s`).
  - **Catatan Revisi:** `pytest` belum terpasang di environment Python global (`/usr/bin/python3`); pastikan `pytest` tersedia jika ingin menjalankan via `pytest` sesuai `AGENTS.md`.

- [x] **`TEST-02` — Build & Verifikasi Container Sandbox (`heavn-sandbox:alpine`)**
  - Build image dari `sandbox/Dockerfile` (`docker build -t heavn-sandbox:alpine ./sandbox`).
  - Verifikasi `strace -- version 6.9` berjalan di dalam container dengan seluruh flag isolasi wajib (`--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--memory=128m`, `--cpus=0.5`, `--pids-limit=64`).
  - **Hasil:** `DetectRuntime()` melaporkan `Available=True, Runtime='docker', ImageReady=True`.

---

## 2. Pengujian Integrasi Server & API (`/api/v1/*`)

- [x] **`TEST-03` — Startup Server & Endpoint Dasar**
  - Jalankan `.venv/bin/python -m cmd.heavn.main` dan cek `GET /`, `GET /api/v1/status`, serta `GET /api/v1/fs/browse`.
  - **Hasil:** `200 OK` pada `/` dan `/api/v1/status` + `/api/v1/fs/browse`; request ke `/proc`, `/sys`, `/dev` ditolak `400 INVALID_PATH`.

- [x] **`TEST-04` — Update DB Signature Lokal**
  - Uji `POST /api/v1/db/update` menggunakan `manifest.json` lokal.
  - **Hasil:** `200 OK` (`currentVersion: 2026.12.28-1`, `addedOrUpdated: 3`, `totalSignatures: 3`); `/api/v1/status` langsung ter-refresh tanpa restart server.

- [x] **`TEST-05` — Alur Scan, SSE Stream, dan Cancel**
  - Uji `POST /api/v1/scan` → `GET /api/v1/scan/{id}/stream` (event `progress` dan `completed` dengan temuan `pattern` & `heuristic`).
  - **Hasil:** Scan ganda saat aktif mengembalikan `409 CONFLICT`; `POST /api/v1/scan/{id}/cancel` (`200 OK`) memicu event SSE `cancelled`.

- [x] **`TEST-06` — Quarantine Vault (`0600`) & Restore/Delete**
  - Uji `POST /api/v1/quarantine` (`201 Created`): file asli terhapus, `master.key` & blob `.enc` berizin `0600`, isi terenkripsi AES-256-GCM.
  - **Hasil:** Restore ke path yang sudah terisi ditolak `409 CONFLICT`; restore ke path kosong mengembalikan SHA-256 identik dan menghapus `.enc`; `DELETE /api/v1/quarantine/{id}` menghapus blob vault dan item DB.

- [x] **`TEST-07` — Dynamic Sandbox Analyze**
  - Uji `POST /api/v1/sandbox/analyze` pada skrip uji aman (`probe.sh` & `hang.sh`) di container Docker terisolasi.
  - **Hasil:** `probe.sh` menghasilkan `riskScore: 100`, `verdict: MALICIOUS` (`SBX_PROCESS_FORK`, `SBX_SENSITIVE_READ`, `SBX_SYSTEM_WRITE_ATTEMPT`, `SBX_NET_CONNECT`); `hang.sh` (`timeoutSec: 1`) memicu `timedOut: true` dan `SBX_TIMEOUT_KILL`.

---

## 3. Pengujian UI 3-State End-to-End (`web/`)

- [x] **`TEST-08` — State 1 (Idle) & Folder Picker**
  - Uji browser Chromium headless via Playwright: halaman `http://127.0.0.1:18092/` tampil di State 1 (`#state-idle`), navigasi naik/turun via tombol `Naik` & daftar folder berjalan lancar tanpa mengetik path manual, **0 console errors & 0 page errors**.

- [x] **`TEST-09` — State 2 (Scanning) & State 3 (Result)**
  - Uji transisi State 1 → State 2 (`#state-scanning`) → State 3 (`#state-result`): tombol `Batal` menghasilkan status `Pemindaian Dibatalkan`; scan folder sampel jinak (`probe.sh` + `heur.txt`) menampilkan 2 baris temuan di tabel State 3.

- [x] **`TEST-10` — Modal Karantina, Modal Sandbox & Tombol Update DB**
  - Tombol `Update DB` memperbarui badge header (`DB: 2026.12.28-1 • 3 signature`) tanpa reload; tombol `Uji Sandbox` membuka Modal Sandbox dengan verdict `MALICIOUS` (`SBX_NET_CONNECT`, `SBX_SENSITIVE_READ`); aksi `Karantina`, `Restore` (SHA-256 identik), dan `Hapus Permanen` di Modal Karantina berjalan sukses.

---

## 4. Skenario Demo Final (`T4.1` & `T4.2` Lanjutan)

- [ ] **`TEST-11` — Penyusunan Sampel Uji Jinak (`TC-01`..`TC-05`)** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Lengkapi tabel skenario di `PRD.md` dan siapkan folder sampel uji jinak terpisah.

- [ ] **`TEST-12` — End-to-End Dry Run & Uji Regresi Sistem** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Menjalankan skenario `TC-01`..`TC-05` dari awal sampai akhir tanpa error/crash.

---

## 5. Catatan Temuan & Revisi

> Catat setiap bug, ketidaksesuaian kontrak (`CONTRACTS.md`), atau perbaikan UX yang ditemukan selama pengujian di bawah ini.

- [ ] **Temuan Runner `pytest` (`cmd/` shadowing):** `unittest` lulus **18/18**, namun `.venv/bin/pytest -v` gagal pada 2 test di `internal/api/test_api.py` (`ModuleNotFoundError: No module named 'cmd.heavn'; 'cmd' is not a package`) karena `pytest` mengimpor `pdb` → stdlib `cmd` terlebih dahulu sebelum `from cmd.heavn.main import dbStatusAdapter`.
- [ ] **Temuan Type Checking (`basedpyright`):** Setelah `cryptography` terpasang di `.venv`, `.venv/bin/basedpyright` masih melaporkan **22 errors, 120 warnings** pada modul baru hasil pull (`internal/scanner`, `internal/quarantine`, `internal/sandbox`, `internal/api`, `cmd/heavn/main.py`).
