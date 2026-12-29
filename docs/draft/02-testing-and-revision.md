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

- [ ] **`TEST-02` — Build & Verifikasi Container Sandbox (`heavn-sandbox:alpine`)**
  - Build image dari `sandbox/Dockerfile` (`podman build -t heavn-sandbox:alpine ./sandbox` atau `docker build`).
  - Verifikasi `strace -V` berjalan di dalam container dan uji eksekusi sampel jinak dengan seluruh flag isolasi (`--network=none`, `--read-only`, `--cap-drop=ALL`, dll.).
  - **Kriteria Selesai:** `/api/v1/status` melaporkan `sandbox.available = true` dan `sandbox.imageReady = true`.

---

## 2. Pengujian Integrasi Server & API (`/api/v1/*`)

- [ ] **`TEST-03` — Startup Server & Endpoint Dasar**
  - Jalankan `python3 -m cmd.heavn.main` dan cek `GET /api/v1/status` serta `GET /api/v1/fs/browse`.
  - Pastikan request ke `/proc`, `/sys`, `/dev` ditolak dengan `400 INVALID_PATH`.

- [ ] **`TEST-04` — Update DB Signature Lokal**
  - Uji `POST /api/v1/db/update` menggunakan `manifest.json` lokal.
  - Verifikasi `signatureCount` dan `dbVersion` di `/api/v1/status` bertambah tanpa restart server.

- [ ] **`TEST-05` — Alur Scan, SSE Stream, dan Cancel**
  - Uji `POST /api/v1/scan` → `GET /api/v1/scan/{id}/stream` (event `progress` dan `completed`).
  - Uji scan kedua saat scan aktif mengembalikan `409 CONFLICT`, serta `POST /api/v1/scan/{id}/cancel` memicu event `cancelled`.

- [ ] **`TEST-06` — Quarantine Vault (`0600`) & Restore/Delete**
  - Uji `POST /api/v1/quarantine`, verifikasi file asli hilang, file vault berizin `0600` dan terenkripsi AES-256-GCM.
  - Uji `POST /api/v1/quarantine/{id}/restore` (SHA-256 kembali identik, tolak `409` jika file tujuan sudah ada) dan `DELETE /api/v1/quarantine/{id}`.

- [ ] **`TEST-07` — Dynamic Sandbox Analyze**
  - Uji `POST /api/v1/sandbox/analyze` pada sampel uji aman di dalam container terisolasi.
  - Verifikasi parser `strace` (`SBX_*`), skor/verdict, dan timeout paksa (`10s`–`15s`).

---

## 3. Pengujian UI 3-State End-to-End (`web/`)

- [ ] **`TEST-08` — State 1 (Idle) & Folder Picker**
  - Buka `http://127.0.0.1:8080/`, navigasi folder naik/turun lewat UI, dan pastikan tidak ada error di console browser.

- [ ] **`TEST-09` — State 2 (Scanning) & State 3 (Result)**
  - Jalankan scan dari UI, pantau progress bar real-time, uji tombol "Batal", dan verifikasi tabel temuan pada State 3.

- [ ] **`TEST-10` — Modal Karantina, Modal Sandbox & Tombol Update DB**
  - Uji tombol "Update DB" di header (badge ter-refresh tanpa reload), aksi "Karantina" / "Restore" / "Hapus Permanen", dan tombol "Uji Sandbox" hingga Modal hasil tampil.

---

## 4. Skenario Demo Final (`T4.1` & `T4.2` Lanjutan)

- [ ] **`TEST-11` — Penyusunan Sampel Uji Jinak (`TC-01`..`TC-05`)** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Lengkapi tabel skenario di `PRD.md` dan siapkan folder sampel uji jinak terpisah.

- [ ] **`TEST-12` — End-to-End Dry Run & Uji Regresi** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Jalankan seluruh skenario `TC-01`..`TC-05` dari awal sampai akhir tanpa error/crash.

---

## 5. Catatan Temuan & Revisi

> Catat setiap bug, ketidaksesuaian kontrak (`CONTRACTS.md`), atau perbaikan UX yang ditemukan selama pengujian di bawah ini.

- [ ] *(Belum ada temuan revisi — isi saat pengujian dijalankan)*
