# TASKS.md — Rencana Eksekusi 4 Minggu (12 Des 2026 – 9 Jan 2027)

**Aturan Kerja:**
- Rujuk [CONTRACTS.md](./CONTRACTS.md) sebagai batas antarmuka antar-track dan [AGENTS.md](./AGENTS.md) untuk aturan kode & keamanan.
- **Track A (Lead Dev):** Fondasi Go, `internal/db`, `internal/scanner`, `internal/quarantine`, `internal/sandbox`, `internal/api` inti, dan integrasi akhir.
- **Track B (Partner / Vibe-Coding):** `web/` (UI 3-State via mock JSON dulu), `manifest.json` lokal + logika DB updater, pengujian alur UI end-to-end, dan dokumentasi (`README.md`).

---

## Minggu 1 (12 – 18 Des 2026): Fondasi, Skema DB & Kerangka UI

### Track A (Lead Dev)
- **`T1.1` — Inisialisasi Modul Go & Struktur Direktori**
  - Buat `go.mod`, struktur folder sesuai [AGENTS.md](./AGENTS.md), dan `cmd/heavn/main.go` minimal (bind `127.0.0.1:8080`, graceful shutdown).
  - **Kriteria Selesai / Verifikasi:** `CGO_ENABLED=0 go build ./cmd/heavn` sukses tanpa error dan menghasilkan satu binary executable.

- **`T1.2` — Implementasi `internal/db` (SQLite Pure-Go & Migrasi)**
  - Integrasikan `modernc.org/sqlite`, aktifkan pragma (`WAL`, `busy_timeout=5000`, `foreign_keys=ON`), dan buat migrasi 4 tabel (`db_metadata`, `signatures`, `quarantine_items`, `scan_history`) serta fungsi CRUD dasar.
  - **Kriteria Selesai / Verifikasi:** `CGO_ENABLED=0 go test ./internal/db/...` lulus (verifikasi tabel terbentuk, pragma aktif, dan insert/query signature berjalan).

- **`T1.3` — Endpoint Dasar & Folder Picker (`internal/api`)**
  - Implementasikan JSON response/error helper standar, `GET /api/v1/status`, dan `GET /api/v1/fs/browse` (default `$HOME`, skip `/proc`, `/sys`, `/dev`, `filepath.Clean`).
  - **Kriteria Selesai / Verifikasi:** `curl` ke `/api/v1/status` dan `/api/v1/fs/browse` mengembalikan JSON `camelCase` sesuai [CONTRACTS.md](./CONTRACTS.md); request ke `/proc` ditolak dengan `400 INVALID_PATH`.

### Track B (Partner)
- **`T1.4` — Kerangka `web/` + `embed.go` & Header Tipis**
  - Buat `web/embed.go` (`go:embed`), `web/index.html`, `web/styles.css`, dan `web/app.js` berisi Header Tipis (nama app, versi DB, jumlah signature, tombol "Update DB", tombol "Karantina").
  - **Kriteria Selesai / Verifikasi:** Binary meng-serve halaman utama di `http://127.0.0.1:8080/` dan header tampil rapi tanpa error di console browser.

- **`T1.5` — UI State 1 (Idle) + Folder Picker dengan Mock JSON**
  - Implementasikan tampilan State 1 (komponen pilih folder interaktif + tombol utama "Cek Virus") dengan mode fallback mock JSON sesuai skema `/api/v1/fs/browse`.
  - **Kriteria Selesai / Verifikasi:** Pengguna dapat menavigasi folder naik/turun secara visual tanpa mengetik path manual.

---

## Minggu 2 (19 – 25 Des 2026): Core Scanner, Heuristics & UI State 2–3

### Track A (Lead Dev)
- **`T2.1` — Core Directory Walker & Worker Pool (`internal/scanner`)**
  - Implementasikan traversal rekursif non-symlink (`WalkDir`), skip `/proc`, `/sys`, `/dev` dan file `> 100 MB`, worker pool konkuren, serta pembatalan instan via `context.Context`.
  - **Kriteria Selesai / Verifikasi:** Unit test memverifikasi direktori terlarang, symlink loop, dan file `> 100 MB` dilewati; `cancel()` menghentikan worker dengan bersih tanpa goroutine leak.

- **`T2.2` — Deteksi Statis Berlapis (SHA-256, Regex, Static Heuristics)**
  - Implementasikan 3 layer deteksi + kalkulator skor deterministik Static Heuristics (5 rule `HEUR_*`, cap `100`, threshold `30`/`70`) sesuai [CONTRACTS.md](./CONTRACTS.md).
  - **Kriteria Selesai / Verifikasi:** Unit test memverifikasi kecocokan hash, regex Go, mismatch magic bytes, Shannon entropy `>= 7.2`, dan konsistensi skor/verdict.

- **`T2.3` — Orkestrasi Scan & SSE Stream (`POST /scan`, `GET /scan/{id}/stream`, `POST /scan/{id}/cancel`)**
  - Hubungkan `scanner` ke `internal/api` dan `scan_history` di SQLite; terapkan batas 1 scan aktif (`409 CONFLICT`) dan event SSE (`progress`, `completed`, `cancelled`, `error`).
  - **Kriteria Selesai / Verifikasi:** Tes integrasi HTTP + SSE menerima event `progress` berurutan lalu `completed`, dan `POST /cancel` memicu event `cancelled`.

### Track B (Partner)
- **`T2.4` — UI State 2 (Scanning) & State 3 (Result) dengan Mock SSE/JSON**
  - Implementasikan State 2 (progress bar real-time, nama file aktif, tombol "Batal") dan State 3 (ringkasan, tabel temuan, tombol "Karantina" & "Uji Sandbox" per item, serta Modal hasil Sandbox).
  - **Kriteria Selesai / Verifikasi:** Transisi State 1 → State 2 → State 3 dan pembukaan Modal Sandbox berjalan mulus di browser menggunakan payload mock dari [CONTRACTS.md](./CONTRACTS.md).

- **`T2.5` — Updater Signature & `manifest.json` Lokal (`internal/db` + Endpoint `POST /api/v1/db/update`)**
  - Buat contoh file `manifest.json` lokal yang valid (mengacu format [CONTRACTS.md](./CONTRACTS.md)) dan implementasikan fetcher + validasi + transaksi upsert ke tabel `signatures` serta pembaruan `db_metadata`.
  - **Kriteria Selesai / Verifikasi:** Unit test memverifikasi `POST /api/v1/db/update` menambah/memperbarui signature dan menaikkan `signatureCount` di `/api/v1/status` tanpa restart server.

---

## Minggu 3 (26 Des 2026 – 1 Jan 2027): Quarantine Vault & Dynamic Sandbox

### Track A (Lead Dev)
- **`T3.1` — Quarantine Vault AES-256-GCM (`internal/quarantine` + Endpoint `/api/v1/quarantine`)**
  - Implementasikan pembuatan master key lokal 32-byte (`0600`), enkripsi/dekripsi AES-256-GCM (format `[12B nonce][ciphertext+tag]`, izin `0600`), pemindahan lintas filesystem, serta handler `GET`, `POST`, `POST /{id}/restore`, `DELETE /{id}`.
  - **Kriteria Selesai / Verifikasi:** Unit & integration test memverifikasi file asli hilang, file vault berizin `0600` dan tidak terbaca plaintext, restore mengembalikan isi & SHA-256 persis sama (tolak `409` jika path tujuan sudah ada), dan delete menghapus file vault + baris DB.

- **`T3.2` — Image Alpine Sandbox (`sandbox/Dockerfile`) & Auto-Detect Runtime (`internal/sandbox`)**
  - Buat `sandbox/Dockerfile` berbasis Alpine Linux dengan paket `strace` (+ interpreter ringan `sh`/`python3` bila dibutuhkan eksekusi skrip), dan fungsi Go auto-detect `podman` → `docker` → `none` + cek kesiapan image `heavn-sandbox:alpine`.
  - **Kriteria Selesai / Verifikasi:** Image `heavn-sandbox:alpine` berhasil di-build, `strace -V` berjalan di dalam container, dan detektor runtime melaporkan status akurat di `/api/v1/status`.

- **`T3.3` — Sandbox Runner Hardened & `strace` Parser (`internal/sandbox` + `POST /api/v1/sandbox/analyze`)**
  - Implementasikan eksekusi container dengan seluruh flag isolasi wajib di [AGENTS.md](./AGENTS.md), `context.WithTimeout` (default `10s`, max `15s`), parser output `strace` untuk 8 rule `SBX_*`, deduplikasi poin per rule, dan endpoint `/api/v1/sandbox/analyze`.
  - **Kriteria Selesai / Verifikasi:** Unit test parser `strace` memverifikasi setiap rule `SBX_*`, cap skor `100`, dan threshold verdict (`25`/`60`); uji integrasi container membuktikan `--network=none` memblokir koneksi namun `strace` tetap menangkap `connect()` menjadi `SBX_NET_CONNECT`.

### Track B (Partner)
- **`T3.4` — Panel/Modal Karantina & Integrasi Tombol Update DB di `web/`**
  - Implementasikan modal/drawer Karantina (daftar file, tombol "Restore", tombol "Hapus Permanen") dan hubungkan tombol "Update DB" di header ke `POST /api/v1/db/update` agar badge versi & jumlah signature langsung ter-refresh.
  - **Kriteria Selesai / Verifikasi:** Klik "Update DB" memperbarui angka header tanpa reload halaman; modal Karantina menampilkan daftar item dan aksi Restore/Hapus berfungsi ke backend.

- **`T3.5` — Sambungkan Seluruh `web/` ke API Backend Asli (Hapus Mock)**
  - Ganti seluruh mock JSON/SSE di `web/app.js` dengan `fetch()` dan `EventSource` ke `/api/v1/*`, lengkap dengan penanganan pesan error standar dari backend.
  - **Kriteria Selesai / Verifikasi:** Tidak ada lagi data dummy di `web/app.js`; seluruh alur State 1 → 2 → 3, Karantina, Update DB, dan Uji Sandbox berjalan end-to-end terhadap server Go asli.

---

## Minggu 4 (2 – 9 Jan 2027): Integrasi Akhir, Uji Coba & Finalisasi Demo

### Track A & Track B (Kolaborasi)
- **`T4.1` — Penyusunan Sampel Uji Jinak & Skenario Demo Final** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Mengisi tabel `TC-01`..`TC-05` di [PRD.md](./PRD.md) sesuai arahan dosen dan menyiapkan berkas sampel jinak di folder demo terpisah (bukan malware asli).
  - **Kriteria Selesai / Verifikasi:** Tabel skenario demo di [PRD.md](./PRD.md) terisi lengkap dan seluruh sampel uji aman terverifikasi menghasilkan deteksi yang diharapkan.

- **`T4.2` — End-to-End Dry Run & Uji Regresi Sistem** `[BLOCKED: Menunggu Hasil Konsul Dosen]`
  - Menjalankan skenario demo lengkap dari build `CGO_ENABLED=0`, Update DB, Scan direktori sampel, Karantina/Restore, hingga Uji Sandbox menggunakan sampel hasil `T4.1`.
  - **Kriteria Selesai / Verifikasi:** Seluruh skenario `TC-01`..`TC-05` lulus 100% di binary rilis tanpa error atau crash.

- **`T4.3` — Smoke Test Cross-Environment & Verifikasi Guardrails** (Track A)
  - Verifikasi binary hasil `CGO_ENABLED=0 go build` berjalan di lingkungan tanpa toolchain C, verifikasi `sandbox` fallback graceful jika `podman`/`docker` dimatikan, dan audit flag keamanan `internal/sandbox` + izin `0600` vault.
  - **Kriteria Selesai / Verifikasi:** `CGO_ENABLED=0 go test ./...` lulus 100%, `ldd ./heavn` menunjukkan `not a dynamic executable` (atau static pure-Go), dan tidak ada eksekusi target di host.

- **`T4.4` — Dokumentasi Pengguna & Panduan Demo (`README.md`)** (Track B)
  - Tulis `README.md` ringkas: prasyarat (`podman`/`docker`, Go), cara build image sandbox & binary, cara menjalankan aplikasi, dan panduan singkat fitur 3-state UI.
  - **Kriteria Selesai / Verifikasi:** Partner/pengguna baru dapat mem-build dan menjalankan aplikasi dari nol hanya dengan mengikuti langkah di `README.md`.
