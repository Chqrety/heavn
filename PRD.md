# Product Requirements Document (PRD) — HEAVN Local Antivirus

**Status:** Final Draft (Single Source of Truth)  
**Target Release:** 9 Januari 2027 (4 Minggu)  
**Tim:** 2 Orang (1 Dev Utama + 1 Partner dengan alur kerja coding agent)  
**Platform Target:** Linux Host (x86_64 / arm64) dengan runtime container `podman` atau `docker`

---

## 1. Ringkasan Produk

**HEAVN** adalah aplikasi Antivirus Lokal berbasis Linux berbentuk **single binary Go** dengan Local Web UI minimalis yang di-embed langsung ke dalam binary (`go:embed`). Aplikasi ini menggabungkan deteksi statis berlapis (hash, pattern matching, dan static heuristics), brankas karantina terenkripsi AES-256-GCM, updater database signature tanpa restart, serta **Dynamic Sandbox** berbasis container Alpine Linux + `strace` untuk menganalisis perilaku syscall file mencurigakan secara terisolasi.

### Tujuan Desain Utama
1. **Zero-Dependency Runtime & Build:** Pure-Go SQLite (`modernc.org/sqlite`, tanpa CGO) dan UI ter-embed agar kompilasi dan eksekusi portabel lintas distro Linux.
2. **Modular untuk Kerja Paralel (4 Minggu):** Pembagian modul jelas dengan batas kontrak tegas di [CONTRACTS.md](./CONTRACTS.md) sehingga dua anggota tim dapat bekerja paralel tanpa konflik dan mudah di-take over.
3. **Minimalist & Aman:** Antarmuka Web lokal 3-state yang langsung pakai (dengan folder picker bawaan) dan isolasi ketat untuk eksekusi dinamis.

---

## 2. Ruang Lingkup Fitur

### F1 — Core Scanner
- Memindai direktori target secara rekursif menggunakan Go worker pool konkuren.
- **Aturan Skip Wajib:**
  - Melewati direktori virtual sistem: `/proc`, `/sys`, `/dev` (baik sebagai root maupun subpath).
  - Melewati file dengan ukuran `> 100 MB` (`104.857.600` bytes).
  - Tidak mengikuti symlink direktori (`os.Lstat` / `WalkDir` non-follow) untuk mencegah infinite loop.
- Mengalirkan progres real-time melalui **Server-Sent Events (SSE)** dan mendukung pembatalan instan via `context.Context`.

### F2 — Deteksi Statis Berlapis
Setiap file yang lolos filter F1 dievaluasi berurutan melalui 3 lapisan (berhenti pada kecocokan pasti pertama untuk hash/pattern, atau lanjut evaluasi heuristik jika belum cocok):
1. **Layer 1 — Hash Lookup (SHA-256):** Hitung SHA-256 file dan cocokkan terhadap tabel `signatures` (`type = 'hash'`) di SQLite.
2. **Layer 2 — Pattern / Regex Matching:** Evaluasi isi file menggunakan `regexp` / `bytes` bawaan Go (tanpa library C eksternal seperti YARA C-bindings) terhadap aturan `signatures` (`type = 'pattern'`).
3. **Layer 3 — Static Heuristics:** Skor deterministik `0–100` (detail aturan di [CONTRACTS.md](./CONTRACTS.md)) berdasarkan:
   - Mismatch magic bytes vs ekstensi file.
   - Shannon entropy tinggi pada tipe file non-terkompresi.
   - Pola skrip berisiko (obfuscation, download-and-execute, jalur persistensi).
   - File tersembunyi yang bersifat executable.

### F3 — Signature DB Updater
- Header aplikasi selalu menampilkan **versi database** dan **jumlah signature aktif**.
- Tombol **"Update DB"** memicu penarikan `manifest.json` dari URL/endpoint lokal yang dikonfigurasi.
- Melakukan validasi skema dan **upsert** ke tabel `signatures` serta memperbarui `db_metadata` dalam satu transaksi SQLite tanpa me-restart aplikasi.

### F4 — Quarantine Vault
- Memindahkan file terdeteksi ke direktori karantina lokal aplikasi dengan enkripsi **AES-256-GCM** (menggunakan master key 32-byte lokal berizin `0600` yang di-generate otomatis saat inisialisasi pertama).
- File hasil enkripsi di vault memiliki izin file **`0600`**.
- Menghapus file asli setelah enkripsi berhasil diverifikasi (mendukung pemindahan lintas partisi/filesystem).
- Mendukung aksi dari UI:
  - **Restore:** Dekripsi kembali ke lokasi asal dan hapus entri vault.
  - **Hapus Permanen:** Hapus blob terenkripsi dari disk dan hapus catatan dari `quarantine_items`.

### F5 — Dynamic Sandbox (Poin Plus)
- Auto-detect container runtime saat startup: memprioritaskan `podman`, fallback ke `docker` (jika tidak tersedia, status API melaporkan fitur sandbox nonaktif secara graceful tanpa mematikan fitur statis).
- Tombol **"Uji Sandbox"** pada hasil deteksi menjalankan file target di dalam container **Alpine Linux** menggunakan `strace` dengan flag isolasi wajib:
  - `--rm` (container langsung dihapus setelah selesai)
  - `--network=none` (tanpa akses jaringan)
  - `--read-only` (root filesystem read-only)
  - `--tmpfs /tmp:rw,noexec,nosuid,size=32m` (area tulis sementara terbatas di RAM, non-executable)
  - `--cap-drop=ALL` & `--security-opt=no-new-privileges`
  - Resource limits: `--memory=128m`, `--cpus=0.5`, `--pids-limit=64`
  - **Timeout ketat:** default `10 detik` (maksimal `15 detik`), otomatis kill jika melewati batas.
- Output `strace` diparsing secara deterministik menjadi:
  - **Risk Score (`0–100`)**
  - **Verdict:** `SAFE` / `SUSPICIOUS` / `MALICIOUS`
  - **Daftar Perilaku Manusiawi:** Penjelasan ringkas berbahasa Indonesia dari syscall yang tertangkap (mis. mencoba koneksi jaringan, membaca `/etc/shadow`, mencoba menulis ke direktori sistem).

---

## 3. Antarmuka Pengguna (Local Web UI Minimalis — 3 State)

Seluruh aset frontend (`HTML`, `CSS`, `JS` vanilla tanpa build step rumit) di-embed ke dalam binary Go via `go:embed`.

### Komponen Persisten: Header Tipis
- Nama aplikasi, status versi DB + total signature, tombol **"Update DB"**, dan tombol **"Karantina"** (membuka panel/modal daftar file terkarantina untuk Restore / Hapus Permanen).

### State 1 — Idle (Siap Memindai)
- Komponen **Folder Picker** terintegrasi (`/api/v1/fs/browse`) agar pengguna dapat memilih direktori secara visual tanpa mengetik path manual.
- 1 tombol aksi utama: **"Cek Virus"**.

### State 2 — Scanning (Proses Berjalan)
- Progress bar real-time berbasis SSE.
- Tampilan path/nama file yang sedang dipindai + counter ringkas (file dipindai, dilewati, ancaman ditemukan).
- Tombol **"Batal"** untuk menghentikan scan saat itu juga.

### State 3 — Result (Hasil Pemindaian)
- Ringkasan hasil: status scan, durasi, total file dipindai/dilewati, jumlah ancaman ditemukan, serta tombol kembali ke scan baru.
- Daftar file terinfeksi/mencurigakan dengan kolom:
  - **Nama Ancaman**
  - **Metode Deteksi** (`hash` / `pattern` / `heuristic`)
  - **Path File**
  - Aksi per item: tombol **"Karantina"** dan tombol **"Uji Sandbox"**.
- **Modal Hasil Sandbox:** Menampilkan Risk Score (`0–100`), badge Verdict (`SAFE`/`SUSPICIOUS`/`MALICIOUS`), durasi eksekusi, dan daftar perilaku manusiawi hasil parsing `strace`.

---

## 4. Non-Goals (Batasan Eksplisit)

Hal-hal berikut **TIDAK** masuk dalam cakupan proyek ini:
1. **Tanpa Kernel Module / `fanotify`:** Tidak ada real-time on-access background daemon di level kernel. Pemindaian bersifat on-demand.
2. **Tanpa Login / Multi-User Auth:** Aplikasi berjalan secara lokal (`127.0.0.1`) untuk satu pengguna host tanpa sistem akun, RBAC, atau sesi login.
3. **Tanpa VM Hypervisor Penuh:** Isolasi dinamis menggunakan Linux container (Alpine + `strace`), bukan QEMU/KVM atau virtual machine penuh.
4. **Tanpa Eksekusi Malware Asli di Host:** File sampel tidak pernah dijalankan langsung di OS host; pengujian demo hanya menggunakan sampel aman/jinak yang dirancang meniru indikator statis/dinamis.
5. **Tanpa Cloud Telemetry / GUI Desktop Native:** Tidak mengirim sampel ke server eksternal dan tidak memakai framework desktop berat (Electron/GTK/Qt).

---

## 5. Arsitektur Modular & Pembagian Kerja Paralel

Struktur paket Go dirancang agar minim dependensi silang dan mengacu pada [CONTRACTS.md](./CONTRACTS.md):

| Paket | Tanggung Jawab | Fokus Pengerjaan |
| :--- | :--- | :--- |
| `internal/store` | Koneksi `modernc.org/sqlite`, migrasi skema, CRUD metadata/signatures/quarantine/history | Dev Utama |
| `internal/scanner` | Traversal direktori, worker pool, deteksi hash/pattern/heuristics, manajemen cancel | Dev Utama |
| `internal/quarantine` | Manajemen key lokal, enkripsi/dekripsi AES-256-GCM (`0600`), restore & delete | Dev Utama |
| `internal/updater` | Fetch `manifest.json`, validasi, transaksi upsert signature | Partner (via agent) |
| `internal/sandbox` | Deteksi `podman`/`docker`, eksekusi container hardened + `strace`, parser & scorer | Partner / Dev Utama |
| `internal/api` & `web/` | HTTP router, endpoint REST + SSE, folder browser, dan Web UI 3-state (`go:embed`) | Partner (via agent) |

---

## 6. Skenario Demo & Sampel Uji Kasus

> `[TBD — Menunggu Konsultasi Dosen]`

Bagian ini sengaja dikosongkan sementara untuk diisi setelah konsultasi skenario demo dan jenis sampel aman bersama dosen pembimbing.

| ID | Kategori Uji | Target Fitur | Sampel / Kondisi | Ekspektasi Hasil |
| :--- | :--- | :--- | :--- | :--- |
| `TC-01` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |
| `TC-02` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |
| `TC-03` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |
| `TC-04` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |
| `TC-05` | `[TBD]` | `[TBD]` | `[TBD]` | `[TBD]` |

---

## 7. Kriteria Penerimaan Ringkas (Definition of Done)

- Binary kompilasi bersih di Linux dengan `CGO_ENABLED=0 go build`.
- Seluruh alur UI 3-state berjalan tanpa mengetik path manual.
- File uji terdeteksi dapat dikarantina (`0600`, terenkripsi), di-restore, dan dihapus permanen.
- Update DB via `manifest.json` memperbarui hitungan signature di header tanpa restart.
- Uji Sandbox berjalan di `podman` atau `docker` dengan seluruh flag isolasi aktif dan menghasilkan Risk Score, Verdict, serta perilaku manusiawi yang sesuai aturan [CONTRACTS.md](./CONTRACTS.md).
