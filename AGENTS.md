# AGENTS.md — Panduan Kerja & Guardrails Coding Agent

Dokumen ini mengikat seluruh developer dan coding agent yang bekerja di repository **HEAVN**. Sebelum menulis atau mengubah kode, baca [PRD.md](./PRD.md) dan [CONTRACTS.md](./CONTRACTS.md).

---

## 1. Struktur Direktori Repository

Gunakan struktur paket berikut secara konsisten agar pengembangan paralel Track A dan Track B bebas konflik:

```text
heavn/
├── cmd/
│   └── heavn/
│       └── main.py              # Entrypoint: inisialisasi DB, auto-detect runtime, HTTP server
├── internal/
│   ├── db/                      # SQLite (sqlite3 stdlib Python), migrasi, CRUD, updater manifest.json
│   ├── scanner/                 # Traversal rekursif, worker pool, deteksi hash/pattern/heuristics, SSE events
│   ├── quarantine/              # Master key 0600, enkripsi/dekripsi AES-256-GCM, restore, delete
│   ├── sandbox/                 # Auto-detect podman/docker, runner container, parser strace & scorer
│   └── api/                     # HTTP router (/api/v1/*), handler REST + SSE, folder picker (/fs/browse)
├── sandbox/
│   └── Dockerfile               # Image Alpine Linux minimal + strace (tag: heavn-sandbox:alpine)
├── web/
│   ├── index.html               # Minimalist 3-State UI + Header + Modal Karantina & Sandbox
│   ├── styles.css
│   └── app.js                   # Vanilla JS tanpa build step / bundler
├── docs/
│   ├── draft/                   # Task aktif / rencana yang sedang dikerjakan (NN-<slug>.md)
│   └── done/                    # Arsip task yang sudah selesai (NN-<slug>.md)
├── PRD.md
├── CONTRACTS.md
└── AGENTS.md
```

**Aturan Ketergantungan Antar-Paket:**
- `internal/scanner`, `internal/quarantine`, `internal/sandbox`, dan `internal/db` **tidak boleh** saling mengimpor satu sama lain jika bisa diorkestrasi di `internal/api` atau lewat interface kecil.
- `web/` hanya berkomunikasi dengan backend melalui endpoint yang tertulis di [CONTRACTS.md](./CONTRACTS.md).

---

## 2. Aturan Kontrak Ketat (`CONTRACTS.md` First)

1. **Dilarang keras** mengubah nama endpoint, format error, field JSON (`camelCase`), nilai enum/verdict, skema tabel SQLite, atau tabel poin skor di kode tanpa memperbarui [CONTRACTS.md](./CONTRACTS.md) terlebih dahulu dan disepakati kedua track.
2. **Dilarang** menambah library deteksi eksternal (mis. C-bindings YARA/libclamav). Pattern matching wajib memakai modul `re` bawaan Python.
3. **Frontend Mock Policy:** Selama backend belum siap, `web/` diizinkan memakai fixture JSON lokal **yang strukturnya 100% identik** dengan payload di [CONTRACTS.md](./CONTRACTS.md), lalu switch ke endpoint asli tanpa mengubah struktur data UI.

---

## 3. Aturan Tech Stack & Perintah Standar

- **Bahasa & Runtime:** Python >= 3.11 (dikelola via `pyproject.toml`).
- **Database:** `sqlite3` bawaan Python dengan pragma wajib `WAL`, `busy_timeout=5000`, `foreign_keys=ON`.
- **Container Runtime:** Auto-detect saat startup: cek binary `podman` di `$PATH`, fallback ke `docker`; jika keduanya tidak ada, set `sandbox.available = false` secara graceful.

### Perintah Standar Setup, Run, dan Test
```bash
# 1. Build image sandbox Alpine + strace (pilih sesuai runtime host)
podman build -t heavn-sandbox:alpine ./sandbox
# atau:
docker build -t heavn-sandbox:alpine ./sandbox

# 2. Install package lokal (opsional, editable)
pip install -e .

# 3. Jalankan aplikasi lokal (bind localhost)
python -m cmd.heavn.main
# atau jika terinstall via pyproject.toml:
heavn

# 4. Jalankan seluruh unit & integration test
pytest
```

---

## 4. Security Guardrails Wajib

1. **DILARANG EKSEKUSI SAMPEL DI HOST:**
   - Kode Python (baik di `scanner`, `quarantine`, `api`, maupun file `test_*.py`) **dilarang keras** memanggil `subprocess` / `os.system` untuk menjalankan file target/sampel uji secara langsung di OS host.
   - Eksekusi file target hanya boleh terjadi di dalam container sandbox yang terisolasi.
2. **FLAG ISOLASI WAJIB DI SANDBOX (`internal/sandbox`):**
   Setiap pemanggilan `podman run` / `docker run` wajib menyertakan seluruh flag berikut tanpa kecuali:
   - `--rm`
   - `--network=none`
   - `--read-only`
   - `--tmpfs /tmp:rw,noexec,nosuid,size=32m`
   - `--cap-drop=ALL`
   - `--security-opt=no-new-privileges`
   - `--memory=128m`
   - `--cpus=0.5`
   - `--pids-limit=64`
   - Mount sampel target secara read-only (`-v <hostFile>:/sample/target:ro`) dan wajib dibungkus timeout (default `10s`, maksimal `15s`) dengan kill paksa saat timeout.
3. **KEAMANAN FILE KARANTINA & PATH TRAVERSAL:**
   - File terkarantina di vault dan file master key AES-256-GCM wajib dibuat dengan izin `0600`.
   - Endpoint `/fs/browse`, `/scan`, `/quarantine`, dan `/sandbox/analyze` wajib membersihkan path (`os.path.normpath` / `Path.resolve`) serta menolak `/proc`, `/sys`, dan `/dev`.
4. **DILARANG MOCK/HARDCODE DIAM-DIAM PADA LOGIKA PRODUKSI:**
   - Dilarang me-return hasil sukses palsu, skor hardcode, atau signature dummy di kode produksi (`internal/*`, `cmd/*`) hanya agar unit test atau demo terlihat lulus.
   - Unit test boleh mem-mock runner eksternal (`subprocess` container) hanya untuk mengetes logika parsing `strace` di `test_*.py`, bukan di jalur kode produksi.

---

## 5. Aturan Git Commit & Push

Setiap kali diminta melakukan commit dan push, wajib mengikuti urutan berikut:
1. **Inspeksi Perubahan:** Jalankan `git status` dan `git diff` terlebih dahulu untuk memeriksa seluruh perubahan.
2. **Atomic Commits:** Dilarang langsung menjalankan `git add .`. Kelompokkan perubahan berdasarkan konteks/fitur menggunakan `git add <file>` secara terpisah.
3. **Filter File Sensitif:** Pastikan `.env`, credentials, kunci privat, maupun file sementara tidak ikut ter-stage.
4. **Format Conventional Commits:** Gunakan `<type>(<scope>): <deskripsi singkat>` (mis. `feat(api): tambah endpoint status`, `fix(db): perbaiki pragma WAL`).
5. **Gaya Pesan Commit:** Judul to the point (maksimal 50–72 karakter), kalimat aktif/imperatif, tanpa basa-basi.
6. **Push & Laporan:** Setelah seluruh perubahan ter-commit rapi, jalankan `git push` ke branch aktif dan laporkan ringkasan commit yang dibuat.

---

## 6. Aturan Dokumentasi Task (`docs/`)

1. **Struktur Folder:** Seluruh dokumen task disimpan di `docs/draft/` (rencana/task aktif) dan `docs/done/` (task yang sudah selesai).
2. **Penamaan & Penomoran:** Gunakan format dua digit urut diikuti slug deskriptif (`NN-<slug>.md`, mis. `01-init-project.md`, `02-testing-and-revision.md`).
3. **Checklist Wajib:** Setiap item task di dalam dokumen wajib menggunakan format checklist Markdown (`- [ ]` / `- [x]`) untuk memantau progres.
4. **Arsip Otomatis:** Saat seluruh item pada sebuah file di `docs/draft/` selesai, pindahkan file tersebut ke `docs/done/` menggunakan `git mv`.
