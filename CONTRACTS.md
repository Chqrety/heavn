# Technical Contracts — HEAVN Local Antivirus

Dokumen ini adalah kontrak antarmuka tunggal (**single source of truth**) untuk skema database SQLite, REST API & SSE, format `manifest.json`, dan aturan skor deterministik. Seluruh paket backend dan frontend wajib mengikuti spesifikasi ini persis seperti tertulis.

---

## 1. Skema Database SQLite (`modernc.org/sqlite`, Non-CGO)

**Pragmas Wajib saat Inisialisasi Koneksi:**
```sql
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;
```

**Format Waktu & ID:**
- Seluruh timestamp disimpan dalam format **ISO-8601 UTC** (`RFC3339`, contoh: `2026-12-12T10:30:00Z`).
- Seluruh `id` menggunakan UUID v4 string (kecuali `signatures.id` yang berasal dari manifest atau string unik).

### 1.1 `db_metadata`
Menyimpan konfigurasi dan status versi database signature.

```sql
CREATE TABLE IF NOT EXISTS db_metadata (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
```
**Key Standar:**
- `db_version` (default awal: `"0.0.0"`)
- `last_updated_at` (default awal: `""`)
- `manifest_url` (URL/path lokal default untuk update DB)

### 1.2 `signatures`
Menyimpan signature hash SHA-256 dan pola regex Go.

```sql
CREATE TABLE IF NOT EXISTS signatures (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    type        TEXT NOT NULL CHECK (type IN ('hash', 'pattern')),
    value       TEXT NOT NULL,
    severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    description TEXT NOT NULL DEFAULT '',
    active      INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
    updated_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_signatures_type_active ON signatures (type, active);
CREATE INDEX IF NOT EXISTS idx_signatures_value ON signatures (value);
```
- Jika `type = 'hash'`: `value` adalah hex lowercase SHA-256 (64 karakter).
- Jika `type = 'pattern'`: `value` adalah ekspresi regex kompatibel RE2 (`regexp.Compile` bawaan Go).

### 1.3 `quarantine_items`
Menyimpan metadata file yang dienkripsi di folder karantina (enkripsi AES-256-GCM; format isi file di vault: `[12-byte random nonce][ciphertext + 16-byte GCM tag]`, izin file `0600`).

```sql
CREATE TABLE IF NOT EXISTS quarantine_items (
    id               TEXT PRIMARY KEY,
    original_path    TEXT NOT NULL,
    original_name    TEXT NOT NULL,
    sha256           TEXT NOT NULL,
    threat_name      TEXT NOT NULL,
    detection_method TEXT NOT NULL CHECK (detection_method IN ('hash', 'pattern', 'heuristic')),
    file_size        INTEGER NOT NULL,
    original_mode    INTEGER NOT NULL,
    vault_filename   TEXT NOT NULL UNIQUE,
    quarantined_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_quarantine_at ON quarantine_items (quarantined_at DESC);
```

### 1.4 `scan_history`
Menyimpan riwayat dan hasil pemindaian.

```sql
CREATE TABLE IF NOT EXISTS scan_history (
    id             TEXT PRIMARY KEY,
    target_path    TEXT NOT NULL,
    status         TEXT NOT NULL CHECK (status IN ('running', 'completed', 'cancelled', 'failed')),
    total_files    INTEGER NOT NULL DEFAULT 0,
    scanned_files  INTEGER NOT NULL DEFAULT 0,
    skipped_files  INTEGER NOT NULL DEFAULT 0,
    infected_count INTEGER NOT NULL DEFAULT 0,
    findings_json  TEXT NOT NULL DEFAULT '[]',
    error_message  TEXT NOT NULL DEFAULT '',
    started_at     TEXT NOT NULL,
    finished_at    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_scan_started_at ON scan_history (started_at DESC);
```

---

## 2. Format Error Standar & Konvensi REST API

- **Base URL:** `/api/v1`
- **Content-Type:** `application/json; charset=utf-8` (kecuali endpoint SSE)
- **Konvensi Penamaan JSON:** Seluruh field request & response menggunakan `camelCase`.

### Format Error Standar (`4xx` / `5xx`)
```json
{
  "error": {
    "code": "INVALID_PATH",
    "message": "Direktori target tidak ditemukan atau tidak dapat dibaca.",
    "details": {
      "path": "/path/tidak/ada"
    }
  }
}
```
**Kode Error Standar:**
- `INVALID_REQUEST` (`400`) — Payload JSON tidak valid atau parameter kurang.
- `INVALID_PATH` (`400` / `404`) — Path tidak ada, bukan direktori/file sesuai konteks, atau berada di area virtual terlarang (`/proc`, `/sys`, `/dev`).
- `NOT_FOUND` (`404`) — `scanId` atau `quarantineId` tidak ditemukan.
- `CONFLICT` (`409`) — Scan lain masih berjalan, atau file tujuan sudah ada saat restore.
- `RUNTIME_UNAVAILABLE` (`503`) — `podman`/`docker` tidak ditemukan atau image sandbox belum tersedia.
- `UPDATE_FAILED` (`502` / `422`) — Gagal mengunduh atau memvalidasi `manifest.json`.
- `INTERNAL_ERROR` (`500`) — Kesalahan internal server/filesystem/database.

---

## 3. Spesifikasi Endpoint REST API & SSE

### 3.1 `GET /api/v1/status`
Status kesehatan server, metadata DB signature, dan ketersediaan runtime sandbox.

**Response `200 OK`:**
```json
{
  "appName": "HEAVN",
  "dbVersion": "2026.12.12-1",
  "signatureCount": 148,
  "lastUpdatedAt": "2026-12-12T04:00:00Z",
  "sandbox": {
    "available": true,
    "runtime": "podman",
    "image": "heavn-sandbox:alpine",
    "imageReady": true
  },
  "activeScanId": null
}
```
*(Nilai `sandbox.runtime`: `"podman"` | `"docker"` | `"none"`.)*

---

### 3.2 `GET /api/v1/fs/browse?path={encodedPath}`
Folder picker endpoint untuk State 1 (Idle). Jika query `path` kosong, default ke direktori `$HOME` pengguna. Hanya mengembalikan subdirektori yang dapat dibaca (melewati `/proc`, `/sys`, `/dev`).

**Response `200 OK`:**
```json
{
  "currentPath": "/home/alpi",
  "parentPath": "/home",
  "entries": [
    {
      "name": "Downloads",
      "path": "/home/alpi/Downloads",
      "isDir": true
    },
    {
      "name": "Projects",
      "path": "/home/alpi/Projects",
      "isDir": true
    }
  ]
}
```

---

### 3.3 `POST /api/v1/scan`
Memulai pemindaian direktori secara asinkron. Hanya 1 pemindaian aktif yang diizinkan pada satu waktu (kembalikan `409 CONFLICT` jika masih ada scan berstatus `running`).

**Request Body:**
```json
{
  "targetPath": "/home/alpi/Downloads"
}
```

**Response `202 Accepted`:**
```json
{
  "scanId": "c2f8a1e4-6d3b-4c7a-9b12-112233445566",
  "status": "running",
  "targetPath": "/home/alpi/Downloads",
  "startedAt": "2026-12-12T05:40:00Z"
}
```

---

### 3.4 `GET /api/v1/scan/{id}/stream` (SSE)
Mengalirkan progres scan real-time dengan `Content-Type: text/event-stream`.

**Event `progress`:**
```text
event: progress
data: {"scanId":"c2f8a1e4-6d3b-4c7a-9b12-112233445566","totalFiles":250,"scannedFiles":120,"skippedFiles":2,"infectedCount":1,"percent":48,"currentFile":"/home/alpi/Downloads/sample.sh","elapsedMs":920}
```

**Event `completed`:** (Dikirim tepat sekali saat scan selesai; membawa daftar temuan lengkap untuk State 3)
```text
event: completed
data: {"scanId":"c2f8a1e4-6d3b-4c7a-9b12-112233445566","status":"completed","targetPath":"/home/alpi/Downloads","totalFiles":250,"scannedFiles":248,"skippedFiles":2,"infectedCount":1,"elapsedMs":1840,"startedAt":"2026-12-12T05:40:00Z","finishedAt":"2026-12-12T05:40:02Z","findings":[{"filePath":"/home/alpi/Downloads/dropper.sh","fileName":"dropper.sh","fileSize":1024,"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","threatName":"Heuristic.SuspiciousScript","detectionMethod":"heuristic","severity":"high","score":60,"verdict":"SUSPICIOUS","reasons":["Pola skrip berisiko: curl/wget pipe ke shell","Akses jalur persistensi sistem"]}]}
```

**Event `cancelled`:**
```text
event: cancelled
data: {"scanId":"c2f8a1e4-6d3b-4c7a-9b12-112233445566","status":"cancelled","scannedFiles":120,"skippedFiles":2,"infectedCount":1,"elapsedMs":950}
```

**Event `error`:**
```text
event: error
data: {"scanId":"c2f8a1e4-6d3b-4c7a-9b12-112233445566","code":"INTERNAL_ERROR","message":"Gagal membaca direktori target."}
```

---

### 3.5 `POST /api/v1/scan/{id}/cancel`
Membatalkan pemindaian yang sedang berjalan melalui `context.CancelFunc`.

**Response `200 OK`:**
```json
{
  "scanId": "c2f8a1e4-6d3b-4c7a-9b12-112233445566",
  "status": "cancelled"
}
```

---

### 3.6 `POST /api/v1/db/update` & Format `manifest.json`
Menarik `manifest.json` dari URL lokal (opsional override di body, jika kosong pakai default yang terkonfigurasi) dan melakukan upsert ke tabel `signatures` dalam satu transaksi.

**Request Body (opsional):**
```json
{
  "manifestUrl": "http://127.0.0.1:9090/manifest.json"
}
```

**Response `200 OK`:**
```json
{
  "previousVersion": "2026.12.10-1",
  "currentVersion": "2026.12.12-1",
  "addedOrUpdated": 25,
  "totalSignatures": 173,
  "updatedAt": "2026-12-12T05:45:00Z"
}
```

**Format `manifest.json`:**
```json
{
  "version": "2026.12.12-1",
  "publishedAt": "2026-12-12T04:00:00Z",
  "signatures": [
    {
      "id": "SIG-HASH-0001",
      "name": "Test.Linux.EICARLike",
      "type": "hash",
      "value": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
      "severity": "critical",
      "description": "Contoh hash signature statis",
      "active": true
    },
    {
      "id": "SIG-PAT-0001",
      "name": "Script.Linux.ReverseShellBash",
      "type": "pattern",
      "value": "/dev/tcp/[0-9]{1,3}(\\.[0-9]{1,3}){3}/[0-9]{1,5}",
      "severity": "high",
      "description": "Pola koneksi bash /dev/tcp",
      "active": true
    }
  ]
}
```

---

### 3.7 Endpoint Quarantine (`/api/v1/quarantine`)

#### `GET /api/v1/quarantine`
**Response `200 OK`:**
```json
{
  "items": [
    {
      "id": "9a1b2c3d-4e5f-6789-abcd-ef0123456789",
      "originalPath": "/home/alpi/Downloads/dropper.sh",
      "originalName": "dropper.sh",
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "threatName": "Heuristic.SuspiciousScript",
      "detectionMethod": "heuristic",
      "fileSize": 1024,
      "quarantinedAt": "2026-12-12T05:42:10Z"
    }
  ]
}
```

#### `POST /api/v1/quarantine`
Memindahkan file ke brankas terenkripsi AES-256-GCM (`0600`) dan menghapus file asli.

**Request Body:**
```json
{
  "filePath": "/home/alpi/Downloads/dropper.sh",
  "threatName": "Heuristic.SuspiciousScript",
  "detectionMethod": "heuristic"
}
```

**Response `201 Created`:**
```json
{
  "id": "9a1b2c3d-4e5f-6789-abcd-ef0123456789",
  "originalPath": "/home/alpi/Downloads/dropper.sh",
  "originalName": "dropper.sh",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "threatName": "Heuristic.SuspiciousScript",
  "detectionMethod": "heuristic",
  "fileSize": 1024,
  "quarantinedAt": "2026-12-12T05:42:10Z"
}
```

#### `POST /api/v1/quarantine/{id}/restore`
Mendekripsi file kembali ke `originalPath` dengan permission aslinya (`original_mode`). Mengembalikan `409 CONFLICT` jika file di `originalPath` sudah ada.

**Response `200 OK`:**
```json
{
  "id": "9a1b2c3d-4e5f-6789-abcd-ef0123456789",
  "restoredPath": "/home/alpi/Downloads/dropper.sh"
}
```

#### `DELETE /api/v1/quarantine/{id}`
Menghapus permanen file terenkripsi dari vault dan menghapus baris di `quarantine_items`.

**Response `200 OK`:**
```json
{
  "id": "9a1b2c3d-4e5f-6789-abcd-ef0123456789",
  "deleted": true
}
```

---

### 3.8 `POST /api/v1/sandbox/analyze`
Menjalankan file target di container Alpine Linux terisolasi + `strace`, lalu mengembalikan skor risiko dan perilaku manusiawi.

**Request Body:**
```json
{
  "filePath": "/home/alpi/Downloads/dropper.sh",
  "timeoutSec": 10
}
```
*(Nilai `timeoutSec` opsional: default `10`, diklem di rentang `1..15` detik.)*

**Response `200 OK`:**
```json
{
  "filePath": "/home/alpi/Downloads/dropper.sh",
  "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  "runtime": "podman",
  "durationMs": 1420,
  "timedOut": false,
  "exitCode": 0,
  "riskScore": 65,
  "verdict": "MALICIOUS",
  "behaviors": [
    {
      "ruleId": "SBX_NET_CONNECT",
      "category": "network",
      "severity": "high",
      "points": 35,
      "syscall": "connect",
      "description": "Mencoba membuka koneksi jaringan keluar (AF_INET/AF_INET6)."
    },
    {
      "ruleId": "SBX_SYSTEM_WRITE_ATTEMPT",
      "category": "filesystem",
      "severity": "high",
      "points": 30,
      "syscall": "openat",
      "description": "Mencoba menulis atau memodifikasi file di luar /tmp."
    }
  ],
  "rawSyscallCount": 184
}
```

---

## 4. Tabel Aturan Skor Deterministik

### 4.1 Static Heuristics (`internal/scanner`)
Skor bersifat aditif dan dibatasi maksimal **`100`** (`min(100, total)`). Setiap rule hanya dihitung maksimal **1 kali per file**.

| Rule ID | Kondisi Deteksi | Poin |
| :--- | :--- | :---: |
| `HEUR_MAGIC_MISMATCH` | Ekstensi file non-biner/teks/dokumen (`.txt`, `.log`, `.md`, `.jpg`, `.png`, `.pdf`, `.doc`) memiliki magic bytes ELF (`\x7fELF`) atau shebang (`#!`). | `+45` |
| `HEUR_HIGH_ENTROPY` | Shannon entropy `>= 7.2` (dari max `8.0`) pada file berukuran `>= 512 bytes` yang bukan format terkompresi/media wajar (`.zip`, `.gz`, `.tar`, `.xz`, `.7z`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.pdf`, `.woff2`). | `+30` |
| `HEUR_RISKY_SCRIPT_EXEC` | File teks/skrip mengandung pola eksekusi berisiko (`eval(base64`, `curl ... \| sh`, `wget ... \| bash`, `python -c`, `nc -e`, `/dev/tcp/`). | `+30` |
| `HEUR_PERSISTENCE_PATH` | File mereferensikan lokasi persistensi Linux (`/etc/cron`, `/etc/systemd/system`, `.bashrc`, `.profile`, `/etc/ld.so.preload`). | `+25` |
| `HEUR_HIDDEN_EXEC` | File tersembunyi (nama diawali `.`) yang memiliki bit permission executable (`mode & 0111 != 0`) atau header ELF/shebang. | `+15` |

**Threshold Verdict Static Heuristics:**
- `0 – 29`: `SAFE` (tidak masuk daftar temuan)
- `30 – 69`: `SUSPICIOUS` (dilaporkan sebagai temuan `heuristic`, `severity: "medium"` / `"high"`)
- `70 – 100`: `MALICIOUS` (dilaporkan sebagai temuan `heuristic`, `severity: "critical"`)

---

### 4.2 Dynamic Sandbox — Parser `strace` (`internal/sandbox`)
Container dijalankan dengan `strace -f -e trace=process,network,file,desc` terhadap target file (read-only mount di `/sample/target`). Skor bersifat aditif, setiap rule dihitung maksimal **1 kali per analisis** (mencegah inflasi skor akibat loop), dibatasi maksimal **`100`**.

| Rule ID | Kategori | Kondisi Syscall `strace` | Poin | Severity | Deskripsi Manusiawi (Output UI) |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `SBX_NET_CONNECT` | `network` | `connect(` dengan argumen `AF_INET` atau `AF_INET6` | `+35` | `high` | Mencoba membuka koneksi jaringan keluar (AF_INET/AF_INET6). |
| `SBX_SYSTEM_WRITE_ATTEMPT` | `filesystem` | `openat(` / `open(` dengan flag `O_WRONLY` / `O_RDWR` / `O_CREAT` pada path selain `/tmp/` dan `/dev/null` | `+30` | `high` | Mencoba menulis atau memodifikasi file di luar `/tmp`. |
| `SBX_EXEC_SHELL` | `process` | `execve(` / `execveat(` memanggil shell atau tool transfer (`/bin/sh`, `/bin/bash`, `ash`, `curl`, `wget`, `nc`) setelah proses awal | `+25` | `high` | Menjalankan shell atau utilitas jaringan sebagai proses anak. |
| `SBX_SENSITIVE_READ` | `filesystem` | `openat(` membaca path sensitif (`/etc/shadow`, `/etc/passwd`, `.ssh/`, `/proc/self/mem`) | `+25` | `high` | Mencoba membaca berkas kredensial atau memori sensitif sistem. |
| `SBX_ANTI_DEBUG_OR_PTRACE` | `evasion` | `ptrace(` dipanggil oleh proses target | `+25` | `high` | Melakukan panggilan `ptrace` (indikasi anti-debug atau injeksi proses). |
| `SBX_CHMOD_EXEC` | `filesystem` | `chmod(` / `fchmod(` / `fchmodat(` mengubah permission menyertakan bit executable | `+20` | `medium` | Mencoba mengubah izin file menjadi executable (`+x`). |
| `SBX_TIMEOUT_KILL` | `execution` | Proses melampaui batas `timeoutSec` dan dihentikan paksa | `+20` | `medium` | Eksekusi melewati batas waktu dan dihentikan paksa (indikasi hang/loop). |
| `SBX_PROCESS_FORK` | `process` | `clone(` / `fork(` / `vfork(` membentuk proses anak baru | `+15` | `medium` | Membuat proses anak (child process) di dalam sandbox. |

**Threshold Verdict Dynamic Sandbox:**
- `0 – 24`: `SAFE`
- `25 – 59`: `SUSPICIOUS`
- `60 – 100`: `MALICIOUS`
