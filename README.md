# HEAVN — Local Antivirus & Dynamic Sandbox

Aplikasi antivirus lokal berbasis Python (stdlib + `cryptography`) dengan antarmuka web 3-state, pemindai statis berlapis (SHA-256, regex `re`, Static Heuristics), brankas karantina terenkripsi AES-256-GCM (`0600`), dan sandbox dinamis terisolasi berbasis container Alpine + `strace`.

## Prasyarat

- **Python >= 3.11** (dengan paket `cryptography >= 41.0`)
- **Container Runtime** (opsional untuk fitur Dynamic Sandbox): `podman` (prioritas utama) atau `docker`

Jika `podman`/`docker` tidak tersedia, aplikasi tetap berjalan normal dengan `sandbox.available = false`.

## Instalasi & Setup

1. **Build image sandbox Alpine + `strace`** (pilih sesuai runtime host):
   ```bash
   podman build -t heavn-sandbox:alpine ./sandbox
   # atau:
   docker build -t heavn-sandbox:alpine ./sandbox
   ```
   Verifikasi `strace` di dalam image:
   ```bash
   podman run --rm heavn-sandbox:alpine strace -V
   ```

2. **Install paket secara lokal (opsional):**
   ```bash
   pip install -e .
   ```

## Menjalankan Aplikasi

```bash
python3 -m cmd.heavn.main
```
Opsi CLI yang tersedia:
- `-addr 127.0.0.1:8080` — Alamat bind HTTP server (default `127.0.0.1:8080`)
- `-data-dir <path>` — Direktori untuk `heavn.db` dan brankas karantina `vault/` (default `~/.local/share/heavn`)

Buka **`http://127.0.0.1:8080/`** di browser.

## Panduan Singkat 3-State UI

1. **Header Tipis:** Menampilkan versi database signature dan jumlah rule aktif.
   - **Update DB:** Menarik `manifest.json` lokal dan memperbarui signature secara atomik.
   - **Karantina:** Membuka daftar file terenkripsi di brankas untuk **Restore** atau **Hapus Permanen**.
2. **State 1 (Idle):** Pilih direktori target menggunakan Folder Picker visual (klik folder untuk masuk, **Naik** untuk ke parent), lalu klik **Cek Virus**.
3. **State 2 (Scanning):** Menampilkan progres real-time (SSE), file yang sedang dipindai, dan tombol **Batal**.
4. **State 3 (Result):** Menampilkan ringkasan hasil dan tabel temuan dengan aksi **Karantina** (enkripsi AES-256-GCM ke vault) dan **Uji Sandbox** (eksekusi terisolasi + skor perilaku `strace`).

## Menjalankan Pengujian

```bash
python3 -m unittest discover -s internal -p "test_*.py" -v
```
