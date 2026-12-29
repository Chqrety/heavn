from __future__ import annotations

import json
import mimetypes
import os
import re
import threading
import urllib.request
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Protocol, final
from urllib.parse import parse_qs, urlparse

from internal.quarantine.vault import Vault
from internal.sandbox.sandbox import AnalyzeFile, RuntimeInfo, RuntimeUnavailableError
from internal.scanner.scanner import ProgressSnapshot, ScanResult, Scanner, SignatureRule

from .path import CleanBrowsePath, ErrForbiddenPath, ErrNotAbsolutePath, IsForbiddenPath
from .response import (
    ErrCodeConflict,
    ErrCodeInternalError,
    ErrCodeInvalidPath,
    ErrCodeInvalidRequest,
    ErrCodeNotFound,
    ErrCodeRuntimeUnavailable,
    ErrCodeUpdateFailed,
    ResponseWriter,
    writeError,
    writeJSON,
)

defaultSandboxImage: str = "heavn-sandbox:alpine"


@dataclass
class DBStatus:
    """Mirrors the database metadata needed by GET /api/v1/status."""

    DBVersion: str = ""
    LastUpdatedAt: str = ""
    SignatureCount: int = 0


@dataclass
class SandboxStatus:
    """Describes container runtime availability for dynamic analysis."""

    Available: bool = False
    Runtime: str = "none"
    Image: str = defaultSandboxImage
    ImageReady: bool = False

    def to_dict(self) -> dict[str, object]:
        return {
            "available": self.Available,
            "runtime": self.Runtime,
            "image": self.Image,
            "imageReady": self.ImageReady,
        }


class StatusStore(Protocol):
    """Provides signature database metadata without coupling api to internal/db."""

    def GetDBStatus(self, ctx: object = None) -> DBStatus: ...


@dataclass
class StatusResponse:
    """Matches GET /api/v1/status in CONTRACTS.md."""

    AppName: str
    DBVersion: str
    SignatureCount: int
    LastUpdatedAt: str
    Sandbox: SandboxStatus
    ActiveScanID: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "appName": self.AppName,
            "dbVersion": self.DBVersion,
            "signatureCount": self.SignatureCount,
            "lastUpdatedAt": self.LastUpdatedAt,
            "sandbox": self.Sandbox.to_dict(),
            "activeScanId": self.ActiveScanID,
        }


@dataclass
class DirEntry:
    """Represents a browsable directory item in GET /api/v1/fs/browse."""

    Name: str
    Path: str
    IsDir: bool

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.Name,
            "path": self.Path,
            "isDir": self.IsDir,
        }


@dataclass
class BrowseResponse:
    """Matches GET /api/v1/fs/browse in CONTRACTS.md."""

    CurrentPath: str
    ParentPath: str
    Entries: list[DirEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, object]:
        return {
            "currentPath": self.CurrentPath,
            "parentPath": self.ParentPath,
            "entries": [entry.to_dict() for entry in self.Entries],
        }


@dataclass
class Request:
    """Lightweight HTTP request representation for Server.ServeHTTP."""

    method: str
    path: str
    query: dict[str, list[str]] = field(default_factory=dict)
    body: bytes = b""
    context: object = None


class ScanAndUpdateStore(StatusStore, Protocol):
    """Optional extended store methods for scan history, signatures, and DB updates."""

    def ListActiveSignatures(self, ctx: object, sigType: str) -> list[object]: ...
    def InsertScanHistory(self, ctx: object, rec: object) -> None: ...
    def UpdateScanHistory(self, ctx: object, rec: object) -> None: ...
    def ApplyManifestUpdate(
        self,
        ctx: object,
        version: str,
        published_at: str,
        signatures: list[object],
    ) -> tuple[str, str, int, int, str]: ...


@dataclass
class _ScanJob:
    scan_id: str
    target_path: str
    started_at: str
    cancel_event: threading.Event = field(default_factory=threading.Event)
    cond: threading.Condition = field(default_factory=threading.Condition)
    events: list[tuple[str, str]] = field(default_factory=list)
    done: bool = False

    def push(self, event_name: str, payload: dict[str, object], done: bool = False) -> None:
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        with self.cond:
            self.events.append((event_name, encoded))
            if done:
                self.done = True
            self.cond.notify_all()


def _nowRFC3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@final
class _HTTPResponseWriter:
    def __init__(self, handler: BaseHTTPRequestHandler) -> None:
        self._handler: BaseHTTPRequestHandler = handler
        self._headers: list[tuple[str, str]] = []
        self._status: int = 200
        self._headers_sent: bool = False

    def SetHeader(self, key: str, value: str) -> None:
        self._headers.append((key, value))

    def WriteHeader(self, status: int) -> None:
        if self._headers_sent:
            return
        self._status = status
        self._handler.send_response(status)
        for key, value in self._headers:
            self._handler.send_header(key, value)
        self._handler.end_headers()
        self._headers_sent = True

    def Write(self, data: bytes) -> None:
        if not self._headers_sent:
            self.WriteHeader(self._status)
        _ = self._handler.wfile.write(data)
        self._handler.wfile.flush()


RouteHandler = Callable[[ResponseWriter, Request], None]


@final
class Server:
    """Exposes the HEAVN HTTP API endpoints."""

    def __init__(
        self,
        store: StatusStore,
        sandbox: SandboxStatus,
        web_dir: str | Path | None = None,
        manifest_path: str | Path | None = None,
        vault_dir: str | Path | None = None,
    ) -> None:
        if sandbox.Image == "":
            sandbox.Image = defaultSandboxImage
        if sandbox.Runtime == "":
            sandbox.Runtime = "none"

        self._store: StatusStore = store
        self._sandbox: SandboxStatus = sandbox
        root_dir = Path(__file__).resolve().parents[2]
        self._web_dir: Path = Path(web_dir).resolve() if web_dir is not None else (root_dir / "web")
        self._manifest_path: Path = (
            Path(manifest_path).resolve() if manifest_path is not None else (root_dir / "manifest.json")
        )
        self._vault_dir: Path = (
            Path(vault_dir).resolve() if vault_dir is not None else (root_dir / "data" / "vault")
        )
        self._vault: Vault | None = None
        self._scan_lock: threading.Lock = threading.Lock()
        self._active_scan_id: str | None = None
        self._scans: dict[str, _ScanJob] = {}
        self._routes: dict[tuple[str, str], RouteHandler] = {
            ("GET", "/api/v1/status"): self.handleStatus,
            ("GET", "/api/v1/fs/browse"): self.handleBrowse,
            ("POST", "/api/v1/scan"): self.handleStartScan,
            ("POST", "/api/v1/db/update"): self.handleDBUpdate,
            ("GET", "/api/v1/quarantine"): self.handleListQuarantine,
            ("POST", "/api/v1/quarantine"): self.handleQuarantineFile,
            ("POST", "/api/v1/sandbox/analyze"): self.handleSandboxAnalyze,
        }

    def ServeHTTP(self, w: ResponseWriter, r: Request) -> None:
        handler = self._routes.get((r.method, r.path))
        if handler is not None:
            handler(w, r)
            return

        if r.path.startswith("/api/v1/scan/"):
            parts = r.path.removeprefix("/api/v1/scan/").split("/")
            if len(parts) == 2 and parts[0]:
                scan_id, action = parts
                if action == "stream":
                    if r.method == "GET":
                        self.handleScanStream(w, r, scan_id)
                    else:
                        w.WriteHeader(405)
                    return
                if action == "cancel":
                    if r.method == "POST":
                        self.handleScanCancel(w, r, scan_id)
                    else:
                        w.WriteHeader(405)
                    return

        if r.path.startswith("/api/v1/quarantine/"):
            parts = r.path.removeprefix("/api/v1/quarantine/").split("/")
            if len(parts) == 2 and parts[0] and parts[1] == "restore":
                if r.method == "POST":
                    self.handleRestoreQuarantine(w, r, parts[0])
                else:
                    w.WriteHeader(405)
                return
            if len(parts) == 1 and parts[0]:
                if r.method == "DELETE":
                    self.handleDeleteQuarantine(w, r, parts[0])
                else:
                    w.WriteHeader(405)
                return

        known_paths = {path for _, path in self._routes}
        if r.path in known_paths:
            w.WriteHeader(405)
            return

        if r.method == "GET" and not r.path.startswith("/api/"):
            self._serveStatic(w, r.path)
            return

        w.WriteHeader(404)

    def _serveStatic(self, w: ResponseWriter, req_path: str) -> None:
        rel = "index.html" if req_path in ("", "/") else req_path.lstrip("/")
        candidate = (self._web_dir / rel).resolve()
        if not candidate.is_relative_to(self._web_dir) or not candidate.is_file():
            w.WriteHeader(404)
            return

        ctype, _ = mimetypes.guess_type(candidate.name)
        if ctype is None:
            ctype = "application/octet-stream"
        elif ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype = f"{ctype}; charset=utf-8"

        w.SetHeader("Content-Type", ctype)
        w.WriteHeader(200)
        w.Write(candidate.read_bytes())

    def Handler(self) -> type[BaseHTTPRequestHandler]:
        """Returns a BaseHTTPRequestHandler class bound to this Server."""
        server = self

        class _RequestHandler(BaseHTTPRequestHandler):
            def _dispatch(self) -> None:
                parsed = urlparse(self.path)
                raw_len = self.headers.get("Content-Length", "0")
                try:
                    length = max(0, int(raw_len))
                except ValueError:
                    length = 0
                body = self.rfile.read(length) if length > 0 else b""
                req = Request(
                    method=self.command,
                    path=parsed.path,
                    query=parse_qs(parsed.query, keep_blank_values=True),
                    body=body,
                    context=None,
                )
                writer = _HTTPResponseWriter(self)
                server.ServeHTTP(writer, req)

            def do_GET(self) -> None:
                self._dispatch()

            def do_POST(self) -> None:
                self._dispatch()

            def do_PUT(self) -> None:
                self._dispatch()

            def do_DELETE(self) -> None:
                self._dispatch()

            def log_message(self, format: str, *args: object) -> None:  # pyright: ignore[reportImplicitOverride]  # typing.override requires Python 3.12+
                _ = (format, args)
                return

        return _RequestHandler

    def handleStatus(self, w: ResponseWriter, r: Request) -> None:
        try:
            db_status = self._store.GetDBStatus(r.context)
        except Exception:
            writeError(
                w,
                500,
                ErrCodeInternalError,
                "Gagal membaca status database.",
                None,
            )
            return

        with self._scan_lock:
            active_id = self._active_scan_id

        writeJSON(
            w,
            200,
            StatusResponse(
                AppName="HEAVN",
                DBVersion=db_status.DBVersion,
                SignatureCount=db_status.SignatureCount,
                LastUpdatedAt=db_status.LastUpdatedAt,
                Sandbox=self._sandbox,
                ActiveScanID=active_id,
            ),
        )

    def handleBrowse(self, w: ResponseWriter, r: Request) -> None:
        raw_values = r.query.get("path", [""])
        raw_path = raw_values[0] if raw_values else ""

        try:
            target_path = CleanBrowsePath(raw_path)
        except ErrForbiddenPath:
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Akses ke direktori sistem virtual (/proc, /sys, /dev) ditolak.",
                {"path": raw_path},
            )
            return
        except ErrNotAbsolutePath:
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Path harus berupa path absolut.",
                {"path": raw_path},
            )
            return
        except Exception:
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Path tidak valid.",
                {"path": raw_path},
            )
            return

        if not os.path.exists(target_path):
            writeError(
                w,
                404,
                ErrCodeInvalidPath,
                "Direktori target tidak ditemukan.",
                {"path": target_path},
            )
            return

        if not os.path.isdir(target_path):
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Path target bukan sebuah direktori.",
                {"path": target_path},
            )
            return

        try:
            with os.scandir(target_path) as it:
                dir_entries = list(it)
        except OSError:
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Gagal membaca isi direktori target.",
                {"path": target_path},
            )
            return

        entries: list[DirEntry] = []
        for entry in dir_entries:
            # Skip symlinks and non-directory entries.
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue

            child_path = os.path.join(target_path, entry.name)
            if IsForbiddenPath(child_path):
                continue

            entries.append(
                DirEntry(
                    Name=entry.name,
                    Path=child_path,
                    IsDir=True,
                )
            )

        entries.sort(key=lambda e: e.Name)

        writeJSON(
            w,
            200,
            BrowseResponse(
                CurrentPath=target_path,
                ParentPath=os.path.dirname(target_path),
                Entries=entries,
            ),
        )

    def handleStartScan(self, w: ResponseWriter, r: Request) -> None:
        try:
            payload = json.loads(r.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            writeError(w, 400, ErrCodeInvalidRequest, "Payload JSON tidak valid.")
            return

        if not isinstance(payload, dict) or not isinstance(payload.get("targetPath"), str) or not payload["targetPath"].strip():
            writeError(w, 400, ErrCodeInvalidRequest, "Field targetPath wajib diisi.")
            return

        raw_path = payload["targetPath"].strip()
        try:
            target_path = CleanBrowsePath(raw_path)
        except ErrForbiddenPath:
            writeError(
                w,
                400,
                ErrCodeInvalidPath,
                "Akses ke direktori sistem virtual (/proc, /sys, /dev) ditolak.",
                {"path": raw_path},
            )
            return
        except ErrNotAbsolutePath:
            writeError(w, 400, ErrCodeInvalidPath, "Path harus berupa path absolut.", {"path": raw_path})
            return

        if not os.path.isdir(target_path):
            writeError(
                w,
                404,
                ErrCodeInvalidPath,
                "Direktori target tidak ditemukan atau bukan direktori.",
                {"path": target_path},
            )
            return

        with self._scan_lock:
            if self._active_scan_id is not None:
                writeError(
                    w,
                    409,
                    ErrCodeConflict,
                    "Masih ada pemindaian yang sedang berjalan.",
                    {"activeScanId": self._active_scan_id},
                )
                return

            scan_id = str(uuid.uuid4())
            started_at = _nowRFC3339()
            job = _ScanJob(scan_id=scan_id, target_path=target_path, started_at=started_at)
            self._scans[scan_id] = job
            self._active_scan_id = scan_id

        if hasattr(self._store, "InsertScanHistory"):
            try:
                self._store.InsertScanHistory(  # type: ignore[attr-defined]
                    r.context,
                    {
                        "ID": scan_id,
                        "TargetPath": target_path,
                        "Status": "running",
                        "StartedAt": started_at,
                    },
                )
            except Exception:
                pass

        worker = threading.Thread(target=self._runScanJob, args=(job,), daemon=True)
        worker.start()

        writeJSON(
            w,
            202,
            {
                "scanId": scan_id,
                "status": "running",
                "targetPath": target_path,
                "startedAt": started_at,
            },
        )

    def _runScanJob(self, job: _ScanJob) -> None:
        rules: list[SignatureRule] = []
        if hasattr(self._store, "ListActiveSignatures"):
            try:
                for sig_type in ("hash", "pattern"):
                    for sig in self._store.ListActiveSignatures(None, sig_type):  # type: ignore[attr-defined]
                        rules.append(
                            SignatureRule(
                                ID=str(getattr(sig, "ID", "")),
                                Name=str(getattr(sig, "Name", "")),
                                Type=str(getattr(sig, "Type", "")),
                                Value=str(getattr(sig, "Value", "")),
                                Severity=str(getattr(sig, "Severity", "medium")),
                            )
                        )
            except Exception:
                rules = []

        def on_progress(snap: ProgressSnapshot) -> None:
            job.push(
                "progress",
                {
                    "scanId": job.scan_id,
                    "totalFiles": snap.TotalFiles,
                    "scannedFiles": snap.ScannedFiles,
                    "skippedFiles": snap.SkippedFiles,
                    "infectedCount": snap.InfectedCount,
                    "percent": snap.Percent,
                    "currentFile": snap.CurrentFile,
                    "elapsedMs": snap.ElapsedMs,
                },
            )

        res: ScanResult = Scanner(rules=rules).Scan(
            job.target_path,
            cancel_event=job.cancel_event,
            on_progress=on_progress,
        )
        finished_at = _nowRFC3339()
        findings_dicts = [f.to_dict() for f in res.Findings]

        if hasattr(self._store, "UpdateScanHistory"):
            try:
                self._store.UpdateScanHistory(  # type: ignore[attr-defined]
                    None,
                    {
                        "ID": job.scan_id,
                        "TargetPath": job.target_path,
                        "Status": res.Status,
                        "TotalFiles": res.TotalFiles,
                        "ScannedFiles": res.ScannedFiles,
                        "SkippedFiles": res.SkippedFiles,
                        "InfectedCount": res.InfectedCount,
                        "FindingsJSON": json.dumps(findings_dicts, separators=(",", ":"), ensure_ascii=False),
                        "ErrorMessage": res.ErrorMessage,
                        "StartedAt": job.started_at,
                        "FinishedAt": finished_at,
                    },
                )
            except Exception:
                pass

        with self._scan_lock:
            if self._active_scan_id == job.scan_id:
                self._active_scan_id = None

        if res.Status == "completed":
            job.push(
                "completed",
                {
                    "scanId": job.scan_id,
                    "status": "completed",
                    "targetPath": job.target_path,
                    "totalFiles": res.TotalFiles,
                    "scannedFiles": res.ScannedFiles,
                    "skippedFiles": res.SkippedFiles,
                    "infectedCount": res.InfectedCount,
                    "elapsedMs": res.ElapsedMs,
                    "startedAt": job.started_at,
                    "finishedAt": finished_at,
                    "findings": findings_dicts,
                },
                done=True,
            )
        elif res.Status == "cancelled":
            job.push(
                "cancelled",
                {
                    "scanId": job.scan_id,
                    "status": "cancelled",
                    "scannedFiles": res.ScannedFiles,
                    "skippedFiles": res.SkippedFiles,
                    "infectedCount": res.InfectedCount,
                    "elapsedMs": res.ElapsedMs,
                },
                done=True,
            )
        else:
            job.push(
                "error",
                {
                    "scanId": job.scan_id,
                    "code": ErrCodeInternalError,
                    "message": res.ErrorMessage or "Gagal memindai direktori target.",
                },
                done=True,
            )

    def handleScanStream(self, w: ResponseWriter, _r: Request, scan_id: str) -> None:
        with self._scan_lock:
            job = self._scans.get(scan_id)
        if job is None:
            writeError(w, 404, ErrCodeNotFound, "Scan ID tidak ditemukan.", {"scanId": scan_id})
            return

        w.SetHeader("Content-Type", "text/event-stream; charset=utf-8")
        w.SetHeader("Cache-Control", "no-cache")
        w.SetHeader("Connection", "keep-alive")
        w.WriteHeader(200)

        idx = 0
        while True:
            with job.cond:
                while idx >= len(job.events) and not job.done:
                    _ = job.cond.wait(timeout=1.0)
                batch = job.events[idx:]
                idx += len(batch)
                is_done = job.done and idx >= len(job.events)

            for ev_name, ev_data in batch:
                chunk = f"event: {ev_name}\ndata: {ev_data}\n\n".encode("utf-8")
                try:
                    w.Write(chunk)
                except OSError:
                    return

            if is_done:
                return

    def handleScanCancel(self, w: ResponseWriter, _r: Request, scan_id: str) -> None:
        with self._scan_lock:
            job = self._scans.get(scan_id)
        if job is None:
            writeError(w, 404, ErrCodeNotFound, "Scan ID tidak ditemukan.", {"scanId": scan_id})
            return

        job.cancel_event.set()
        writeJSON(w, 200, {"scanId": scan_id, "status": "cancelled"})

    def handleDBUpdate(self, w: ResponseWriter, r: Request) -> None:
        if not hasattr(self._store, "ApplyManifestUpdate"):
            writeError(w, 500, ErrCodeInternalError, "Store tidak mendukung update database.")
            return

        manifest_url = ""
        if r.body.strip():
            try:
                body_obj = json.loads(r.body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                writeError(w, 400, ErrCodeInvalidRequest, "Payload JSON tidak valid.")
                return
            if not isinstance(body_obj, dict):
                writeError(w, 400, ErrCodeInvalidRequest, "Payload JSON harus berupa objek.")
                return
            raw_url = body_obj.get("manifestUrl", "")
            if raw_url is not None and not isinstance(raw_url, str):
                writeError(w, 400, ErrCodeInvalidRequest, "manifestUrl harus berupa string.")
                return
            manifest_url = (raw_url or "").strip()

        try:
            if manifest_url.startswith(("http://", "https://")):
                with urllib.request.urlopen(manifest_url, timeout=10) as resp:
                    raw_manifest = resp.read()
            else:
                local_path = (
                    Path(manifest_url.removeprefix("file://"))
                    if manifest_url
                    else self._manifest_path
                )
                raw_manifest = local_path.read_bytes()
        except Exception as exc:
            writeError(w, 502, ErrCodeUpdateFailed, f"Gagal membaca manifest: {exc}")
            return

        try:
            manifest = json.loads(raw_manifest.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            writeError(w, 422, ErrCodeUpdateFailed, f"Format manifest JSON tidak valid: {exc}")
            return

        if not isinstance(manifest, dict):
            writeError(w, 422, ErrCodeUpdateFailed, "Manifest harus berupa objek JSON.")
            return

        version = manifest.get("version")
        published_at = manifest.get("publishedAt")
        sigs_raw = manifest.get("signatures")
        if (
            not isinstance(version, str)
            or not version.strip()
            or not isinstance(sigs_raw, list)
        ):
            writeError(w, 422, ErrCodeUpdateFailed, "Manifest wajib memiliki version dan daftar signatures.")
            return

        validated: list[dict[str, object]] = []
        for idx, item in enumerate(sigs_raw):
            if not isinstance(item, dict):
                writeError(w, 422, ErrCodeUpdateFailed, f"Signature index {idx} tidak valid.")
                return
            sid = item.get("id")
            sname = item.get("name")
            stype = item.get("type")
            sval = item.get("value")
            if (
                not isinstance(sid, str)
                or not sid
                or not isinstance(sname, str)
                or not sname
                or stype not in ("hash", "pattern")
                or not isinstance(sval, str)
                or not sval
            ):
                writeError(w, 422, ErrCodeUpdateFailed, f"Field wajib signature index {idx} tidak lengkap.")
                return
            if stype == "pattern":
                try:
                    _ = re.compile(sval)
                except re.error as exc:
                    writeError(w, 422, ErrCodeUpdateFailed, f"Regex signature {sid} tidak valid: {exc}")
                    return
            validated.append(
                {
                    "id": sid,
                    "name": sname,
                    "type": stype,
                    "value": sval,
                    "severity": str(item.get("severity") or "medium"),
                    "description": str(item.get("description") or ""),
                    "active": bool(item.get("active", True)),
                }
            )

        try:
            prev_ver, curr_ver, added, total, upd_at = self._store.ApplyManifestUpdate(  # type: ignore[attr-defined]
                r.context,
                version.strip(),
                published_at if isinstance(published_at, str) else _nowRFC3339(),
                validated,
            )
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal menyimpan update DB: {exc}")
            return

        writeJSON(
            w,
            200,
            {
                "previousVersion": prev_ver,
                "currentVersion": curr_ver,
                "addedOrUpdated": added,
                "totalSignatures": total,
                "updatedAt": upd_at,
            },
        )

    def _getVault(self) -> Vault:
        if self._vault is None:
            self._vault = Vault(str(self._vault_dir))
        return self._vault

    def handleListQuarantine(self, w: ResponseWriter, r: Request) -> None:
        if not hasattr(self._store, "ListQuarantineItems"):
            writeError(w, 500, ErrCodeInternalError, "Store tidak mendukung karantina.")
            return
        try:
            items = self._store.ListQuarantineItems(r.context)  # type: ignore[attr-defined]
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal membaca daftar karantina: {exc}")
            return

        payload = [
            {
                "id": it.ID,
                "originalPath": it.OriginalPath,
                "originalName": it.OriginalName,
                "sha256": it.SHA256,
                "threatName": it.ThreatName,
                "detectionMethod": it.DetectionMethod,
                "fileSize": it.FileSize,
                "quarantinedAt": it.QuarantinedAt,
            }
            for it in items
        ]
        writeJSON(w, 200, {"items": payload})

    def handleQuarantineFile(self, w: ResponseWriter, r: Request) -> None:
        if not hasattr(self._store, "InsertQuarantineItem"):
            writeError(w, 500, ErrCodeInternalError, "Store tidak mendukung karantina.")
            return
        try:
            body = json.loads(r.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            writeError(w, 400, ErrCodeInvalidRequest, "Payload JSON tidak valid.")
            return

        if not isinstance(body, dict) or not isinstance(body.get("filePath"), str) or not body["filePath"].strip():
            writeError(w, 400, ErrCodeInvalidRequest, "Field filePath wajib diisi.")
            return

        raw_path = body["filePath"].strip()
        try:
            clean_path = CleanBrowsePath(raw_path)
        except ErrForbiddenPath:
            writeError(w, 400, ErrCodeInvalidPath, "Akses ke direktori terlarang ditolak.", {"path": raw_path})
            return
        except ErrNotAbsolutePath:
            writeError(w, 400, ErrCodeInvalidPath, "Path harus berupa path absolut.", {"path": raw_path})
            return

        if not os.path.isfile(clean_path):
            writeError(w, 404, ErrCodeInvalidPath, "File target tidak ditemukan.", {"path": clean_path})
            return

        threat_name = str(body.get("threatName") or "Unknown.Threat")
        method = str(body.get("detectionMethod") or "heuristic")

        try:
            q = self._getVault().Quarantine(clean_path)
            self._store.InsertQuarantineItem(  # type: ignore[attr-defined]
                r.context,
                {
                    "ID": q.ID,
                    "OriginalPath": q.OriginalPath,
                    "OriginalName": q.OriginalName,
                    "SHA256": q.SHA256,
                    "ThreatName": threat_name,
                    "DetectionMethod": method,
                    "FileSize": q.FileSize,
                    "OriginalMode": q.OriginalMode,
                    "VaultFilename": q.VaultFilename,
                    "QuarantinedAt": q.QuarantinedAt,
                },
            )
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal mengkarantina file: {exc}")
            return

        writeJSON(
            w,
            201,
            {
                "id": q.ID,
                "originalPath": q.OriginalPath,
                "originalName": q.OriginalName,
                "sha256": q.SHA256,
                "threatName": threat_name,
                "detectionMethod": method,
                "fileSize": q.FileSize,
                "quarantinedAt": q.QuarantinedAt,
            },
        )

    def handleRestoreQuarantine(self, w: ResponseWriter, r: Request, item_id: str) -> None:
        if not hasattr(self._store, "GetQuarantineItem") or not hasattr(self._store, "DeleteQuarantineItem"):
            writeError(w, 500, ErrCodeInternalError, "Store tidak mendukung karantina.")
            return
        try:
            item = self._store.GetQuarantineItem(r.context, item_id)  # type: ignore[attr-defined]
        except Exception:
            writeError(w, 404, ErrCodeNotFound, "Item karantina tidak ditemukan.", {"id": item_id})
            return

        try:
            self._getVault().Restore(item.VaultFilename, item.OriginalPath, item.OriginalMode)
            _ = self._store.DeleteQuarantineItem(r.context, item_id)  # type: ignore[attr-defined]
        except FileExistsError:
            writeError(
                w,
                409,
                ErrCodeConflict,
                "File sudah ada di lokasi tujuan restore.",
                {"path": item.OriginalPath},
            )
            return
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal me-restore file: {exc}")
            return

        writeJSON(w, 200, {"id": item_id, "restoredPath": item.OriginalPath})

    def handleDeleteQuarantine(self, w: ResponseWriter, r: Request, item_id: str) -> None:
        if not hasattr(self._store, "GetQuarantineItem") or not hasattr(self._store, "DeleteQuarantineItem"):
            writeError(w, 500, ErrCodeInternalError, "Store tidak mendukung karantina.")
            return
        try:
            item = self._store.GetQuarantineItem(r.context, item_id)  # type: ignore[attr-defined]
        except Exception:
            writeError(w, 404, ErrCodeNotFound, "Item karantina tidak ditemukan.", {"id": item_id})
            return

        try:
            self._getVault().Delete(item.VaultFilename)
            _ = self._store.DeleteQuarantineItem(r.context, item_id)  # type: ignore[attr-defined]
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal menghapus item karantina: {exc}")
            return

        writeJSON(w, 200, {"id": item_id, "deleted": True})

    def handleSandboxAnalyze(self, w: ResponseWriter, r: Request) -> None:
        try:
            body = json.loads(r.body.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            writeError(w, 400, ErrCodeInvalidRequest, "Payload JSON tidak valid.")
            return

        if not isinstance(body, dict) or not isinstance(body.get("filePath"), str) or not body["filePath"].strip():
            writeError(w, 400, ErrCodeInvalidRequest, "Field filePath wajib diisi.")
            return

        raw_path = body["filePath"].strip()
        try:
            clean_path = CleanBrowsePath(raw_path)
        except ErrForbiddenPath:
            writeError(w, 400, ErrCodeInvalidPath, "Akses ke direktori terlarang ditolak.", {"path": raw_path})
            return
        except ErrNotAbsolutePath:
            writeError(w, 400, ErrCodeInvalidPath, "Path harus berupa path absolut.", {"path": raw_path})
            return

        if not os.path.isfile(clean_path):
            writeError(w, 404, ErrCodeInvalidPath, "File target tidak ditemukan.", {"path": clean_path})
            return

        raw_timeout = body.get("timeoutSec", 10)
        timeout_sec = raw_timeout if isinstance(raw_timeout, int) else 10
        rt_info = RuntimeInfo(
            Available=self._sandbox.Available,
            Runtime=self._sandbox.Runtime,
            Image=self._sandbox.Image,
            ImageReady=self._sandbox.ImageReady,
        )

        try:
            res = AnalyzeFile(clean_path, timeout_sec=timeout_sec, runtime_info=rt_info)
        except RuntimeUnavailableError as exc:
            writeError(w, 503, ErrCodeRuntimeUnavailable, str(exc))
            return
        except Exception as exc:
            writeError(w, 500, ErrCodeInternalError, f"Gagal menganalisis file di sandbox: {exc}")
            return

        writeJSON(w, 200, res)


def NewServer(
    store: StatusStore,
    sandbox: SandboxStatus,
    web_dir: str | Path | None = None,
    manifest_path: str | Path | None = None,
    vault_dir: str | Path | None = None,
) -> Server:
    """Constructs an API Server and registers v1 routes."""
    return Server(
        store,
        sandbox,
        web_dir=web_dir,
        manifest_path=manifest_path,
        vault_dir=vault_dir,
    )
