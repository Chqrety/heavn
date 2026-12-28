from __future__ import annotations

import mimetypes
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Protocol, final
from urllib.parse import parse_qs, urlparse

from .path import CleanBrowsePath, ErrForbiddenPath, ErrNotAbsolutePath, IsForbiddenPath
from .response import (
    ErrCodeInternalError,
    ErrCodeInvalidPath,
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
    context: object = None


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


RouteHandler = Callable[[ResponseWriter, Request], None]


@final
class Server:
    """Exposes the HEAVN HTTP API endpoints."""

    def __init__(
        self,
        store: StatusStore,
        sandbox: SandboxStatus,
        web_dir: str | Path | None = None,
    ) -> None:
        if sandbox.Image == "":
            sandbox.Image = defaultSandboxImage
        if sandbox.Runtime == "":
            sandbox.Runtime = "none"

        self._store: StatusStore = store
        self._sandbox: SandboxStatus = sandbox
        default_web = Path(__file__).resolve().parents[2] / "web"
        self._web_dir: Path = Path(web_dir).resolve() if web_dir is not None else default_web
        self._routes: dict[tuple[str, str], RouteHandler] = {
            ("GET", "/api/v1/status"): self.handleStatus,
            ("GET", "/api/v1/fs/browse"): self.handleBrowse,
        }

    def ServeHTTP(self, w: ResponseWriter, r: Request) -> None:
        handler = self._routes.get((r.method, r.path))
        if handler is not None:
            handler(w, r)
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
                req = Request(
                    method=self.command,
                    path=parsed.path,
                    query=parse_qs(parsed.query, keep_blank_values=True),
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

        writeJSON(
            w,
            200,
            StatusResponse(
                AppName="HEAVN",
                DBVersion=db_status.DBVersion,
                SignatureCount=db_status.SignatureCount,
                LastUpdatedAt=db_status.LastUpdatedAt,
                Sandbox=self._sandbox,
                ActiveScanID=None,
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


def NewServer(
    store: StatusStore,
    sandbox: SandboxStatus,
    web_dir: str | Path | None = None,
) -> Server:
    """Constructs an API Server and registers v1 routes."""
    return Server(store, sandbox, web_dir=web_dir)
