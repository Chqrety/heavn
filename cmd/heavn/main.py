from __future__ import annotations

import argparse
import logging
import os
import shutil
import signal
import sys
import threading
from http.server import ThreadingHTTPServer
from types import FrameType
from typing import final

from internal.api import server as api
from internal.db import db
from internal.sandbox import sandbox


@final
class dbStatusAdapter:
    def __init__(self, store: db.Store) -> None:
        self._store: db.Store = store

    def GetDBStatus(self, ctx: object = None) -> api.DBStatus:
        st = self._store.GetDBStatus(ctx)
        return api.DBStatus(
            DBVersion=st.DBVersion,
            LastUpdatedAt=st.LastUpdatedAt,
            SignatureCount=st.SignatureCount,
        )

    def ListActiveSignatures(self, ctx: object, sigType: str) -> list[db.Signature]:
        return self._store.ListActiveSignatures(ctx, sigType)

    def InsertScanHistory(self, ctx: object, rec: dict[str, object]) -> None:
        self._store.InsertScanHistory(
            ctx,
            db.ScanRecord(
                ID=str(rec["ID"]),
                TargetPath=str(rec["TargetPath"]),
                Status=str(rec["Status"]),
                StartedAt=str(rec["StartedAt"]),
            ),
        )

    def UpdateScanHistory(self, ctx: object, rec: dict[str, object]) -> None:
        self._store.UpdateScanHistory(
            ctx,
            db.ScanRecord(
                ID=str(rec["ID"]),
                TargetPath=str(rec["TargetPath"]),
                Status=str(rec["Status"]),
                TotalFiles=int(rec.get("TotalFiles", 0)),  # type: ignore[arg-type]
                ScannedFiles=int(rec.get("ScannedFiles", 0)),  # type: ignore[arg-type]
                SkippedFiles=int(rec.get("SkippedFiles", 0)),  # type: ignore[arg-type]
                InfectedCount=int(rec.get("InfectedCount", 0)),  # type: ignore[arg-type]
                FindingsJSON=str(rec.get("FindingsJSON", "")),
                ErrorMessage=str(rec.get("ErrorMessage", "")),
                StartedAt=str(rec.get("StartedAt", "")),
                FinishedAt=str(rec.get("FinishedAt", "")),
            ),
        )

    def ApplyManifestUpdate(
        self,
        ctx: object,
        version: str,
        published_at: str,
        signatures: list[dict[str, object]],
    ) -> tuple[str, str, int, int, str]:
        db_sigs = [
            db.Signature(
                ID=str(s["id"]),
                Name=str(s["name"]),
                Type=str(s["type"]),
                Value=str(s["value"]),
                Severity=str(s.get("severity", "medium")),
                Description=str(s.get("description", "")),
                Active=bool(s.get("active", True)),
            )
            for s in signatures
        ]
        return self._store.ApplyManifestUpdate(ctx, version, published_at, db_sigs)

    def InsertQuarantineItem(self, ctx: object, item: dict[str, object]) -> None:
        self._store.InsertQuarantineItem(
            ctx,
            db.QuarantineItem(
                ID=str(item["ID"]),
                OriginalPath=str(item["OriginalPath"]),
                OriginalName=str(item["OriginalName"]),
                SHA256=str(item["SHA256"]),
                ThreatName=str(item["ThreatName"]),
                DetectionMethod=str(item["DetectionMethod"]),
                FileSize=int(item["FileSize"]),  # type: ignore[arg-type]
                OriginalMode=int(item["OriginalMode"]),  # type: ignore[arg-type]
                VaultFilename=str(item["VaultFilename"]),
                QuarantinedAt=str(item["QuarantinedAt"]),
            ),
        )

    def ListQuarantineItems(self, ctx: object = None) -> list[db.QuarantineItem]:
        return self._store.ListQuarantineItems(ctx)

    def GetQuarantineItem(self, ctx: object, item_id: str) -> db.QuarantineItem:
        return self._store.GetQuarantineItem(ctx, item_id)

    def DeleteQuarantineItem(self, ctx: object, item_id: str) -> bool:
        return self._store.DeleteQuarantineItem(ctx, item_id)


@final
class _CLIArgs(argparse.Namespace):
    addr: str = "127.0.0.1:8080"
    dataDir: str = ""


def defaultDataDir() -> str:
    home = os.path.expanduser("~")
    if not home or home == "~":
        return "./data"
    return os.path.join(home, ".local", "share", "heavn")


def detectSandboxStatus() -> api.SandboxStatus:
    info = sandbox.DetectRuntime()
    return api.SandboxStatus(
        Available=info.Available,
        Runtime=info.Runtime,
        Image=info.Image,
        ImageReady=info.ImageReady,
    )


def _parseAddr(addr: str) -> tuple[str, int]:
    if ":" not in addr:
        raise ValueError(f"invalid listen address {addr!r}: expected host:port")
    host, port_str = addr.rsplit(":", 1)
    return host, int(port_str)


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(message)s",
        datefmt="%Y/%m/%d %H:%M:%S",
    )

    parser = argparse.ArgumentParser(prog="heavn", add_help=True)
    _ = parser.add_argument(
        "-addr",
        "--addr",
        dest="addr",
        default="127.0.0.1:8080",
        help="HTTP listen address",
    )
    _ = parser.add_argument(
        "-data-dir",
        "--data-dir",
        dest="dataDir",
        default=defaultDataDir(),
        help="Directory for SQLite database and quarantine vault",
    )
    args = parser.parse_args(argv, namespace=_CLIArgs())

    db_path = os.path.join(args.dataDir, "heavn.db")
    try:
        store = db.Open(db_path)
    except Exception as exc:
        logging.error("failed to open database %s: %s", db_path, exc)
        sys.exit(1)

    try:
        sandbox_status = detectSandboxStatus()
        vault_dir = os.path.join(args.dataDir, "vault")
        api_server = api.NewServer(dbStatusAdapter(store), sandbox_status, vault_dir=vault_dir)

        host, port = _parseAddr(args.addr)
        http_server = ThreadingHTTPServer((host, port), api_server.Handler())
        http_server.daemon_threads = True

        stop_event = threading.Event()

        def _handle_signal(signum: int, _frame: FrameType | None) -> None:
            _ = signum
            stop_event.set()

        _ = signal.signal(signal.SIGINT, _handle_signal)
        _ = signal.signal(signal.SIGTERM, _handle_signal)

        serve_error: list[BaseException] = []

        def _serve() -> None:
            logging.info(
                "HEAVN listening on http://%s (db=%s, runtime=%s)",
                args.addr,
                db_path,
                sandbox_status.Runtime,
            )
            try:
                http_server.serve_forever(poll_interval=0.2)
            except BaseException as exc:
                if not stop_event.is_set():
                    serve_error.append(exc)
                    stop_event.set()

        server_thread = threading.Thread(target=_serve, daemon=True)
        server_thread.start()

        _ = stop_event.wait()
        if serve_error:
            logging.error("http server error: %s", serve_error[0])
            sys.exit(1)

        logging.info("shutting down HEAVN server...")
        http_server.shutdown()
        http_server.server_close()
        server_thread.join(timeout=5.0)
    finally:
        try:
            store.Close()
        except Exception as close_err:
            logging.warning("error closing database: %s", close_err)


if __name__ == "__main__":
    main()
