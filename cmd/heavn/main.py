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
    runtime = "none"
    if shutil.which("podman") is not None:
        runtime = "podman"
    elif shutil.which("docker") is not None:
        runtime = "docker"

    # Image readiness & runner execution are implemented in T3.2/T3.3.
    return api.SandboxStatus(
        Available=False,
        Runtime=runtime,
        Image="heavn-sandbox:alpine",
        ImageReady=False,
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
        api_server = api.NewServer(dbStatusAdapter(store), sandbox_status)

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
