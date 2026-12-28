from __future__ import annotations

import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from types import TracebackType


class ErrNoRows(LookupError):
    """Raised when a SQLite query expected at least one row but found none."""


@dataclass
class DBStatus:
    """Holds the current signature database metadata and active count."""

    DBVersion: str = ""
    LastUpdatedAt: str = ""
    SignatureCount: int = 0


@dataclass
class Signature:
    """Represents a detection rule stored in the signatures table."""

    ID: str = ""
    Name: str = ""
    Type: str = ""
    Value: str = ""
    Severity: str = ""
    Description: str = ""
    Active: bool = False
    UpdatedAt: str = ""


@dataclass
class QuarantineItem:
    """Represents an encrypted file entry stored in quarantine_items."""

    ID: str = ""
    OriginalPath: str = ""
    OriginalName: str = ""
    SHA256: str = ""
    ThreatName: str = ""
    DetectionMethod: str = ""
    FileSize: int = 0
    OriginalMode: int = 0
    VaultFilename: str = ""
    QuarantinedAt: str = ""


@dataclass
class ScanRecord:
    """Represents a scan job entry in scan_history."""

    ID: str = ""
    TargetPath: str = ""
    Status: str = ""
    TotalFiles: int = 0
    ScannedFiles: int = 0
    SkippedFiles: int = 0
    InfectedCount: int = 0
    FindingsJSON: str = ""
    ErrorMessage: str = ""
    StartedAt: str = ""
    FinishedAt: str = ""


schemaSQL: str = """
CREATE TABLE IF NOT EXISTS db_metadata (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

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
"""


def nowRFC3339() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _asStr(val: object) -> str:
    return val if isinstance(val, str) else str(val)


def _asInt(val: object) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, (float, str, bytes)):
        return int(val)
    raise TypeError(f"expected int-compatible value, got {type(val).__name__}")


def _tupleRowFactory(_cursor: sqlite3.Cursor, row: tuple[object, ...]) -> tuple[object, ...]:
    return row


def _fetchOne(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[object, ...] = (),
) -> tuple[object, ...] | None:
    # typeshed's sqlite3.Cursor.fetchone() is typed as Any
    row: object = conn.execute(sql, params).fetchone()  # pyright: ignore[reportAny]
    if row is None:
        return None
    if isinstance(row, tuple):
        return tuple[object, ...](row)  # pyright: ignore[reportUnknownArgumentType]
    raise TypeError(f"unexpected SQLite row type: {type(row).__name__}")


def _fetchAll(
    conn: sqlite3.Connection,
    sql: str,
    params: tuple[object, ...] = (),
) -> list[tuple[object, ...]]:
    # typeshed's sqlite3.Cursor.fetchall() is typed as list[Any]
    raw_rows: list[object] = conn.execute(sql, params).fetchall()
    result: list[tuple[object, ...]] = []
    for row in raw_rows:
        if isinstance(row, tuple):
            result.append(tuple[object, ...](row))  # pyright: ignore[reportUnknownArgumentType]
        else:
            raise TypeError(f"unexpected SQLite row type: {type(row).__name__}")
    return result


class Store:
    """Wraps a SQLite database connection for HEAVN metadata, signatures,
    quarantine records, and scan history.
    """

    def __init__(self, db: sqlite3.Connection) -> None:
        self._db: sqlite3.Connection | None = db
        self._lock: threading.RLock = threading.RLock()

    def __enter__(self) -> Store:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        _ = (exc_type, exc_val, exc_tb)
        self.Close()

    def Close(self) -> None:
        """Closes the underlying SQLite connection."""
        with self._lock:
            if self._db is not None:
                self._db.close()
                self._db = None

    def DB(self) -> sqlite3.Connection:
        """Exposes the underlying sqlite3.Connection for diagnostics."""
        if self._db is None:
            raise RuntimeError("database connection is closed")
        return self._db

    def Migrate(self, ctx: object = None) -> None:
        """Creates all required tables, indexes, and default metadata rows."""
        _ = ctx
        with self._lock:
            conn = self.DB()
            _ = conn.executescript(schemaSQL)

            ts = nowRFC3339()
            defaults = (
                ("db_version", "0.0.0"),
                ("last_updated_at", ""),
                ("manifest_url", ""),
            )
            for key, value in defaults:
                _ = conn.execute(
                    "INSERT OR IGNORE INTO db_metadata (key, value, updated_at) VALUES (?, ?, ?)",
                    (key, value, ts),
                )
            conn.commit()

    def GetMetadata(self, ctx: object, key: str) -> str:
        """Retrieves a value from db_metadata by key."""
        _ = ctx
        with self._lock:
            row = _fetchOne(
                self.DB(),
                "SELECT value FROM db_metadata WHERE key = ?",
                (key,),
            )
            if row is None:
                raise ErrNoRows(f"metadata key not found: {key}")
            return _asStr(row[0])

    def SetMetadata(self, ctx: object, key: str, value: str) -> None:
        """Inserts or updates a key-value pair in db_metadata with an RFC3339 UTC timestamp."""
        _ = ctx
        with self._lock:
            conn = self.DB()
            _ = conn.execute(
                """INSERT INTO db_metadata (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at""",
                (key, value, nowRFC3339()),
            )
            conn.commit()

    def GetDBStatus(self, ctx: object = None) -> DBStatus:
        """Returns the current database version, last update time, and active signature count."""
        with self._lock:
            conn = self.DB()
            row_ver = _fetchOne(
                conn,
                "SELECT value FROM db_metadata WHERE key = 'db_version'",
            )
            if row_ver is None:
                raise ErrNoRows("read db_version: no rows")

            row_upd = _fetchOne(
                conn,
                "SELECT value FROM db_metadata WHERE key = 'last_updated_at'",
            )
            if row_upd is None:
                raise ErrNoRows("read last_updated_at: no rows")

            count = self.CountActiveSignatures(ctx)
            return DBStatus(
                DBVersion=_asStr(row_ver[0]),
                LastUpdatedAt=_asStr(row_upd[0]),
                SignatureCount=count,
            )

    def UpsertSignature(self, ctx: object, sig: Signature) -> None:
        """Inserts or updates a signature record."""
        _ = ctx
        active_int = 1 if sig.Active else 0
        updated_at = sig.UpdatedAt if sig.UpdatedAt != "" else nowRFC3339()

        with self._lock:
            conn = self.DB()
            _ = conn.execute(
                """INSERT INTO signatures (id, name, type, value, severity, description, active, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                  name = excluded.name,
                  type = excluded.type,
                  value = excluded.value,
                  severity = excluded.severity,
                  description = excluded.description,
                  active = excluded.active,
                  updated_at = excluded.updated_at""",
                (
                    sig.ID,
                    sig.Name,
                    sig.Type,
                    sig.Value,
                    sig.Severity,
                    sig.Description,
                    active_int,
                    updated_at,
                ),
            )
            conn.commit()

    def ListActiveSignatures(self, ctx: object, sigType: str) -> list[Signature]:
        """Returns all active signatures filtered by sigType ('hash' or 'pattern')."""
        _ = ctx
        with self._lock:
            rows = _fetchAll(
                self.DB(),
                """SELECT id, name, type, value, severity, description, active, updated_at
                FROM signatures
                WHERE type = ? AND active = 1
                ORDER BY id ASC""",
                (sigType,),
            )

        return [
            Signature(
                ID=_asStr(row[0]),
                Name=_asStr(row[1]),
                Type=_asStr(row[2]),
                Value=_asStr(row[3]),
                Severity=_asStr(row[4]),
                Description=_asStr(row[5]),
                Active=_asInt(row[6]) == 1,
                UpdatedAt=_asStr(row[7]),
            )
            for row in rows
        ]

    def CountActiveSignatures(self, ctx: object = None) -> int:
        """Returns the total number of active signatures."""
        _ = ctx
        with self._lock:
            row = _fetchOne(self.DB(), "SELECT COUNT(*) FROM signatures WHERE active = 1")
            return _asInt(row[0]) if row is not None else 0

    def ApplyManifestUpdate(
        self,
        ctx: object,
        version: str,
        published_at: str,
        signatures: list[Signature],
    ) -> tuple[str, str, int, int, str]:
        """Applies a manifest update in a single transaction.

        Returns (previousVersion, currentVersion, addedOrUpdated, totalSignatures, updatedAt).
        """
        _ = ctx
        updated_at = published_at or nowRFC3339()
        with self._lock:
            conn = self.DB()
            row_ver = _fetchOne(conn, "SELECT value FROM db_metadata WHERE key = 'db_version'")
            prev_version = _asStr(row_ver[0]) if row_ver is not None else "0.0.0"

            try:
                _ = conn.execute("BEGIN")
                for sig in signatures:
                    sig_upd = sig.UpdatedAt if sig.UpdatedAt != "" else updated_at
                    _ = conn.execute(
                        """INSERT INTO signatures (id, name, type, value, severity, description, active, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                          name = excluded.name,
                          type = excluded.type,
                          value = excluded.value,
                          severity = excluded.severity,
                          description = excluded.description,
                          active = excluded.active,
                          updated_at = excluded.updated_at""",
                        (
                            sig.ID,
                            sig.Name,
                            sig.Type,
                            sig.Value,
                            sig.Severity,
                            sig.Description,
                            1 if sig.Active else 0,
                            sig_upd,
                        ),
                    )
                for key, val in (("db_version", version), ("last_updated_at", updated_at)):
                    _ = conn.execute(
                        """INSERT INTO db_metadata (key, value, updated_at) VALUES (?, ?, ?)
                        ON CONFLICT(key) DO UPDATE SET
                          value = excluded.value,
                          updated_at = excluded.updated_at""",
                        (key, val, updated_at),
                    )
                conn.commit()
            except Exception:
                conn.rollback()
                raise

            row_cnt = _fetchOne(conn, "SELECT COUNT(*) FROM signatures WHERE active = 1")
            total = _asInt(row_cnt[0]) if row_cnt is not None else 0
            return prev_version, version, len(signatures), total, updated_at

    def InsertQuarantineItem(self, ctx: object, item: QuarantineItem) -> None:
        """Inserts a new quarantine record."""
        _ = ctx
        quarantined_at = item.QuarantinedAt if item.QuarantinedAt != "" else nowRFC3339()
        with self._lock:
            conn = self.DB()
            _ = conn.execute(
                """INSERT INTO quarantine_items (
                  id, original_path, original_name, sha256, threat_name,
                  detection_method, file_size, original_mode, vault_filename, quarantined_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    item.ID,
                    item.OriginalPath,
                    item.OriginalName,
                    item.SHA256,
                    item.ThreatName,
                    item.DetectionMethod,
                    int(item.FileSize),
                    int(item.OriginalMode),
                    item.VaultFilename,
                    quarantined_at,
                ),
            )
            conn.commit()

    def ListQuarantineItems(self, ctx: object = None) -> list[QuarantineItem]:
        """Returns all quarantined items ordered newest first."""
        _ = ctx
        with self._lock:
            rows = _fetchAll(
                self.DB(),
                """SELECT id, original_path, original_name, sha256, threat_name,
                          detection_method, file_size, original_mode, vault_filename, quarantined_at
                FROM quarantine_items
                ORDER BY quarantined_at DESC""",
            )

        return [
            QuarantineItem(
                ID=_asStr(row[0]),
                OriginalPath=_asStr(row[1]),
                OriginalName=_asStr(row[2]),
                SHA256=_asStr(row[3]),
                ThreatName=_asStr(row[4]),
                DetectionMethod=_asStr(row[5]),
                FileSize=_asInt(row[6]),
                OriginalMode=_asInt(row[7]),
                VaultFilename=_asStr(row[8]),
                QuarantinedAt=_asStr(row[9]),
            )
            for row in rows
        ]

    def GetQuarantineItem(self, ctx: object, id: str) -> QuarantineItem:
        """Retrieves a single quarantine record by ID."""
        _ = ctx
        with self._lock:
            row = _fetchOne(
                self.DB(),
                """SELECT id, original_path, original_name, sha256, threat_name,
                          detection_method, file_size, original_mode, vault_filename, quarantined_at
                FROM quarantine_items
                WHERE id = ?""",
                (id,),
            )

        if row is None:
            raise ErrNoRows(f"quarantine item not found: {id}")

        return QuarantineItem(
            ID=_asStr(row[0]),
            OriginalPath=_asStr(row[1]),
            OriginalName=_asStr(row[2]),
            SHA256=_asStr(row[3]),
            ThreatName=_asStr(row[4]),
            DetectionMethod=_asStr(row[5]),
            FileSize=_asInt(row[6]),
            OriginalMode=_asInt(row[7]),
            VaultFilename=_asStr(row[8]),
            QuarantinedAt=_asStr(row[9]),
        )

    def DeleteQuarantineItem(self, ctx: object, id: str) -> bool:
        """Deletes a quarantine record by ID and returns whether a row was removed."""
        _ = ctx
        with self._lock:
            conn = self.DB()
            cur = conn.execute("DELETE FROM quarantine_items WHERE id = ?", (id,))
            conn.commit()
            return cur.rowcount > 0

    def InsertScanHistory(self, ctx: object, rec: ScanRecord) -> None:
        """Inserts a new scan history record."""
        _ = ctx
        findings_json = rec.FindingsJSON if rec.FindingsJSON != "" else "[]"
        started_at = rec.StartedAt if rec.StartedAt != "" else nowRFC3339()

        with self._lock:
            conn = self.DB()
            _ = conn.execute(
                """INSERT INTO scan_history (
                  id, target_path, status, total_files, scanned_files, skipped_files,
                  infected_count, findings_json, error_message, started_at, finished_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rec.ID,
                    rec.TargetPath,
                    rec.Status,
                    int(rec.TotalFiles),
                    int(rec.ScannedFiles),
                    int(rec.SkippedFiles),
                    int(rec.InfectedCount),
                    findings_json,
                    rec.ErrorMessage,
                    started_at,
                    rec.FinishedAt,
                ),
            )
            conn.commit()

    def UpdateScanHistory(self, ctx: object, rec: ScanRecord) -> None:
        """Updates status, counters, findings, error message, and finish time of a scan record."""
        _ = ctx
        findings_json = rec.FindingsJSON if rec.FindingsJSON != "" else "[]"

        with self._lock:
            conn = self.DB()
            cur = conn.execute(
                """UPDATE scan_history
                SET status = ?, total_files = ?, scanned_files = ?, skipped_files = ?,
                    infected_count = ?, findings_json = ?, error_message = ?, finished_at = ?
                WHERE id = ?""",
                (
                    rec.Status,
                    int(rec.TotalFiles),
                    int(rec.ScannedFiles),
                    int(rec.SkippedFiles),
                    int(rec.InfectedCount),
                    findings_json,
                    rec.ErrorMessage,
                    rec.FinishedAt,
                    rec.ID,
                ),
            )
            conn.commit()
            if cur.rowcount == 0:
                raise ErrNoRows(f"scan history not found: {rec.ID}")

    def GetScanHistory(self, ctx: object, id: str) -> ScanRecord:
        """Retrieves a scan history record by ID."""
        _ = ctx
        with self._lock:
            row = _fetchOne(
                self.DB(),
                """SELECT id, target_path, status, total_files, scanned_files, skipped_files,
                          infected_count, findings_json, error_message, started_at, finished_at
                FROM scan_history
                WHERE id = ?""",
                (id,),
            )

        if row is None:
            raise ErrNoRows(f"scan history not found: {id}")

        return ScanRecord(
            ID=_asStr(row[0]),
            TargetPath=_asStr(row[1]),
            Status=_asStr(row[2]),
            TotalFiles=_asInt(row[3]),
            ScannedFiles=_asInt(row[4]),
            SkippedFiles=_asInt(row[5]),
            InfectedCount=_asInt(row[6]),
            FindingsJSON=_asStr(row[7]),
            ErrorMessage=_asStr(row[8]),
            StartedAt=_asStr(row[9]),
            FinishedAt=_asStr(row[10]),
        )


def Open(dbPath: str) -> Store:
    """Initializes the SQLite database at dbPath, enforces required pragmas,
    and applies schema migrations.
    """
    if dbPath != ":memory:" and not dbPath.startswith("file::memory:"):
        parent = os.path.dirname(dbPath)
        if parent:
            os.makedirs(parent, mode=0o700, exist_ok=True)

    uri = dbPath.startswith("file:")
    conn = sqlite3.connect(dbPath, timeout=5.0, check_same_thread=False, uri=uri)
    conn.row_factory = _tupleRowFactory
    store = Store(conn)
    try:
        _ = conn.execute("PRAGMA journal_mode = WAL;")
        _ = conn.execute("PRAGMA busy_timeout = 5000;")
        _ = conn.execute("PRAGMA foreign_keys = ON;")
        store.Migrate(None)
    except Exception:
        store.Close()
        raise

    return store
