from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest

from internal.db.db import (
    ErrNoRows,
    Open,
    QuarantineItem,
    ScanRecord,
    Signature,
    Store,
)


def openTestStore(test_case: unittest.TestCase) -> Store:
    tmp_dir = tempfile.TemporaryDirectory()
    test_case.addCleanup(tmp_dir.cleanup)
    db_path = os.path.join(tmp_dir.name, "nested", "heavn.db")
    store = Open(db_path)
    test_case.addCleanup(store.Close)
    return store


def _queryScalar(conn: sqlite3.Connection, sql: str, params: tuple[object, ...] = ()) -> object:
    # typeshed's sqlite3.Cursor.fetchone() is typed as Any
    row: object = conn.execute(sql, params).fetchone()  # pyright: ignore[reportAny]
    assert isinstance(row, tuple)
    return row[0]  # pyright: ignore[reportUnknownVariableType]


class TestDB(unittest.TestCase):
    def test_open_creates_tables_pragmas_and_defaults(self) -> None:
        store = openTestStore(self)
        conn = store.DB()

        expected_tables = ("db_metadata", "signatures", "quarantine_items", "scan_history")
        for table in expected_tables:
            table_name = _queryScalar(
                conn,
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (table,),
            )
            self.assertEqual(table_name, table, f"expected table {table!r} to exist")

        journal_mode = _queryScalar(conn, "PRAGMA journal_mode;")
        self.assertEqual(journal_mode, "wal")

        busy_timeout = _queryScalar(conn, "PRAGMA busy_timeout;")
        self.assertEqual(busy_timeout, 5000)

        foreign_keys = _queryScalar(conn, "PRAGMA foreign_keys;")
        self.assertEqual(foreign_keys, 1)

        status = store.GetDBStatus(None)
        self.assertEqual(status.DBVersion, "0.0.0")
        self.assertEqual(status.LastUpdatedAt, "")
        self.assertEqual(status.SignatureCount, 0)

        manifest_url = store.GetMetadata(None, "manifest_url")
        self.assertEqual(manifest_url, "")

    def test_metadata_and_signatures_crud(self) -> None:
        store = openTestStore(self)

        store.SetMetadata(None, "db_version", "2026.12.12-1")
        store.SetMetadata(None, "last_updated_at", "2026-12-12T04:00:00Z")

        sigs = [
            Signature(
                ID="SIG-HASH-0001",
                Name="Test.Linux.EICARLike",
                Type="hash",
                Value="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                Severity="critical",
                Description="Static hash signature",
                Active=True,
            ),
            Signature(
                ID="SIG-PAT-0001",
                Name="Script.Linux.ReverseShellBash",
                Type="pattern",
                Value=r"/dev/tcp/[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,5}",
                Severity="high",
                Description="Bash /dev/tcp pattern",
                Active=True,
            ),
            Signature(
                ID="SIG-HASH-0002",
                Name="Inactive.Sample",
                Type="hash",
                Value="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                Severity="low",
                Description="Disabled signature",
                Active=False,
            ),
        ]

        for sig in sigs:
            store.UpsertSignature(None, sig)

        # Upsert existing signature to confirm update works cleanly.
        sigs[0].Name = "Test.Linux.EICARLike.Updated"
        store.UpsertSignature(None, sigs[0])

        hashes = store.ListActiveSignatures(None, "hash")
        self.assertEqual(len(hashes), 1)
        self.assertEqual(hashes[0].Name, "Test.Linux.EICARLike.Updated")

        patterns = store.ListActiveSignatures(None, "pattern")
        self.assertEqual(len(patterns), 1)
        self.assertEqual(patterns[0].ID, "SIG-PAT-0001")

        status = store.GetDBStatus(None)
        self.assertEqual(status.DBVersion, "2026.12.12-1")
        self.assertEqual(status.LastUpdatedAt, "2026-12-12T04:00:00Z")
        self.assertEqual(status.SignatureCount, 2)

    def test_quarantine_and_scan_history_crud(self) -> None:
        store = openTestStore(self)

        q_item = QuarantineItem(
            ID="9a1b2c3d-4e5f-6789-abcd-ef0123456789",
            OriginalPath="/home/user/Downloads/dropper.sh",
            OriginalName="dropper.sh",
            SHA256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ThreatName="Heuristic.SuspiciousScript",
            DetectionMethod="heuristic",
            FileSize=1024,
            OriginalMode=0o755,
            VaultFilename="9a1b2c3d-4e5f-6789-abcd-ef0123456789.qvault",
            QuarantinedAt="2026-12-12T05:42:10Z",
        )
        store.InsertQuarantineItem(None, q_item)

        items = store.ListQuarantineItems(None)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].OriginalMode, 0o755)

        got_item = store.GetQuarantineItem(None, q_item.ID)
        self.assertEqual(got_item.VaultFilename, q_item.VaultFilename)

        deleted = store.DeleteQuarantineItem(None, q_item.ID)
        self.assertTrue(deleted)

        with self.assertRaises(ErrNoRows):
            _ = store.GetQuarantineItem(None, q_item.ID)

        scan = ScanRecord(
            ID="c2f8a1e4-6d3b-4c7a-9b12-112233445566",
            TargetPath="/home/user/Downloads",
            Status="running",
            StartedAt="2026-12-12T05:40:00Z",
        )
        store.InsertScanHistory(None, scan)

        scan.Status = "completed"
        scan.TotalFiles = 250
        scan.ScannedFiles = 248
        scan.SkippedFiles = 2
        scan.InfectedCount = 1
        scan.FindingsJSON = '[{"fileName":"dropper.sh"}]'
        scan.FinishedAt = "2026-12-12T05:40:02Z"
        store.UpdateScanHistory(None, scan)

        got_scan = store.GetScanHistory(None, scan.ID)
        self.assertEqual(got_scan.Status, "completed")
        self.assertEqual(got_scan.ScannedFiles, 248)
        self.assertEqual(got_scan.InfectedCount, 1)

    def test_apply_manifest_update_transaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = Open(os.path.join(tmp, "heavn.db"))
            try:
                prev, curr, count, total, upd = store.ApplyManifestUpdate(
                    None,
                    "2026.12.28-1",
                    "2026-12-28T09:00:00Z",
                    [
                        Signature("S1", "Test.One", "hash", "a" * 64, "critical", "d1", True),
                        Signature("S2", "Test.Two", "pattern", "evil", "high", "d2", True),
                    ],
                )
                self.assertEqual(prev, "0.0.0")
                self.assertEqual(curr, "2026.12.28-1")
                self.assertEqual(count, 2)
                self.assertEqual(total, 2)
                self.assertEqual(upd, "2026-12-28T09:00:00Z")
                self.assertEqual(store.GetDBStatus(None).DBVersion, "2026.12.28-1")
            finally:
                store.Close()


if __name__ == "__main__":
    _ = unittest.main()
