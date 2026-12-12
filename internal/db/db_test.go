package db

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func openTestStore(t *testing.T) *Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nested", "heavn.db")
	store, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) failed: %v", dbPath, err)
	}
	t.Cleanup(func() {
		_ = store.Close()
	})
	return store
}

func TestOpenCreatesTablesPragmasAndDefaults(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	expectedTables := []string{"db_metadata", "signatures", "quarantine_items", "scan_history"}
	for _, table := range expectedTables {
		var name string
		err := store.DB().QueryRowContext(
			ctx,
			`SELECT name FROM sqlite_master WHERE type='table' AND name=?`,
			table,
		).Scan(&name)
		if err != nil {
			t.Fatalf("expected table %q to exist: %v", table, err)
		}
	}

	var journalMode string
	if err := store.DB().QueryRowContext(ctx, `PRAGMA journal_mode;`).Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal_mode = %q, want %q", journalMode, "wal")
	}

	var busyTimeout int
	if err := store.DB().QueryRowContext(ctx, `PRAGMA busy_timeout;`).Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout = %d, want 5000", busyTimeout)
	}

	var foreignKeys int
	if err := store.DB().QueryRowContext(ctx, `PRAGMA foreign_keys;`).Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign_keys = %d, want 1", foreignKeys)
	}

	status, err := store.GetDBStatus(ctx)
	if err != nil {
		t.Fatalf("GetDBStatus failed: %v", err)
	}
	if status.DBVersion != "0.0.0" {
		t.Fatalf("DBVersion = %q, want %q", status.DBVersion, "0.0.0")
	}
	if status.LastUpdatedAt != "" {
		t.Fatalf("LastUpdatedAt = %q, want empty string", status.LastUpdatedAt)
	}
	if status.SignatureCount != 0 {
		t.Fatalf("SignatureCount = %d, want 0", status.SignatureCount)
	}

	manifestURL, err := store.GetMetadata(ctx, "manifest_url")
	if err != nil {
		t.Fatalf("GetMetadata(manifest_url) failed: %v", err)
	}
	if manifestURL != "" {
		t.Fatalf("manifest_url = %q, want empty string", manifestURL)
	}
}

func TestMetadataAndSignaturesCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	if err := store.SetMetadata(ctx, "db_version", "2026.12.12-1"); err != nil {
		t.Fatalf("SetMetadata(db_version): %v", err)
	}
	if err := store.SetMetadata(ctx, "last_updated_at", "2026-12-12T04:00:00Z"); err != nil {
		t.Fatalf("SetMetadata(last_updated_at): %v", err)
	}

	sigs := []Signature{
		{
			ID:          "SIG-HASH-0001",
			Name:        "Test.Linux.EICARLike",
			Type:        "hash",
			Value:       "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
			Severity:    "critical",
			Description: "Static hash signature",
			Active:      true,
		},
		{
			ID:          "SIG-PAT-0001",
			Name:        "Script.Linux.ReverseShellBash",
			Type:        "pattern",
			Value:       `/dev/tcp/[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,5}`,
			Severity:    "high",
			Description: "Bash /dev/tcp pattern",
			Active:      true,
		},
		{
			ID:          "SIG-HASH-0002",
			Name:        "Inactive.Sample",
			Type:        "hash",
			Value:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			Severity:    "low",
			Description: "Disabled signature",
			Active:      false,
		},
	}

	for _, sig := range sigs {
		if err := store.UpsertSignature(ctx, sig); err != nil {
			t.Fatalf("UpsertSignature(%s): %v", sig.ID, err)
		}
	}

	// Upsert existing signature to confirm update works cleanly.
	sigs[0].Name = "Test.Linux.EICARLike.Updated"
	if err := store.UpsertSignature(ctx, sigs[0]); err != nil {
		t.Fatalf("UpsertSignature update failed: %v", err)
	}

	hashes, err := store.ListActiveSignatures(ctx, "hash")
	if err != nil {
		t.Fatalf("ListActiveSignatures(hash): %v", err)
	}
	if len(hashes) != 1 || hashes[0].Name != "Test.Linux.EICARLike.Updated" {
		t.Fatalf("unexpected active hashes: %+v", hashes)
	}

	patterns, err := store.ListActiveSignatures(ctx, "pattern")
	if err != nil {
		t.Fatalf("ListActiveSignatures(pattern): %v", err)
	}
	if len(patterns) != 1 || patterns[0].ID != "SIG-PAT-0001" {
		t.Fatalf("unexpected active patterns: %+v", patterns)
	}

	status, err := store.GetDBStatus(ctx)
	if err != nil {
		t.Fatalf("GetDBStatus: %v", err)
	}
	if status.DBVersion != "2026.12.12-1" || status.LastUpdatedAt != "2026-12-12T04:00:00Z" || status.SignatureCount != 2 {
		t.Fatalf("unexpected DBStatus: %+v", status)
	}
}

func TestQuarantineAndScanHistoryCRUD(t *testing.T) {
	store := openTestStore(t)
	ctx := context.Background()

	qItem := QuarantineItem{
		ID:              "9a1b2c3d-4e5f-6789-abcd-ef0123456789",
		OriginalPath:    "/home/user/Downloads/dropper.sh",
		OriginalName:    "dropper.sh",
		SHA256:          "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		ThreatName:      "Heuristic.SuspiciousScript",
		DetectionMethod: "heuristic",
		FileSize:        1024,
		OriginalMode:    0o755,
		VaultFilename:   "9a1b2c3d-4e5f-6789-abcd-ef0123456789.qvault",
		QuarantinedAt:   "2026-12-12T05:42:10Z",
	}
	if err := store.InsertQuarantineItem(ctx, qItem); err != nil {
		t.Fatalf("InsertQuarantineItem: %v", err)
	}

	items, err := store.ListQuarantineItems(ctx)
	if err != nil {
		t.Fatalf("ListQuarantineItems: %v", err)
	}
	if len(items) != 1 || items[0].OriginalMode != 0o755 {
		t.Fatalf("unexpected ListQuarantineItems result: %+v", items)
	}

	gotItem, err := store.GetQuarantineItem(ctx, qItem.ID)
	if err != nil {
		t.Fatalf("GetQuarantineItem: %v", err)
	}
	if gotItem.VaultFilename != qItem.VaultFilename {
		t.Fatalf("VaultFilename = %q, want %q", gotItem.VaultFilename, qItem.VaultFilename)
	}

	deleted, err := store.DeleteQuarantineItem(ctx, qItem.ID)
	if err != nil || !deleted {
		t.Fatalf("DeleteQuarantineItem: deleted=%v err=%v", deleted, err)
	}
	if _, err := store.GetQuarantineItem(ctx, qItem.ID); err != sql.ErrNoRows {
		t.Fatalf("expected sql.ErrNoRows after delete, got %v", err)
	}

	scan := ScanRecord{
		ID:         "c2f8a1e4-6d3b-4c7a-9b12-112233445566",
		TargetPath: "/home/user/Downloads",
		Status:     "running",
		StartedAt:  "2026-12-12T05:40:00Z",
	}
	if err := store.InsertScanHistory(ctx, scan); err != nil {
		t.Fatalf("InsertScanHistory: %v", err)
	}

	scan.Status = "completed"
	scan.TotalFiles = 250
	scan.ScannedFiles = 248
	scan.SkippedFiles = 2
	scan.InfectedCount = 1
	scan.FindingsJSON = `[{"fileName":"dropper.sh"}]`
	scan.FinishedAt = "2026-12-12T05:40:02Z"
	if err := store.UpdateScanHistory(ctx, scan); err != nil {
		t.Fatalf("UpdateScanHistory: %v", err)
	}

	gotScan, err := store.GetScanHistory(ctx, scan.ID)
	if err != nil {
		t.Fatalf("GetScanHistory: %v", err)
	}
	if gotScan.Status != "completed" || gotScan.ScannedFiles != 248 || gotScan.InfectedCount != 1 {
		t.Fatalf("unexpected ScanRecord: %+v", gotScan)
	}
}
