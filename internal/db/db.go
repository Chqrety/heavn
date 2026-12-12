package db

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps a pure-Go SQLite database connection for HEAVN metadata, signatures,
// quarantine records, and scan history.
type Store struct {
	db *sql.DB
}

// DBStatus holds the current signature database metadata and active count.
type DBStatus struct {
	DBVersion      string
	LastUpdatedAt  string
	SignatureCount int
}

// Signature represents a detection rule stored in the signatures table.
type Signature struct {
	ID          string
	Name        string
	Type        string
	Value       string
	Severity    string
	Description string
	Active      bool
	UpdatedAt   string
}

// QuarantineItem represents an encrypted file entry stored in quarantine_items.
type QuarantineItem struct {
	ID              string
	OriginalPath    string
	OriginalName    string
	SHA256          string
	ThreatName      string
	DetectionMethod string
	FileSize        int64
	OriginalMode    uint32
	VaultFilename   string
	QuarantinedAt   string
}

// ScanRecord represents a scan job entry in scan_history.
type ScanRecord struct {
	ID            string
	TargetPath    string
	Status        string
	TotalFiles    int
	ScannedFiles  int
	SkippedFiles  int
	InfectedCount int
	FindingsJSON  string
	ErrorMessage  string
	StartedAt     string
	FinishedAt    string
}

const schemaSQL = `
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
`

func nowRFC3339() string {
	return time.Now().UTC().Format(time.RFC3339)
}

func buildDSN(dbPath string) string {
	pragmas := "_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	if strings.Contains(dbPath, "?") {
		return dbPath + "&" + pragmas
	}
	return dbPath + "?" + pragmas
}

// Open initializes the SQLite database at dbPath, enforces required pragmas,
// and applies schema migrations.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		dir := filepath.Dir(dbPath)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("create db directory: %w", err)
		}
	}

	sqlDB, err := sql.Open("sqlite", buildDSN(dbPath))
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single open connection guarantees SQLite write safety and consistent pragma state.
	sqlDB.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := sqlDB.PingContext(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping sqlite: %w", err)
	}

	// Explicitly enforce pragmas as well in case DSN parameters were overridden.
	if _, err := sqlDB.ExecContext(ctx, `
		PRAGMA journal_mode = WAL;
		PRAGMA busy_timeout = 5000;
		PRAGMA foreign_keys = ON;
	`); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("apply pragmas: %w", err)
	}

	store := &Store{db: sqlDB}
	if err := store.Migrate(ctx); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("migrate schema: %w", err)
	}

	return store, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB for advanced callers or diagnostics.
func (s *Store) DB() *sql.DB {
	return s.db
}

// Migrate creates all required tables, indexes, and default metadata rows.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, schemaSQL); err != nil {
		return err
	}

	ts := nowRFC3339()
	defaults := []struct {
		key   string
		value string
	}{
		{"db_version", "0.0.0"},
		{"last_updated_at", ""},
		{"manifest_url", ""},
	}
	for _, d := range defaults {
		if _, err := s.db.ExecContext(
			ctx,
			`INSERT OR IGNORE INTO db_metadata (key, value, updated_at) VALUES (?, ?, ?)`,
			d.key, d.value, ts,
		); err != nil {
			return fmt.Errorf("seed db_metadata %q: %w", d.key, err)
		}
	}
	return nil
}

// GetMetadata retrieves a value from db_metadata by key.
func (s *Store) GetMetadata(ctx context.Context, key string) (string, error) {
	var value string
	err := s.db.QueryRowContext(ctx, `SELECT value FROM db_metadata WHERE key = ?`, key).Scan(&value)
	if err != nil {
		return "", err
	}
	return value, nil
}

// SetMetadata inserts or updates a key-value pair in db_metadata with an RFC3339 UTC timestamp.
func (s *Store) SetMetadata(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO db_metadata (key, value, updated_at)
		 VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key, value, nowRFC3339(),
	)
	return err
}

// GetDBStatus returns the current database version, last update time, and active signature count.
func (s *Store) GetDBStatus(ctx context.Context) (DBStatus, error) {
	var status DBStatus

	if err := s.db.QueryRowContext(ctx, `SELECT value FROM db_metadata WHERE key = 'db_version'`).Scan(&status.DBVersion); err != nil {
		return DBStatus{}, fmt.Errorf("read db_version: %w", err)
	}
	if err := s.db.QueryRowContext(ctx, `SELECT value FROM db_metadata WHERE key = 'last_updated_at'`).Scan(&status.LastUpdatedAt); err != nil {
		return DBStatus{}, fmt.Errorf("read last_updated_at: %w", err)
	}

	count, err := s.CountActiveSignatures(ctx)
	if err != nil {
		return DBStatus{}, fmt.Errorf("count active signatures: %w", err)
	}
	status.SignatureCount = count
	return status, nil
}

// UpsertSignature inserts or updates a signature record.
func (s *Store) UpsertSignature(ctx context.Context, sig Signature) error {
	activeInt := 0
	if sig.Active {
		activeInt = 1
	}
	updatedAt := sig.UpdatedAt
	if updatedAt == "" {
		updatedAt = nowRFC3339()
	}

	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO signatures (id, name, type, value, severity, description, active, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
		   name = excluded.name,
		   type = excluded.type,
		   value = excluded.value,
		   severity = excluded.severity,
		   description = excluded.description,
		   active = excluded.active,
		   updated_at = excluded.updated_at`,
		sig.ID, sig.Name, sig.Type, sig.Value, sig.Severity, sig.Description, activeInt, updatedAt,
	)
	return err
}

// ListActiveSignatures returns all active signatures filtered by sigType ('hash' or 'pattern').
func (s *Store) ListActiveSignatures(ctx context.Context, sigType string) ([]Signature, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, name, type, value, severity, description, active, updated_at
		 FROM signatures
		 WHERE type = ? AND active = 1
		 ORDER BY id ASC`,
		sigType,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	sigs := make([]Signature, 0)
	for rows.Next() {
		var sig Signature
		var activeInt int
		if err := rows.Scan(
			&sig.ID, &sig.Name, &sig.Type, &sig.Value,
			&sig.Severity, &sig.Description, &activeInt, &sig.UpdatedAt,
		); err != nil {
			return nil, err
		}
		sig.Active = activeInt == 1
		sigs = append(sigs, sig)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return sigs, nil
}

// CountActiveSignatures returns the total number of active signatures.
func (s *Store) CountActiveSignatures(ctx context.Context) (int, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM signatures WHERE active = 1`).Scan(&count)
	return count, err
}

// InsertQuarantineItem inserts a new quarantine record.
func (s *Store) InsertQuarantineItem(ctx context.Context, item QuarantineItem) error {
	quarantinedAt := item.QuarantinedAt
	if quarantinedAt == "" {
		quarantinedAt = nowRFC3339()
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO quarantine_items (
		   id, original_path, original_name, sha256, threat_name,
		   detection_method, file_size, original_mode, vault_filename, quarantined_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		item.ID, item.OriginalPath, item.OriginalName, item.SHA256, item.ThreatName,
		item.DetectionMethod, item.FileSize, int64(item.OriginalMode), item.VaultFilename, quarantinedAt,
	)
	return err
}

// ListQuarantineItems returns all quarantined items ordered newest first.
func (s *Store) ListQuarantineItems(ctx context.Context) ([]QuarantineItem, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, original_path, original_name, sha256, threat_name,
		        detection_method, file_size, original_mode, vault_filename, quarantined_at
		 FROM quarantine_items
		 ORDER BY quarantined_at DESC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]QuarantineItem, 0)
	for rows.Next() {
		var item QuarantineItem
		var mode int64
		if err := rows.Scan(
			&item.ID, &item.OriginalPath, &item.OriginalName, &item.SHA256, &item.ThreatName,
			&item.DetectionMethod, &item.FileSize, &mode, &item.VaultFilename, &item.QuarantinedAt,
		); err != nil {
			return nil, err
		}
		item.OriginalMode = uint32(mode)
		items = append(items, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// GetQuarantineItem retrieves a single quarantine record by ID.
func (s *Store) GetQuarantineItem(ctx context.Context, id string) (QuarantineItem, error) {
	var item QuarantineItem
	var mode int64
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, original_path, original_name, sha256, threat_name,
		        detection_method, file_size, original_mode, vault_filename, quarantined_at
		 FROM quarantine_items
		 WHERE id = ?`,
		id,
	).Scan(
		&item.ID, &item.OriginalPath, &item.OriginalName, &item.SHA256, &item.ThreatName,
		&item.DetectionMethod, &item.FileSize, &mode, &item.VaultFilename, &item.QuarantinedAt,
	)
	if err != nil {
		return QuarantineItem{}, err
	}
	item.OriginalMode = uint32(mode)
	return item, nil
}

// DeleteQuarantineItem deletes a quarantine record by ID and returns whether a row was removed.
func (s *Store) DeleteQuarantineItem(ctx context.Context, id string) (bool, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM quarantine_items WHERE id = ?`, id)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return affected > 0, nil
}

// InsertScanHistory inserts a new scan history record.
func (s *Store) InsertScanHistory(ctx context.Context, rec ScanRecord) error {
	findingsJSON := rec.FindingsJSON
	if findingsJSON == "" {
		findingsJSON = "[]"
	}
	startedAt := rec.StartedAt
	if startedAt == "" {
		startedAt = nowRFC3339()
	}
	_, err := s.db.ExecContext(
		ctx,
		`INSERT INTO scan_history (
		   id, target_path, status, total_files, scanned_files, skipped_files,
		   infected_count, findings_json, error_message, started_at, finished_at
		 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.TargetPath, rec.Status, rec.TotalFiles, rec.ScannedFiles, rec.SkippedFiles,
		rec.InfectedCount, findingsJSON, rec.ErrorMessage, startedAt, rec.FinishedAt,
	)
	return err
}

// UpdateScanHistory updates status, counters, findings, error message, and finish time of a scan record.
func (s *Store) UpdateScanHistory(ctx context.Context, rec ScanRecord) error {
	findingsJSON := rec.FindingsJSON
	if findingsJSON == "" {
		findingsJSON = "[]"
	}
	res, err := s.db.ExecContext(
		ctx,
		`UPDATE scan_history
		 SET status = ?, total_files = ?, scanned_files = ?, skipped_files = ?,
		     infected_count = ?, findings_json = ?, error_message = ?, finished_at = ?
		 WHERE id = ?`,
		rec.Status, rec.TotalFiles, rec.ScannedFiles, rec.SkippedFiles,
		rec.InfectedCount, findingsJSON, rec.ErrorMessage, rec.FinishedAt, rec.ID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// GetScanHistory retrieves a scan history record by ID.
func (s *Store) GetScanHistory(ctx context.Context, id string) (ScanRecord, error) {
	var rec ScanRecord
	err := s.db.QueryRowContext(
		ctx,
		`SELECT id, target_path, status, total_files, scanned_files, skipped_files,
		        infected_count, findings_json, error_message, started_at, finished_at
		 FROM scan_history
		 WHERE id = ?`,
		id,
	).Scan(
		&rec.ID, &rec.TargetPath, &rec.Status, &rec.TotalFiles, &rec.ScannedFiles, &rec.SkippedFiles,
		&rec.InfectedCount, &rec.FindingsJSON, &rec.ErrorMessage, &rec.StartedAt, &rec.FinishedAt,
	)
	if err != nil {
		return ScanRecord{}, err
	}
	return rec, nil
}
