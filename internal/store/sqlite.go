package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"anbo-alert/internal/crypto"
)

// timeLayout is fixed-width UTC RFC3339 with nanoseconds so SQLite TEXT comparisons
// and ORDER BY clauses preserve exact chronological order.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

// Store wraps the SQLite database and field-level encryption box.
type Store struct {
	db     *sql.DB
	dbPath string
	box    *crypto.Box
}

// DBStats summarizes SQLite file sizes and row counts per table.
type DBStats struct {
	Path        string           `json:"path"`
	SizeBytes   int64            `json:"size_bytes"`
	WALBytes    int64            `json:"wal_bytes"`
	TableCounts map[string]int64 `json:"table_counts"`
}

var trackedTables = []string{
	"schema_migrations",
	"users",
	"sessions",
	"api_keys",
	"resource_grants",
	"groups",
	"nodes",
	"monitors",
	"check_results",
	"check_rollups",
	"incidents",
	"maintenance_windows",
	"bark_channels",
	"alert_rules",
	"notification_logs",
	"settings",
	"audit_logs",
	"device_registrations",
}

// Open initializes the SQLite database, enables WAL and foreign keys, and runs migrations.
func Open(dbPath string, box *crypto.Box) (*Store, error) {
	if box == nil {
		return nil, errors.New("crypto box must not be nil")
	}
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("db path must not be empty")
	}

	isMemory := dbPath == ":memory:" || strings.Contains(dbPath, "mode=memory")
	if !isMemory && !strings.HasPrefix(dbPath, "file:") {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Single serialized connection prevents intra-process SQLITE_BUSY errors
	// and guarantees PRAGMAs apply to every query.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)

	pragmas := []string{
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA temp_store = MEMORY;",
		"PRAGMA cache_size = -16384;",
	}
	if !isMemory {
		pragmas = append([]string{"PRAGMA journal_mode = WAL;"}, pragmas...)
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("exec %s: %w", p, err)
		}
	}

	s := &Store{
		db:     db,
		dbPath: dbPath,
		box:    box,
	}
	if err := s.migrate(context.Background()); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("run migrations: %w", err)
	}
	return s, nil
}

// Close closes the underlying SQLite database handle.
func (s *Store) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// DB exposes the underlying *sql.DB (intended for diagnostics and tests).
func (s *Store) DB() *sql.DB {
	return s.db
}

// VacuumInto writes a compacted snapshot copy of the database to destPath.
func (s *Store) VacuumInto(ctx context.Context, destPath string) error {
	if strings.TrimSpace(destPath) == "" {
		return errors.New("destination path must not be empty")
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
		return fmt.Errorf("create vacuum destination dir: %w", err)
	}
	if _, err := s.db.ExecContext(ctx, "VACUUM INTO ?", destPath); err != nil {
		return fmt.Errorf("vacuum into %s: %w", destPath, err)
	}
	return nil
}

// CheckpointWAL forces a WAL checkpoint to flush pending frames into the main DB file.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE);"); err != nil {
		return fmt.Errorf("wal checkpoint: %w", err)
	}
	return nil
}

// DBStats collects database file sizes and row counts across all schema tables.
func (s *Store) DBStats(ctx context.Context) (*DBStats, error) {
	stats := &DBStats{
		Path:        s.dbPath,
		TableCounts: make(map[string]int64, len(trackedTables)),
	}
	if !strings.HasPrefix(s.dbPath, ":memory:") && !strings.HasPrefix(s.dbPath, "file:") {
		if fi, err := os.Stat(s.dbPath); err == nil {
			stats.SizeBytes = fi.Size()
		}
		if fi, err := os.Stat(s.dbPath + "-wal"); err == nil {
			stats.WALBytes = fi.Size()
		}
	}
	for _, tbl := range trackedTables {
		var count int64
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&count); err != nil {
			return nil, fmt.Errorf("count table %s: %w", tbl, err)
		}
		stats.TableCounts[tbl] = count
	}
	return stats, nil
}

// queryer abstracts *sql.DB and *sql.Tx so helpers work safely inside or outside transactions.
type queryer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

func formatTimePtr(t *time.Time) sql.NullString {
	if t == nil || t.IsZero() {
		return sql.NullString{}
	}
	return sql.NullString{String: formatTime(*t), Valid: true}
}

func parseTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("empty timestamp")
	}
	if t, err := time.Parse(timeLayout, s); err == nil {
		return t.UTC(), nil
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, s)
}

func parseTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t, err := parseTime(ns.String)
	if err != nil {
		return nil
	}
	return &t
}

func nullStr(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func marshalJSON(v any, fallback string) string {
	if v == nil {
		return fallback
	}
	raw, err := json.Marshal(v)
	if err != nil || string(raw) == "null" {
		return fallback
	}
	return string(raw)
}

func unmarshalJSON(raw string, dst any) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	return json.Unmarshal([]byte(raw), dst)
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed")
}

func isForeignKeyErr(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}

func (s *Store) encryptOptional(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	return s.box.Encrypt(plaintext)
}

func (s *Store) decryptOptional(ciphertext string) (string, error) {
	if ciphertext == "" {
		return "", nil
	}
	return s.box.Decrypt(ciphertext)
}
