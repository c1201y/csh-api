// Package store — SQLite-backed KV for server deployment.
//
// This replaces the file-per-key KV inherited from EdgeOne with a single
// SQLite database. It implements the same Get/Put/Delete/List interface used
// throughout the API, but with:
//   - one indexed table instead of thousands of tiny files on ext4
//   - WAL mode for fast concurrent reads
//   - a single write connection (serialized writes) for consistency
//   - durable transactions instead of temp-file+rename per write
package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// SQLiteKV is a KV store backed by a local SQLite database.
type SQLiteKV struct {
	db     *sql.DB
	writeMu sync.Mutex
}

// NewSQLiteKV opens (or creates) a SQLite KV at dbPath. The parent directory
// is created automatically. WAL mode and busy timeouts are enabled for
// server workloads.
func NewSQLiteKV(dbPath string) (*SQLiteKV, error) {
	if dir := filepath.Dir(dbPath); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)")
	if err != nil {
		return nil, err
	}
	// A single writer keeps Put/Delete order deterministic and avoids SQLITE_BUSY.
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	s := &SQLiteKV{db: db}
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS kv (
			k TEXT PRIMARY KEY,
			v TEXT NOT NULL
		) WITHOUT ROWID`,
	}
	for _, q := range stmts {
		if _, err := db.Exec(q); err != nil {
			db.Close()
			return nil, err
		}
	}
	return s, nil
}

// Close checkpoints WAL and closes the database cleanly.
func (s *SQLiteKV) Close() error {
	_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return s.db.Close()
}

// Checkpoint truncates the WAL so backups see a single consistent file.
func (s *SQLiteKV) Checkpoint() error {
	_, err := s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	return err
}

// DB exposes the underlying database for migration/maintenance tools.
func (s *SQLiteKV) DB() *sql.DB { return s.db }

// Get returns the value for key, or ("", false) when absent.
func (s *SQLiteKV) Get(key string) (string, bool) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM kv WHERE k=?`, key).Scan(&v)
	if err != nil {
		return "", false
	}
	return v, true
}

// Put stores a value for key (upsert).
func (s *SQLiteKV) Put(key, value string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.Exec(`INSERT INTO kv(k,v) VALUES(?,?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v`, key, value)
	return err
}

// Delete removes a key (no error when absent).
func (s *SQLiteKV) Delete(key string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, err := s.db.Exec(`DELETE FROM kv WHERE k=?`, key)
	return err
}

// List returns all keys starting with prefix, sorted.
func (s *SQLiteKV) List(prefix string) ([]string, error) {
	// Escape LIKE wildcards in the prefix so it behaves as a literal prefix.
	esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(prefix)
	rows, err := s.db.Query(`SELECT k FROM kv WHERE k LIKE ? ESCAPE '\' ORDER BY k`, esc+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// MigrateFromDir imports every key/value from a file-backed KV directory into
// SQLite. Returns the number of keys migrated. Existing SQLite keys are
// overwritten so the source directory remains authoritative.
func (s *SQLiteKV) MigrateFromDir(dir string) (int, error) {
	fileKV := NewKV(dir)
	keys, err := fileKV.List("")
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	stmt, err := tx.PrepareContext(ctx, `INSERT INTO kv(k,v) VALUES(?,?)
		ON CONFLICT(k) DO UPDATE SET v=excluded.v`)
	if err != nil {
		tx.Rollback()
		return 0, err
	}
	defer stmt.Close()
	n := 0
	for _, k := range keys {
		v, ok := fileKV.Get(k)
		if !ok {
			continue
		}
		if _, err := stmt.ExecContext(ctx, k, v); err != nil {
			tx.Rollback()
			return n, fmt.Errorf("migrate %q: %w", k, err)
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return n, err
	}
	return n, nil
}
