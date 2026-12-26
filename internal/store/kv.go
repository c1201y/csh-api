// Package store implements the KV stores used by the backend: a file-backed
// KV (EdgeOne-era, one file per key) and a SQLite-backed KV for servers.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// KVStore is the interface used by all API handlers. Both KV and SQLiteKV
// implement it, so the storage backend can be swapped without touching
// business logic.
type KVStore interface {
	Get(key string) (string, bool)
	Put(key, value string) error
	Delete(key string) error
	List(prefix string) ([]string, error)
}

// KV is a file-backed key/value store with get/put/delete/list operations.
type KV struct {
	root     string
	writeMu  sync.Mutex
}

// NewKV opens (creating if needed) a KV rooted at rootDir.
func NewKV(rootDir string) *KV {
	return &KV{root: filepath.Clean(rootDir)}
}

// EncodeSegment mirrors encodeURIComponent plus the dot-segment guard used by
// the original kv-file.mjs.
func EncodeSegment(s string) string {
	e := url.QueryEscape(s)
	e = strings.ReplaceAll(e, "+", "%20")
	e = strings.ReplaceAll(e, "%21", "!")
	e = strings.ReplaceAll(e, "%2A", "*")
	e = strings.ReplaceAll(e, "%27", "'")
	e = strings.ReplaceAll(e, "%28", "(")
	e = strings.ReplaceAll(e, "%29", ")")
	e = strings.ReplaceAll(e, "%7E", "~")
	if strings.Trim(s, ".") == "" && len(s) > 0 {
		e = strings.ReplaceAll(e, ".", "%2E")
	}
	return e
}

func (k *KV) pathOf(key string) string {
	parts := strings.Split(key, "/")
	enc := make([]string, 0, len(parts))
	for _, p := range parts {
		enc = append(enc, EncodeSegment(p))
	}
	return filepath.Join(append([]string{k.root}, enc...)...)
}

// Get returns the value for key, or ("", false) when it does not exist.
func (k *KV) Get(key string) (string, bool) {
	b, err := os.ReadFile(k.pathOf(key))
	if err != nil {
		return "", false
	}
	return string(b), true
}

// Put stores a value for key.
func (k *KV) Put(key, value string) error {
	k.writeMu.Lock()
	defer k.writeMu.Unlock()
	target := k.pathOf(key)
	if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
		return err
	}
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	tmp := target + ".tmp-" + hex.EncodeToString(b)
	if err := os.WriteFile(tmp, []byte(value), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Delete removes a key (no error when absent).
func (k *KV) Delete(key string) error {
	k.writeMu.Lock()
	defer k.writeMu.Unlock()
	err := os.Remove(k.pathOf(key))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// List returns all keys starting with prefix.
func (k *KV) List(prefix string) ([]string, error) {
	out := []string{}
	root := k.root
	if _, err := os.Stat(root); os.IsNotExist(err) {
		return out, nil
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() || strings.Contains(d.Name(), ".tmp-") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return nil
		}
		parts := strings.Split(rel, string(filepath.Separator))
		for i, part := range parts {
			if decoded, err := url.QueryUnescape(part); err == nil {
				parts[i] = decoded
			}
		}
		key := strings.Join(parts, "/")
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}
