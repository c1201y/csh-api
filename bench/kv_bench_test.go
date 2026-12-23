// Package bench benchmarks the file-backed KV store against SQLite.
// Run with: go test -bench=. -benchmem ./bench -run '^$' -args <testdir>
package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"classsoftwarehub-backend/internal/store"
)

// benchFileKV measures the current file-based KV.
func BenchmarkFileKV(b *testing.B) {
	dir := filepath.Join(os.TempDir(), "csh-kv-bench")
	os.RemoveAll(dir)
	kv := store.NewKV(dir)

	// Seed some keys to mimic a realistic state directory.
	for i := 0; i < 500; i++ {
		_ = kv.Put(fmt.Sprintf("gate:day:2026-12-%02d", i%28), `{"ok":1,"fail":0}`)
	}

	b.Run("Get", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = kv.Get("gate:day:2026-12-01")
		}
	})
	b.Run("Put", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = kv.Put(fmt.Sprintf("bench:key:%d", i), `{"v":1,"data":"hello world"}`)
		}
	})
	b.Run("List", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_, _ = kv.List("gate:day:")
		}
	})
}
