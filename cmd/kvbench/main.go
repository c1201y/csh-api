// kvbench measures file-KV vs SQLite-KV performance with realistic workloads.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"classsoftwarehub-backend/internal/store"
)

const (
	seedKeys = 6000
	iters    = 20000
)

func main() {
	base := filepath.Join(os.TempDir(), "csh-kvbench")
	os.RemoveAll(base)
	os.MkdirAll(base, 0o755)

	fmt.Println("ClassSoftwareHub KV storage benchmark")
	fmt.Printf("seed=%d keys, iters=%d\n\n", seedKeys, iters)

	// ---------- file KV ----------
	dir := filepath.Join(base, "file")
	fkv := store.NewKV(dir)
	seed(fkv, dir, "file")

	// ---------- SQLite KV ----------
	dbPath := filepath.Join(base, "sqlite", "state.db")
	os.MkdirAll(filepath.Dir(dbPath), 0o755)
	sdb, err := store.NewSQLiteKV(dbPath)
	if err != nil {
		panic(err)
	}
	seed(sdb, filepath.Dir(dbPath), "sqlite")

	// ---------- benchmarks ----------
	fGet := benchGet(fkv, iters)
	sGet := benchGet(sdb, iters)
	fPut := benchPut(fkv, iters, "file")
	sPut := benchPut(sdb, iters, "sqlite")
	fList := benchList(fkv, 200)
	sList := benchList(sdb, 200)

	fmt.Printf("%-12s %14s %14s %10s\n", "operation", "file-KV", "SQLite", "speedup")
	fmt.Println("----------------------------------------------------------------")
	printRow("Get", fGet, sGet)
	printRow("Put", fPut, sPut)
	printRow("List(prefix)", fList, sList)

	// migration timing
	migDir := filepath.Join(base, "migrate-file")
	mkv := store.NewKV(migDir)
	seed(mkv, migDir, "migrate")
	migDB := filepath.Join(base, "migrate.db")
	msdb, _ := store.NewSQLiteKV(migDB)
	t0 := time.Now()
	n, err := msdb.MigrateFromDir(migDir)
	dt := time.Since(t0)
	fmt.Printf("\nMigrate %d keys from file->SQLite: %v (%v)\n", n, dt, err)
}

func seed(kv store.KVStore, dir, label string) {
	t0 := time.Now()
	for i := 0; i < seedKeys; i++ {
		key := fmt.Sprintf("gate:day:2026-%02d-%04d", i%12+1, i)
		_ = kv.Put(key, `{"ok":1,"fail":0,"probes":3,"msSum":120}`)
	}
	fmt.Printf("seed %-8s %d keys in %v\n", label, seedKeys, time.Since(t0))
}

func benchGet(kv store.KVStore, n int) time.Duration {
	key := "gate:day:2026-01-0000"
	t0 := time.Now()
	for i := 0; i < n; i++ {
		_, _ = kv.Get(key)
	}
	return time.Since(t0)
}

func benchPut(kv store.KVStore, n int, prefix string) time.Duration {
	t0 := time.Now()
	for i := 0; i < n; i++ {
		_ = kv.Put(fmt.Sprintf("%s:bench:%d", prefix, i), `{"v":1,"data":"hello world"}`)
	}
	return time.Since(t0)
}

func benchList(kv store.KVStore, n int) time.Duration {
	t0 := time.Now()
	for i := 0; i < n; i++ {
		_, _ = kv.List("gate:day:")
	}
	return time.Since(t0)
}

func printRow(name string, a, b time.Duration) {
	pa := float64(a.Nanoseconds()) / float64(iters)
	if name == "List(prefix)" {
		pa = float64(a.Nanoseconds()) / 200
	}
	pb := float64(b.Nanoseconds()) / float64(iters)
	if name == "List(prefix)" {
		pb = float64(b.Nanoseconds()) / 200
	}
	speed := pa / pb
	fmt.Printf("%-12s %11.2f us %11.2f us %8.1fx\n", name, pa/1000, pb/1000, speed)
}
