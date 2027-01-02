// csh-api is the Go rewrite of the ClassSoftwareHub API service.
// It mirrors the original Node adapter: listens on 127.0.0.1:8787 by default,
// loads /etc/csh-backend/csh-api.env, and stores state in a pluggable KV.
//
// Storage backends (CSH_KV_BACKEND):
//
//	sqlite (default) — single SQLite DB with WAL, ideal for a single server
//	file             — original file-per-key KV (EdgeOne-era compatibility)
//
// Migration: set CSH_KV_BACKEND=sqlite and CSH_KV_MIGRATE_FROM=<old state dir>
// to import a file-backed state directory on startup.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"classsoftwarehub-backend/internal/api"
	"classsoftwarehub-backend/internal/config"
	"classsoftwarehub-backend/internal/httpkit"
	"classsoftwarehub-backend/internal/store"
)

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (s *statusRecorder) WriteHeader(code int) {
	if s.status == 0 {
		s.status = code
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	n, err := s.ResponseWriter.Write(b)
	s.bytes += n
	return n, err
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusRecorder) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func randomID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func logPath(p string) string {
	// Redact download ticket path like the original server.mjs logPath().
	if strings.HasPrefix(p, "/dl/") {
		return "/dl/[redacted]"
	}
	return p
}

// accessLogger emits csh.log.v1 JSON lines to stdout (systemd → journald).
// Cookie/Authorization/query strings are never logged.
func accessLogger(next http.Handler, mode string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		started := time.Now()
		rid := r.Header.Get("x-request-id")
		if rid == "" {
			rid = randomID()
		}
		r.Header.Set("x-request-id", rid)
		rec := &statusRecorder{ResponseWriter: w}
		defer func() {
			if v := recover(); v != nil {
				stack := string(debug.Stack())
				log.Printf(`{"v":1,"svc":"csh-api","rt":"go","lvl":"error","evt":"panic","rid":%q,"err":%q,"stack":%q}`,
					rid, fmt.Sprint(v), stack)
				if rec.status == 0 {
					rec.Header().Set("content-type", "application/json; charset=utf-8")
					rec.WriteHeader(http.StatusInternalServerError)
					_, _ = rec.Write([]byte(`{"ok":false,"error":"internal error"}`))
				}
			}
			if mode == "off" {
				return
			}
			status := rec.status
			if status == 0 {
				status = 200
			}
			// 降噪默认档：2xx/3xx 且 <800ms 的常规请求不逐条记录（约占历史日志量 98%）；
			// 4xx/5xx、慢请求与敏感路径仍全量记录。CSH_ACCESS_LOG=full 恢复全量。
			if mode != "full" && status < 400 && time.Since(started) < 800*time.Millisecond && !sensitivePath(r.URL.Path) {
				return
			}
			lvl := "info"
			if status >= 500 {
				lvl = "error"
			} else if status >= 400 {
				lvl = "warn"
			}
			line, _ := json.Marshal(map[string]any{
				"v": 1, "ts": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
				"svc": "csh-api", "rt": "go", "lvl": lvl, "evt": "req",
				"rid": rid, "m": r.Method, "p": logPath(r.URL.Path),
				"ip":  httpkit.ClientIP(r),
				"ua":  truncate(r.Header.Get("user-agent"), 300),
				"ref": truncate(r.Header.Get("referer"), 300),
				"st":  status, "ms": time.Since(started).Milliseconds(), "bytes": rec.bytes,
			})
			log.Print(string(line))
		}()
		next.ServeHTTP(rec, r)
	})
}

// sensitivePath：变更/授权/管理类路径即使成功也逐条记录，便于审计回溯。
// 例外：机器高频轮询/摄取（喊话轮询、蜜罐摄取）成功不逐条，失败仍按 4xx/5xx 记录。
func sensitivePath(p string) bool {
	switch p {
	case "/api/announce/poll", "/api/admin/honeypot-intake":
		return false
	}
	for _, pre := range []string{"/api/admin", "/api/submit", "/api/oss-put", "/api/oss-sign",
		"/api/lic", "/api/echocave", "/api/feedback", "/api/announce", "/api/dl-ticket", "/api/contribute"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

func truncate(s string, max int) string {
	if len(s) > max {
		return s[:max]
	}
	return s
}

func main() {
	migrateOnly := flag.Bool("migrate", false, "migrate file KV to SQLite and exit")
	flag.Parse()

	cfg := config.New()
	envFile := os.Getenv("CSH_ENV_FILE")
	if envFile == "" {
		envFile = "/etc/csh-backend/csh-api.env"
	}
	if err := cfg.LoadEnvFile(envFile); err != nil {
		log.Printf("csh-api: env file %s: %v", envFile, err)
	}

	port := cfg.Int("PORT", 8787)
	host := cfg.Get("HOST", "127.0.0.1")
	stateDir := cfg.Get("CSH_STATE_DIR", "/var/lib/csh-backend/csh-api/state")
	maxBody := int64(cfg.Int("CSH_MAX_BODY_BYTES", 16<<20))
	backend := strings.ToLower(strings.TrimSpace(cfg.Get("CSH_KV_BACKEND", "sqlite")))
	dbPath := cfg.Get("CSH_SQLITE_PATH", filepath.Join(filepath.Dir(stateDir), "state.db"))

	var kv store.KVStore
	var sdb *store.SQLiteKV
	if backend == "sqlite" {
		var err error
		sdb, err = store.NewSQLiteKV(dbPath)
		if err != nil {
			log.Fatalf("csh-api: open sqlite %s: %v", dbPath, err)
		}
		migrateFrom := cfg.Get("CSH_KV_MIGRATE_FROM", "")
		if migrateFrom != "" {
			n, err := sdb.MigrateFromDir(migrateFrom)
			if err != nil {
				log.Fatalf("csh-api: migrate from %s: %v", migrateFrom, err)
			}
			log.Printf("csh-api: migrated %d keys from %s to %s", n, migrateFrom, dbPath)
		}
		if *migrateOnly {
			_ = sdb.Close()
			log.Printf("csh-api: migration complete, exiting")
			return
		}
		kv = sdb
		log.Printf("csh-api: storage=sqlite path=%s", dbPath)
	} else {
		kv = store.NewKV(stateDir)
		log.Printf("csh-api: storage=file dir=%s", stateDir)
	}

	// Tuned connection pool: keep connections alive to OSS / GitHub / relay.
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}

	app := &api.App{
		Cfg: cfg,
		KV:  kv,
		HTTPClient: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}
	if n := api.MigrateLegacyFileRegistry(app); n > 0 {
		log.Printf("csh-api: migrated %d legacy gate:files:<key> records into gate:files", n)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// /healthz is answered by the adapter, before any business handler.
		if r.URL.Path == "/healthz" {
			w.Header().Set("content-type", "application/json; charset=utf-8")
			w.Header().Set("cache-control", "no-store")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "service": "csh-api", "time": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
			})
			return
		}
		// Body size limit mirrors the adapter's 413 behavior.
		// 例外：/api/oss-put 是流式上传通道（handler 按 key 前缀自行限长：
		// icon 1MB / preview 5MB / upload 最高 2.5GB），不套用通用上限，
		// 否则大文件上传会被 16MB 的 413 拦截。
		ossPut := r.Method == http.MethodPut && r.URL.Path == "/api/oss-put"
		if !ossPut {
			// 拒绝未知长度的分块请求体，避免绕过 Content-Length 闸门造成缓冲内存放大。
			if r.ContentLength < 0 && r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
				w.Header().Set("content-type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusLengthRequired)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "length required"})
				return
			}
			// 大请求体并发闸门：满员直接 429，排空后放行后续请求。
			if r.ContentLength > 1<<20 {
				select {
				case api.LargeBodyGate <- struct{}{}:
					defer func() { <-api.LargeBodyGate }()
				default:
					w.Header().Set("content-type", "application/json; charset=utf-8")
					w.WriteHeader(http.StatusTooManyRequests)
					_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "服务器繁忙，请稍后重试"})
					return
				}
			}
			if r.ContentLength > maxBody {
				w.Header().Set("content-type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "request body too large"})
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		}
		app.ServeHTTP(w, r)
	})

	// CSH_ACCESS_LOG：0=关闭，full=全量，其余（默认）=降噪采样档。
	accessLogMode := "sampled"
	switch m := cfg.Get("CSH_ACCESS_LOG", "1"); m {
	case "0", "off", "false":
		accessLogMode = "off"
	case "full":
		accessLogMode = "full"
	}
	srv := &http.Server{
		Addr:              host + ":" + itoa(port),
		Handler:           accessLogger(handler, accessLogMode),
		ReadHeaderTimeout: 65 * time.Second,
		ReadTimeout:       120 * time.Second,
		WriteTimeout:      0, // /api/dl streams large files, must not be cut off
		IdleTimeout:       5 * time.Second,
	}

	// Periodic WAL checkpoint so backups see a compact, consistent single file.
	var checkpointCancel context.CancelFunc
	if sdb != nil {
		var cpCtx context.Context
		cpCtx, checkpointCancel = context.WithCancel(context.Background())
		go func() {
			ticker := time.NewTicker(10 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if err := sdb.Checkpoint(); err != nil {
						log.Printf("csh-api: sqlite checkpoint: %v", err)
					}
				case <-cpCtx.Done():
					return
				}
			}
		}()
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("csh-api listening on http://%s", srv.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err := <-errCh:
		log.Fatalf("csh-api: %v", err)
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		log.Printf("csh-api: shutdown: %v", err)
	}
	if checkpointCancel != nil {
		checkpointCancel()
	}
	if sdb != nil {
		if err := sdb.Close(); err != nil {
			log.Printf("csh-api: sqlite close: %v", err)
		}
	}
	log.Println("csh-api stopped")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
