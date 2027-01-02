// csh-stats is the Go rewrite of the ClassSoftwareHub visit statistics service.
// It is interface-identical to the original Node stats/server.mjs:
//
//	GET  /api/hit?host=&page=&_=    count a PV and return {pv,uv,online}
//	GET  /api/stats                 read-only stats
//	GET  /api/gh/repos/<owner>/<repo>[/releases[/<id>]]  GitHub API proxy (restricted, server-side token)
//	GET  /                          read-only dashboard
//	GET  /healthz                   health check
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"classsoftwarehub-backend/internal/config"
)

const (
	v1 = 1
)

// 仅允许前端实际使用的 GitHub API 路径，防止服务端令牌被用于任意 GitHub GET 接口
// （如 /user、/search、其它仓库内容、rate_limit 探测）。
var ghProxyPathRe = regexp.MustCompile(`^repos/[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+(?:/releases(?:/[0-9]+)?)?$`)
var visitorIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

type visitor struct {
	First int64 `json:"first"`
	Last  int64 `json:"last"`
}

type dayStat struct {
	PV int64 `json:"pv"`
}

type dbData struct {
	V        int                 `json:"v"`
	TotalPv  int64               `json:"totalPv"`
	Visitors map[string]*visitor `json:"visitors"`
	Recent   map[string]int64    `json:"recent"`
	Pages    map[string]int64    `json:"pages"`
	Hosts    map[string]int64    `json:"hosts"`
	Days     map[string]*dayStat `json:"days"`
}

func newDB() *dbData {
	return &dbData{V: 1, Visitors: map[string]*visitor{}, Recent: map[string]int64{},
		Pages: map[string]int64{}, Hosts: map[string]int64{}, Days: map[string]*dayStat{}}
}

type statsServer struct {
	cfg          *config.Config
	db           *dbData
	mu           sync.RWMutex
	dataDir      string
	dbFile       string
	cookieName   string
	cookieSecure bool
	onlineWindow time.Duration
	maxVisitors  int
	maxPages     int
	maxDays      int
	saveDebounce time.Duration
	githubToken  string
	githubAPI    string
	allowedOrigs []string
	allowedHosts []string
	httpClient   *http.Client

	saveMu    sync.Mutex
	dirty     bool
	saveTimer *time.Timer
}

func main() {
	cfg := config.New()
	envFile := os.Getenv("STATS_ENV_FILE")
	if envFile == "" {
		envFile = "/etc/csh-backend/stats.env"
	}
	if err := cfg.LoadEnvFile(envFile); err != nil {
		fmt.Fprintf(os.Stderr, "[stats] env file: %v\n", err)
	}

	s := &statsServer{
		cfg:          cfg,
		dataDir:      cfg.Get("DATA_DIR", "/var/lib/csh-backend/stats"),
		cookieName:   cfg.Get("COOKIE_NAME", "csh_vid"),
		cookieSecure: cfg.Get("COOKIE_SECURE", "1") != "0",
		onlineWindow: time.Duration(max(60, cfg.Int("ONLINE_WINDOW_SEC", 300))) * time.Second,
		maxVisitors:  max(1000, cfg.Int("MAX_VISITORS", 300000)),
		maxPages:     max(100, cfg.Int("MAX_PAGES", 5000)),
		maxDays:      max(7, cfg.Int("MAX_DAYS", 120)),
		saveDebounce: time.Duration(max(250, cfg.Int("SAVE_DEBOUNCE_MS", 3000))) * time.Millisecond,
		githubToken:  cfg.Get("GITHUB_TOKEN", ""),
		githubAPI:    cfg.Get("GITHUB_API", "https://api.github.com"),
		allowedOrigs: splitCSV(cfg.Get("ALLOWED_ORIGINS", "https://classsoftwarehub.cn,https://www.classsoftwarehub.cn,http://localhost:5173")),
		allowedHosts: splitCSVLower(cfg.Get("ALLOWED_HOSTS", "classsoftwarehub.cn,www.classsoftwarehub.cn,classsoftwarehub.us.ci,classsoftwarehub.132614.xyz,classsoftwarehub.xfane.com,localhost,127.0.0.1")),
		httpClient:   &http.Client{Timeout: 20 * time.Second},
	}
	s.dbFile = filepath.Join(s.dataDir, "stats.json")
	s.loadDB()
	s.prune(time.Now().UnixMilli())
	if err := os.MkdirAll(s.dataDir, 0o750); err != nil {
		fmt.Fprintf(os.Stderr, "[stats] mkdir: %v\n", err)
	}

	port := cfg.Int("PORT", 8788)
	host := cfg.Get("HOST", "127.0.0.1")
	srv := &http.Server{
		Addr:              host + ":" + strconv.Itoa(port),
		Handler:           http.HandlerFunc(s.serveHTTP),
		ReadHeaderTimeout: 65 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       5 * time.Second,
	}
	go func() {
		fmt.Printf("[stats] listening on http://%s data=%s\n", srv.Addr, s.dataDir)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			fmt.Fprintf(os.Stderr, "[stats] %v\n", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "[stats] shutdown: %v\n", err)
	}
	if s.saveTimer != nil {
		s.saveTimer.Stop()
	}
	s.saveNow()
}

func (s *statsServer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.URL.String())
	if err != nil {
		s.sendJSON(w, r, 400, errBody("bad request"), nil)
		return
	}
	if r.Method == http.MethodOptions {
		for k, v := range s.corsHeaders(r) {
			w.Header().Set(k, v)
		}
		w.WriteHeader(204)
		return
	}
	switch {
	case u.Path == "/healthz":
		s.sendJSON(w, r, 200, map[string]any{"ok": true, "service": "stats", "time": time.Now().UTC().Format("2006-01-02T15:04:05.000Z")}, nil)
	case u.Path == "/api/hit" && (r.Method == http.MethodGet || r.Method == http.MethodPost):
		payload, headers := s.recordHit(r, u)
		s.sendJSON(w, r, 200, payload, headers)
	case u.Path == "/api/stats" && r.Method == http.MethodGet:
		s.mu.Lock()
		s.prune(time.Now().UnixMilli())
		p := s.statsPayload()
		s.mu.Unlock()
		s.sendJSON(w, r, 200, p, nil)
	case strings.HasPrefix(u.Path, "/api/gh/") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		s.proxyGithub(w, r, u)
	case u.Path == "/" && r.Method == http.MethodGet:
		s.mu.Lock()
		s.prune(time.Now().UnixMilli())
		page := s.dashboardHTML()
		s.mu.Unlock()
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, page)
	default:
		s.sendJSON(w, r, 404, errBody("not found"), nil)
	}
}

func (s *statsServer) corsHeaders(r *http.Request) map[string]string {
	origin := r.Header.Get("Origin")
	allowed := contains(s.allowedOrigs, "*") || (origin != "" && contains(s.allowedOrigs, origin))
	if !allowed {
		return map[string]string{}
	}
	return map[string]string{
		"access-control-allow-origin":      origin,
		"access-control-allow-credentials": "true",
		"access-control-allow-methods":     "GET, OPTIONS",
		"access-control-allow-headers":     "Content-Type",
		"access-control-max-age":           "86400",
		"vary":                             "Origin",
	}
}

func (s *statsServer) sendJSON(w http.ResponseWriter, r *http.Request, status int, payload any, extra map[string]string) {
	w.Header().Set("content-type", "application/json; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	for k, v := range s.corsHeaders(r) {
		w.Header().Set(k, v)
	}
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *statsServer) statsPayload() map[string]any {
	return map[string]any{
		"pv":     s.db.TotalPv,
		"uv":     len(s.db.Visitors),
		"online": len(s.db.Recent),
	}
}

func (s *statsServer) getVisitor(r *http.Request) (string, bool) {
	cookies := r.Header.Get("Cookie")
	for _, part := range strings.Split(cookies, ";") {
		i := strings.IndexByte(part, '=')
		if i <= 0 {
			continue
		}
		if strings.TrimSpace(part[:i]) == s.cookieName {
			val := strings.TrimSpace(part[i+1:])
			if visitorIDRe.MatchString(val) {
				return val, false
			}
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), true
}

func (s *statsServer) recordHit(r *http.Request, u *url.URL) (map[string]any, map[string]string) {
	now := time.Now().UnixMilli()
	host := cleanText(u.Query().Get("host"), 120)
	if host == "" {
		host = r.Host
	}
	host = strings.ToLower(host)
	page := cleanText(u.Query().Get("page"), 200)
	if page == "" {
		page = "/"
	}
	id, fresh := s.getVisitor(r)
	headers := map[string]string{}
	if fresh {
		maxAge := 365 * 24 * 3600
		secure := ""
		if s.cookieSecure {
			secure = "; Secure"
		}
		headers["set-cookie"] = fmt.Sprintf("%s=%s; Max-Age=%d; Path=/; HttpOnly; SameSite=None%s", s.cookieName, id, maxAge, secure)
	}
	hostAllowed := len(s.allowedHosts) == 0 || contains(s.allowedHosts, host)
	s.mu.Lock()
	if hostAllowed {
		s.db.TotalPv++
		if v, ok := s.db.Visitors[id]; ok {
			v.Last = now
		} else {
			s.db.Visitors[id] = &visitor{First: now, Last: now}
		}
		s.db.Recent[id] = now
		pk := host + "|" + page
		s.db.Pages[pk]++
		s.db.Hosts[host]++
		day := time.UnixMilli(now).UTC().Format("2006-01-02")
		if s.db.Days[day] == nil {
			s.db.Days[day] = &dayStat{}
		}
		s.db.Days[day].PV++
		s.prune(now)
		s.scheduleSave()
	}
	p := s.statsPayload()
	s.mu.Unlock()
	return p, headers
}

func (s *statsServer) prune(now int64) {
	window := s.onlineWindow.Milliseconds()
	for id, ts := range s.db.Recent {
		if now-ts > window {
			delete(s.db.Recent, id)
		}
	}
	if len(s.db.Visitors) > s.maxVisitors {
		ids := make([]string, 0, len(s.db.Visitors))
		for id := range s.db.Visitors {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool {
			a, b := int64(0), int64(0)
			if v := s.db.Visitors[ids[i]]; v != nil {
				a = v.Last
			}
			if v := s.db.Visitors[ids[j]]; v != nil {
				b = v.Last
			}
			return a < b
		})
		for _, id := range ids[:len(ids)-s.maxVisitors] {
			delete(s.db.Visitors, id)
		}
	}
	if len(s.db.Pages) > s.maxPages {
		type kv struct {
			k string
			n int64
		}
		items := make([]kv, 0, len(s.db.Pages))
		for k, n := range s.db.Pages {
			items = append(items, kv{k, n})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].n > items[j].n })
		s.db.Pages = map[string]int64{}
		for _, item := range items[:s.maxPages] {
			s.db.Pages[item.k] = item.n
		}
	}
	days := make([]string, 0, len(s.db.Days))
	for day := range s.db.Days {
		days = append(days, day)
	}
	sort.Strings(days)
	if len(days) > s.maxDays {
		for _, day := range days[:len(days)-s.maxDays] {
			delete(s.db.Days, day)
		}
	}
}

func (s *statsServer) loadDB() {
	if s.db == nil {
		s.db = newDB()
	}
	b, err := os.ReadFile(s.dbFile)
	if err != nil {
		return
	}
	var parsed dbData
	if err := json.Unmarshal(b, &parsed); err != nil || parsed.V != 1 {
		backup := s.dbFile + ".corrupt-" + strconv.FormatInt(time.Now().UnixMilli(), 10)
		_ = os.WriteFile(backup, b, 0o600)
		fmt.Fprintf(os.Stderr, "[stats] failed to read %s, starting empty (backup: %s)\n", s.dbFile, backup)
		return
	}
	s.db = &parsed
	if s.db.Visitors == nil {
		s.db.Visitors = map[string]*visitor{}
	}
	if s.db.Recent == nil {
		s.db.Recent = map[string]int64{}
	}
	if s.db.Pages == nil {
		s.db.Pages = map[string]int64{}
	}
	if s.db.Hosts == nil {
		s.db.Hosts = map[string]int64{}
	}
	if s.db.Days == nil {
		s.db.Days = map[string]*dayStat{}
	}
}

func (s *statsServer) scheduleSave() {
	s.saveMu.Lock()
	s.dirty = true
	if s.saveTimer != nil {
		s.saveMu.Unlock()
		return
	}
	s.saveTimer = time.AfterFunc(s.saveDebounce, func() {
		s.saveMu.Lock()
		s.saveTimer = nil
		dirty := s.dirty
		s.saveMu.Unlock()
		if dirty {
			s.saveNow()
		}
	})
	s.saveMu.Unlock()
}

func (s *statsServer) saveNow() {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.RLock()
	b, _ := json.Marshal(s.db)
	s.mu.RUnlock()
	tmp := s.dbFile + ".tmp-" + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	if err := os.Rename(tmp, s.dbFile); err != nil {
		return
	}
	s.dirty = false
}

func (s *statsServer) proxyGithub(w http.ResponseWriter, r *http.Request, u *url.URL) {
	rest := strings.TrimPrefix(u.Path, "/api/gh/")
	if rest == "" || strings.Contains(rest, "..") || !ghProxyPathRe.MatchString(rest) {
		s.sendJSON(w, r, 400, errBody("invalid github api path"), nil)
		return
	}
	target := strings.TrimRight(s.githubAPI, "/") + "/" + rest
	if u.RawQuery != "" {
		target += "?" + u.RawQuery
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	if err != nil {
		s.sendJSON(w, r, 502, errBody("github upstream unavailable"), nil)
		return
	}
	req.Header.Set("accept", "application/vnd.github+json")
	req.Header.Set("user-agent", "csh-backend-stats")
	req.Header.Set("x-github-api-version", "2022-11-28")
	if s.githubToken != "" {
		req.Header.Set("authorization", "Bearer "+s.githubToken)
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		s.sendJSON(w, r, 502, errBody("github upstream unavailable"), nil)
		return
	}
	defer resp.Body.Close()
	ct := resp.Header.Get("content-type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	for k, v := range s.corsHeaders(r) {
		w.Header().Set(k, v)
	}
	w.Header().Set("content-type", ct)
	w.Header().Set("cache-control", "no-store")
	for _, name := range []string{"link", "x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset", "x-ratelimit-used", "x-ratelimit-resource"} {
		if v := resp.Header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (s *statsServer) dashboardHTML() string {
	stats := s.statsPayload()
	type pageKV struct {
		k string
		n int64
	}
	pages := make([]pageKV, 0, len(s.db.Pages))
	for k, n := range s.db.Pages {
		pages = append(pages, pageKV{k, n})
	}
	sort.Slice(pages, func(i, j int) bool { return pages[i].n > pages[j].n })
	if len(pages) > 20 {
		pages = pages[:20]
	}
	days := make([]string, 0, len(s.db.Days))
	for d := range s.db.Days {
		days = append(days, d)
	}
	sort.Strings(days)
	if len(days) > 14 {
		days = days[len(days)-14:]
	}
	var rows strings.Builder
	for _, p := range pages {
		rows.WriteString("<tr><td class=\"mono\">" + html.EscapeString(p.k) + "</td><td>" + strconv.FormatInt(p.n, 10) + "</td></tr>")
	}
	if rows.Len() == 0 {
		rows.WriteString("<tr><td colspan=\"2\">暂无数据</td></tr>")
	}
	return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"/><meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>ClassSoftwareHub · 访问统计</title>
<style>
body{font-family:system-ui,"Microsoft YaHei",sans-serif;margin:0;background:#f6f7f9;color:#1c1e21}
main{max-width:820px;margin:0 auto;padding:32px 16px}
h1{font-size:20px;margin:0 0 18px}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:18px}
.card{background:#fff;border-radius:12px;padding:16px;box-shadow:0 1px 4px rgba(0,0,0,.06)}
.num{font-size:28px;font-weight:700}.label{color:#888;font-size:13px;margin-top:4px}
table{width:100%;border-collapse:collapse;background:#fff;border-radius:12px;overflow:hidden;box-shadow:0 1px 4px rgba(0,0,0,.06)}
th,td{padding:9px 12px;font-size:13px;text-align:left;border-top:1px solid #f0f0f0}th{color:#888;font-weight:600}
.mono{font-family:Consolas,monospace;color:#555}
</style></head><body><main>
<h1>ClassSoftwareHub · 访问统计</h1>
<div class="cards">
<div class="card"><div class="num">` + fmt.Sprint(stats["pv"]) + `</div><div class="label">总浏览量 PV</div></div>
<div class="card"><div class="num">` + fmt.Sprint(stats["uv"]) + `</div><div class="label">访客数 UV</div></div>
<div class="card"><div class="num">` + fmt.Sprint(stats["online"]) + `</div><div class="label">在线（5 分钟）</div></div>
</div>
<table><thead><tr><th>页面</th><th>浏览量</th></tr></thead><tbody>` + rows.String() + `</tbody></table>
<p style="color:#888;font-size:12px;margin-top:14px">仅聚合计数；不存储 IP、UA 或访问明细。最近 ` + strconv.Itoa(len(days)) + ` 天有记录。</p>
</main></body></html>`
}

func cleanText(v string, max int) string {
	v = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, v)
	if len(v) > max {
		return v[:max]
	}
	return v
}

func splitCSV(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func splitCSVLower(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if p = strings.ToLower(strings.TrimSpace(p)); p != "" {
			out = append(out, p)
		}
	}
	return out
}
func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}
func errBody(msg string) map[string]any { return map[string]any{"error": msg} }
