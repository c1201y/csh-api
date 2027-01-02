package api

// Full /api/status implementation (spec-core.md §10). The original Node
// service used a DL_GATE stub for registry ops; here the KV is embedded in
// App, so registry ops are implemented directly against App.KV.

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	statusProbeMS     = 15000
	statusHitWindowMS = 60000
	statusHitLimit    = 30
	probeFailStreak   = 3
	probeOKStreak     = 2
	healthKeepDays    = 120
	statusHTTPTimeout = 3 * time.Second
)

// ---------------------------------------------------------------------------
// State (package-level, lazily initialized from the App).
// ---------------------------------------------------------------------------

var (
	statusMu       sync.Mutex
	statusHits     = map[string]*statusHitBucket{}
	statusLastGood *statusGood
	statusProbes   = map[string]*statusProbeState{
		"oss":       {},
		"githubApi": {},
	}
	statusAuxMu       sync.Mutex
	statusHistCache   struct{ at int64; days int; data map[string]any }
	statusActCache    struct{ at int64; days int; data map[string]any }
	statusRelayCache  struct{ at int64; val any }
)

type statusHitBucket struct {
	start int64
	n     int
}

type statusGood struct {
	data map[string]any
	at   int64
	code int
}

type statusProbeState struct {
	fail int
	ok   int
	down bool
}

// ---------------------------------------------------------------------------
// KV helpers (status* prefix to avoid collisions).
// ---------------------------------------------------------------------------

func (a *App) statusKvJSON(key string) map[string]any {
	if a.KV == nil {
		return nil
	}
	s, ok := a.KV.Get(key)
	if !ok || s == "" {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(s), &v) != nil {
		return nil
	}
	return v
}

func (a *App) statusKvSave(key string, value map[string]any) error {
	if a.KV == nil {
		return fmt.Errorf("no kv")
	}
	b, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return a.KV.Put(key, string(b))
}

// statusDayKey returns the UTC+8 day string for a millisecond timestamp.
func statusDayKey(ms int64) string {
	return time.UnixMilli(ms).Add(8 * time.Hour).UTC().Format("2006-01-02")
}

// ---------------------------------------------------------------------------
// Config helpers.
// ---------------------------------------------------------------------------

func statusSetting(a *App, key string, fallback any) any {
	if rec := a.statusKvJSON("cfg:settings"); rec != nil {
		if v, ok := rec["v"].(map[string]any); ok {
			if raw, exists := v[key]; exists {
				return raw
			}
		}
	}
	return fallback
}

func statusSettingBool(a *App, key string, fallback bool) bool {
	v := statusSetting(a, key, fallback)
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return strings.EqualFold(x, "true") || x == "1"
	case float64:
		return x != 0
	}
	return fallback
}

func statusSettingStr(a *App, key, fallback string) string {
	if v := statusSetting(a, key, fallback); v != nil {
		switch x := v.(type) {
		case string:
			return x
		case bool:
			return strconv.FormatBool(x)
		case float64:
			return strconv.FormatFloat(x, 'f', -1, 64)
		}
	}
	return fallback
}

func statusAdminReady(a *App) bool {
	secret := a.Cfg.Get("CSH_ADMIN_SESSION_SECRET", "")
	licenseSecret := a.Cfg.Get("CSH_LICENSE_SECRET", "")
	pass := a.Cfg.Get("CSH_ADMIN_PASS", "")
	passSHA := a.Cfg.Get("CSH_ADMIN_PASS_SHA256", "")
	return (secret != "" || licenseSecret != "") && (pass != "" || passSHA != "")
}

func statusAdminUser(a *App) string {
	u := strings.TrimSpace(a.Cfg.Get("CSH_ADMIN_USER", "admin"))
	if len([]rune(u)) > 64 {
		u = truncateRunes(u, 64)
	}
	if u == "" {
		return "admin"
	}
	return u
}

func statusLicEnforce(a *App) bool {
	if rec := a.statusKvJSON("cfg:settings"); rec != nil {
		if v, ok := rec["v"].(map[string]any); ok {
			if raw, exists := v["licEnforce"]; exists {
				if b, ok := raw.(bool); ok {
					if b {
						return true
					}
					at := statusParseTime(statusSettingStr(a, "licEnforceAt", ""))
					return at > 0 && time.Now().UnixMilli() >= at
				}
			}
		}
	}
	if strings.EqualFold(a.Cfg.Get("CSH_LIC_ENFORCE", ""), "true") {
		return true
	}
	at := statusParseTime(a.Cfg.Get("CSH_LIC_ENFORCE_AT", ""))
	return at > 0 && time.Now().UnixMilli() >= at
}

func statusParseTime(s string) int64 {
	if s == "" {
		return 0
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return 0
	}
	return t.UnixMilli()
}

// ---------------------------------------------------------------------------
// Rate limit & anti-flap.
// ---------------------------------------------------------------------------

func statusIPOf(c *RequestContext) string {
	if c.IP != "" {
		return c.IP
	}
	if real := strings.TrimSpace(c.R.Header.Get("x-real-ip")); real != "" {
		return real
	}
	return "local"
}

func statusHitOK(c *RequestContext) bool {
	now := time.Now().UnixMilli()
	ip := statusIPOf(c)
	statusMu.Lock()
	defer statusMu.Unlock()
	if len(statusHits) > 2000 {
		for k, b := range statusHits {
			if now-b.start > statusHitWindowMS {
				delete(statusHits, k)
			}
		}
		// Hard cap: a burst of >2000 distinct IPs within one minute must not
		// grow the map without bound on a long-running server.
		if len(statusHits) > 5000 {
			for k := range statusHits {
				delete(statusHits, k)
				if len(statusHits) <= 2000 {
					break
				}
			}
		}
	}
	b := statusHits[ip]
	if b == nil || now-b.start > statusHitWindowMS {
		b = &statusHitBucket{start: now}
		statusHits[ip] = b
	}
	b.n++
	return b.n <= statusHitLimit
}

func probeJudged(name string, raw bool) bool {
	statusMu.Lock()
	defer statusMu.Unlock()
	s := statusProbes[name]
	if s == nil {
		s = &statusProbeState{}
		statusProbes[name] = s
	}
	if raw {
		s.fail = 0
		s.ok++
		if s.ok >= probeOKStreak {
			s.down = false
		}
	} else {
		s.ok = 0
		s.fail++
		if s.fail >= probeFailStreak {
			s.down = true
		}
	}
	return !s.down
}

// ---------------------------------------------------------------------------
// Probes.
// ---------------------------------------------------------------------------

func (a *App) httpClient() *http.Client {
	if a.HTTPClient != nil {
		return a.HTTPClient
	}
	return &http.Client{Timeout: statusHTTPTimeout}
}

func (a *App) statusDoGet(rawURL string, headers map[string]string) (int, []byte, error) {
	client := a.httpClient()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, body, nil
}

// statusRelayList attempts the relay ?list endpoint. Returns nil on failure.
func (a *App) statusRelayList() map[string]any {
	host := strings.TrimSpace(a.Cfg.Get("RELAY_HOST", ""))
	token := strings.TrimSpace(a.Cfg.Get("RELAY_TOKEN", ""))
	if host == "" || token == "" {
		return nil
	}
	scheme := strings.TrimSpace(a.Cfg.Get("RELAY_SCHEME", ""))
	if scheme == "" {
		scheme = "http"
	}
	port := a.Cfg.Int("RELAY_PORT", 8091)
	rawURL := scheme + "://" + host + ":" + strconv.Itoa(port) + "/?list"
	code, body, err := a.statusDoGet(rawURL, map[string]string{"X-Api-Key": token})
	if err != nil || code < 200 || code >= 300 {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(body, &out) != nil {
		return nil
	}
	return out
}

// statusOSSList attempts OSS V4 signed list (up to 20 pages of 1000 keys).
func (a *App) statusOSSList() map[string]any {
	all := []any{}
	marker := ""
	for page := 0; page < 20; page++ {
		extra := map[string]string{"list-type": "2", "max-keys": "1000"}
		if marker != "" {
			extra["marker"] = marker
		}
		u := ossSignedUrl(a.Cfg, "GET", "", extra, time.Now())
		code, body, err := a.statusDoGet(u, nil)
		if err != nil || code < 200 || code >= 300 {
			return nil
		}
		// XML decoding via a small string helper.
		keys, truncated, next := statusParseListXML(string(body))
		if len(keys) == 0 && !truncated {
			// Empty bucket: valid result.
			return map[string]any{"objects": all}
		}
		for _, k := range keys {
			all = append(all, k)
		}
		if !truncated || next == "" {
			break
		}
		marker = next
	}
	return map[string]any{"objects": all}
}

// statusParseListXML extracts <Key> values and pagination flags without
// requiring an XML package (keeps imports small and is robust to namespaces).
func statusParseListXML(s string) ([]string, bool, string) {
	keys := []string{}
	pos := 0
	for {
		i := strings.Index(s[pos:], "<Key>")
		if i < 0 {
			break
		}
		start := pos + i + len("<Key>")
		j := strings.Index(s[start:], "</Key>")
		if j < 0 {
			break
		}
		keys = append(keys, s[start:start+j])
		pos = start + j + len("</Key>")
	}
	truncated := strings.Contains(s, "<IsTruncated>true</IsTruncated>")
	next := ""
	if i := strings.Index(s, "<NextMarker>"); i >= 0 {
		start := i + len("<NextMarker>")
		if j := strings.Index(s[start:], "</NextMarker>"); j >= 0 {
			next = s[start : start+j]
		}
	}
	return keys, truncated, next
}

func (a *App) statusProbeData() map[string]any {
	a.mu.RLock()
	if a.statusProbe != nil && time.Now().UnixMilli()-a.statusProbe.at < statusProbeMS {
		cached := a.statusProbe.data
		a.mu.RUnlock()
		return cached
	}
	a.mu.RUnlock()

	data := map[string]any{
		"oss": false, "ossFiles": nil, "ossObjects": 0,
		"ossProbeMs": 0, "githubApi": false,
	}
	t0 := time.Now().UnixMilli()
	var l map[string]any
	var code int
	var ghErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer func() { _ = recover() }()
		l = a.statusRelayList()
		if l == nil {
			l = a.statusOSSList()
		}
	}()
	go func() {
		defer wg.Done()
		code, _, ghErr = a.statusDoGet("https://api.github.com/rate_limit", map[string]string{"User-Agent": "csh-status"})
	}()
	wg.Wait()
	data["oss"] = l != nil
	data["ossProbeMs"] = time.Now().UnixMilli() - t0
	if l != nil {
		if objs, ok := l["objects"].([]any); ok {
			data["ossObjects"] = len(objs)
			data["ossFiles"] = len(objs)
		}
	}
	data["githubApi"] = ghErr == nil && code >= 200 && code < 300

	a.mu.Lock()
	a.statusProbe = &statusProbeCache{at: time.Now().UnixMilli(), data: data}
	a.mu.Unlock()
	return data
}

// ---------------------------------------------------------------------------
// Daily health record / history / activity.
// ---------------------------------------------------------------------------

func healthState(rec map[string]any) string {
	if rec == nil || annInt64(rec["probes"]) == 0 {
		return "nodata"
	}
	svcs, _ := rec["services"].(map[string]any)
	if kv, ok := svcs["kv"].(map[string]any); ok {
		if annInt(kv["ok"]) == 0 && annInt(kv["fail"]) > 0 {
			return "bad"
		}
	}
	fail := annInt(rec["fail"])
	if fail == 0 {
		return "ok"
	}
	probes := annInt(rec["probes"])
	if fail <= int(math.Max(1, math.Floor(float64(probes)*0.05))) {
		return "warn"
	}
	return "partial"
}

func (a *App) healthRecord(snapshot map[string]any) map[string]any {
	now := time.Now().UnixMilli()
	day := statusDayKey(now)
	key := "gate:day:" + day
	unlock := lockKVKey(key)
	defer unlock()
	rec := a.statusKvJSON(key)
	if rec == nil {
		rec = map[string]any{
			"day": day, "probes": 0, "ok": 0, "fail": 0,
			"msSum": 0, "msN": 0, "services": map[string]any{},
		}
	}
	rec["probes"] = annInt(rec["probes"]) + 1
	if ms, ok := snapshot["__ms"].(int64); ok {
		rec["msSum"] = annInt64(rec["msSum"]) + ms
		rec["msN"] = annInt(rec["msN"]) + 1
	}
	svcs, _ := rec["services"].(map[string]any)
	if svcs == nil {
		svcs = map[string]any{}
	}
	dayFail := 0
	for name, raw := range snapshot {
		if strings.HasPrefix(name, "__") {
			continue
		}
		ok := raw == true
		s, _ := svcs[name].(map[string]any)
		if s == nil {
			s = map[string]any{"ok": 0, "fail": 0}
		}
		if ok {
			s["ok"] = annInt(s["ok"]) + 1
		} else {
			s["fail"] = annInt(s["fail"]) + 1
			s["lastFail"] = now
			dayFail++
		}
		s["last"] = ok
		svcs[name] = s
	}
	rec["services"] = svcs
	if dayFail == 0 {
		rec["ok"] = annInt(rec["ok"]) + 1
	} else {
		rec["fail"] = annInt(rec["fail"]) + 1
	}
	rec["updated"] = now
	rec["state"] = healthState(rec)
	if a.statusKvSave(key, rec) != nil {
		return nil
	}
	return rec
}

func (a *App) healthHistory(days int) map[string]any {
	n := days
	if n < 1 {
		n = 1
	}
	if n > 120 {
		n = 120
	}
	now := time.Now().UnixMilli()
	statusAuxMu.Lock()
	if statusHistCache.at > 0 && statusHistCache.days == n && now-statusHistCache.at < 30000 {
		data := statusHistCache.data
		statusAuxMu.Unlock()
		return data
	}
	statusAuxMu.Unlock()
	out := map[string]any{}
	for i := 0; i < n; i++ {
		day := statusDayKey(now - int64(i)*86400000)
		rec := a.statusKvJSON("gate:day:" + day)
		if rec != nil {
			if recDay := annStr(rec["day"]); recDay != "" {
				out[recDay] = healthState(rec)
			}
		}
	}
	statusAuxMu.Lock()
	statusHistCache = struct {
		at   int64
		days int
		data map[string]any
	}{now, n, out}
	statusAuxMu.Unlock()
	return out
}

func (a *App) healthBusinessDays(days int) map[string]any {
	n := days
	if n < 1 {
		n = 1
	}
	if n > 120 {
		n = 120
	}
	now := time.Now().UnixMilli()
	statusAuxMu.Lock()
	if statusActCache.at > 0 && statusActCache.days == n && now-statusActCache.at < 30000 {
		data := statusActCache.data
		statusAuxMu.Unlock()
		return data
	}
	statusAuxMu.Unlock()
	cutoff := statusDayKey(now - int64(n-1)*86400000)
	msgsKeys, _ := a.KV.List("gate:ms:")
	dlKeys, _ := a.KV.List("gate:sg:")
	out := map[string]any{}
	put := func(day, field string, value any) {
		if day < cutoff {
			return
		}
		entry, _ := out[day].(map[string]any)
		if entry == nil {
			entry = map[string]any{}
			out[day] = entry
		}
		entry[field] = value
	}
	for _, k := range msgsKeys {
		rec := a.statusKvJSON(k)
		if rec == nil {
			continue
		}
		day := strings.TrimPrefix(k, "gate:ms:")
		if len(day) == 10 {
			put(day, "msgs", annInt(rec["n"]))
		}
	}
	for _, k := range dlKeys {
		rec := a.statusKvJSON(k)
		if rec == nil {
			continue
		}
		day := strings.TrimPrefix(k, "gate:sg:")
		if len(day) == 10 {
			put(day, "dl", annInt(rec["n"]))
			put(day, "bytes", annInt64(rec["bytes"]))
		}
	}
	statusAuxMu.Lock()
	statusActCache = struct {
		at   int64
		days int
		data map[string]any
	}{now, n, out}
	statusAuxMu.Unlock()
	return out
}

func (a *App) healthPrune() {
	if a.KV == nil {
		return
	}
	keys, err := a.KV.List("gate:day:")
	if err != nil {
		return
	}
	cutoff := statusDayKey(time.Now().UnixMilli() - healthKeepDays*86400000)
	removed := 0
	for _, k := range keys {
		if removed >= 8 {
			break
		}
		day := strings.TrimPrefix(k, "gate:day:")
		if day < cutoff {
			_ = a.KV.Delete(k)
			removed++
		}
	}
}

// ---------------------------------------------------------------------------
// Registry-style ops used by status.
// ---------------------------------------------------------------------------

func (a *App) statusRegistryStats() map[string]any {
	month := time.Now().Add(8 * time.Hour).UTC().Format("2006-01")
	metas := a.statusKvJSON("gate:meta")
	var relay, direct, files, icons, pending int64
	if rec := a.statusKvJSON("gate:m:" + month); rec != nil {
		relay = annInt64(rec["relay"])
		direct = annInt64(rec["direct"])
	}
	if metas != nil {
		files = annInt64(metas["files"])
		icons = annInt64(metas["icons"])
		pending = annInt64(metas["pending"])
	}
	return map[string]any{
		"ok": true, "month": month, "relay": relay, "direct": direct,
		"files": files, "icons": icons, "pending": pending,
	}
}

func (a *App) statusRegistryCfg() map[string]any {
	cfg := a.statusKvJSON("gate:cfg")
	return map[string]any{"ok": true, "cfg": cfg}
}

func (a *App) statusDlModeWanted() string {
	if rec := a.statusKvJSON("cfg:settings"); rec != nil {
		if v, ok := rec["v"].(map[string]any); ok {
			if raw, exists := v["dlMode"]; exists {
				s := strings.ToLower(annStr(raw))
				if s == "relay" || s == "direct" || s == "auto" || s == "backend" {
					return s
				}
			}
		}
	}
	if cfg, ok := a.statusRegistryCfg()["cfg"].(map[string]any); ok && cfg != nil {
		if s := strings.ToLower(annStr(cfg["mode"])); s != "" {
			if s == "relay" || s == "direct" || s == "auto" || s == "backend" {
				return s
			}
		}
	}
	if s := strings.ToLower(strings.TrimSpace(a.Cfg.Get("DL_MODE", ""))); s != "" {
		if s == "relay" || s == "direct" || s == "auto" || s == "backend" {
			return s
		}
	}
	return "auto"
}

func (a *App) statusRelayProbeStatus() any {
	now := time.Now().UnixMilli()
	statusAuxMu.Lock()
	if statusRelayCache.at > 0 && now-statusRelayCache.at < 15000 {
		v := statusRelayCache.val
		statusAuxMu.Unlock()
		return v
	}
	statusAuxMu.Unlock()
	var result any
	defer func() {
		statusAuxMu.Lock()
		statusRelayCache = struct{ at int64; val any }{now, result}
		statusAuxMu.Unlock()
	}()
	host := strings.TrimSpace(a.Cfg.Get("RELAY_HOST", ""))
	token := strings.TrimSpace(a.Cfg.Get("RELAY_TOKEN", ""))
	if host == "" || token == "" {
		return nil
	}
	scheme := strings.TrimSpace(a.Cfg.Get("RELAY_SCHEME", ""))
	if scheme == "" {
		scheme = "http"
	}
	port := a.Cfg.Int("RELAY_PORT", 8091)
	rawURL := scheme + "://" + host + ":" + strconv.Itoa(port) + "/?list&max-keys=1"
	code, _, err := a.statusDoGet(rawURL, map[string]string{"X-Api-Key": token})
	if err != nil {
		result = 0
		return result
	}
	result = code
	return result
}

// ---------------------------------------------------------------------------
// Full handleStatus.
// ---------------------------------------------------------------------------

// handleAdminRuntime：进程内存/Goroutine 概览，供观测台巡检与容量告警。
func (a *App) handleAdminRuntime(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	out := map[string]any{"ok": true}
	for k, v := range runtimeMetricFields() {
		out[k] = v
	}
	admJson(c.W, http.StatusOK, out, nil)
}

func statusCacheClone(last *statusGood, started int64, extra string, extraVal any) map[string]any {
	out := make(map[string]any, len(last.data)+3)
	for k, v := range last.data {
		out[k] = v
	}
	out[extra] = extraVal
	out["ms"] = time.Now().UnixMilli() - started
	return out
}

func (a *App) handleStatus(c *RequestContext) {
	started := time.Now().UnixMilli()
	cacheMS := int64(a.Cfg.Int("STATUS_CACHE_MS", 5000))
	if cacheMS < 0 {
		cacheMS = 0
	}
	if cacheMS > 60000 {
		cacheMS = 60000
	}

	// 0. Full-response cache: a cache hit skips heartbeat writes, KV/OSS/GitHub
	// probes, 90-day history/activity scans, relay probe and health recording.
	statusMu.Lock()
	last := statusLastGood
	statusMu.Unlock()
	if cacheMS > 0 && last != nil && started-last.at < cacheMS {
		out := statusCacheClone(last, started, "cached", true)
		code := last.code
		if code == 0 {
			code = http.StatusOK
		}
		a.jsonResponse(c, code, out)
		return
	}

	// 1. Throttle with last-good replay.
	if !statusHitOK(c) {
		if last != nil {
			out := statusCacheClone(last, started, "throttled", true)
			code := last.code
			if code == 0 {
				code = http.StatusOK
			}
			a.jsonResponse(c, code, out)
			return
		}
	}

	// 2-3. Skeleton.
	out := map[string]any{
		"ok": true, "time": time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		"runtime": "ECS 服务器", "services": map[string]any{},
		"stats": nil, "lastGc": nil,
	}
	services := out["services"].(map[string]any)

	// 4. KV heartbeat.
	services["kv"] = false
	if a.KV != nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					out["kvError"] = truncateRunes(fmt.Sprint(r), 160)
				}
			}()
			_ = a.KV.Put("gate:hb", `{"t":`+strconv.FormatInt(started, 10)+`}`)
			s, ok := a.KV.Get("gate:hb")
			hb := map[string]any{}
			if ok {
				_ = json.Unmarshal([]byte(s), &hb)
			}
			services["kv"] = annInt64(hb["t"]) == started
		}()
	}

	// 5. Config flags.
	ossConfig := a.Cfg.Get("OSS_ACCESS_KEY_ID", "") != "" &&
		a.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") != "" &&
		a.Cfg.Get("OSS_BUCKET", "") != ""
	githubConfig := a.Cfg.Get("GITHUB_TOKEN", "") != "" &&
		a.Cfg.Get("GITHUB_OWNER", "") != "" && a.Cfg.Get("GITHUB_REPO", "") != ""
	gateOK := services["kv"] == true
	ossNeed := []string{}
	if !ossConfig {
		ossNeed = append(ossNeed, "OSS_ACCESS_KEY_ID/SECRET")
	}
	missingGithub := []string{}
	if !githubConfig {
		missingGithub = append(missingGithub, "GITHUB_TOKEN")
	}
	services["ossConfig"] = ossConfig
	services["signConfig"] = a.Cfg.Get("SIGN_API_KEY", "") != ""
	services["githubConfig"] = githubConfig
	services["licenseConfig"] = a.Cfg.Get("CSH_BUILD_SECRET", "") != "" && a.Cfg.Get("CSH_LICENSE_SECRET", "") != ""
	services["adminConfig"] = statusAdminReady(a)
	adminReady := statusAdminReady(a)
	out["admin"] = map[string]any{"user": statusAdminUser(a), "ready": adminReady}

	// 6. License.
	enforceAt := statusSettingStr(a, "licEnforceAt", "")
	if enforceAt == "" {
		enforceAt = a.Cfg.Get("CSH_LIC_ENFORCE_AT", "2026-12-02T00:00:00Z")
	}
	legacyUntil := statusSettingStr(a, "licLegacyUntil", "")
	if legacyUntil == "" {
		legacyUntil = a.Cfg.Get("CSH_LIC_LEGACY_UNTIL", "")
	}
	out["license"] = map[string]any{
		"enforce": statusLicEnforce(a),
		"enforceAt": func() any {
			if enforceAt != "" {
				return enforceAt
			}
			return nil
		}(),
		"buildSecret":   a.Cfg.Get("CSH_BUILD_SECRET", "") != "",
		"licenseSecret": a.Cfg.Get("CSH_LICENSE_SECRET", "") != "",
		"legacyUntil": func() any {
			if legacyUntil != "" {
				return legacyUntil
			}
			return nil
		}(),
	}

	// 7. Probes + judged.
	probes := a.statusProbeData()
	ossRaw := probes["oss"] == true
	githubRaw := probes["githubApi"] == true
	ossHealthy := probeJudged("oss", ossRaw)
	githubHealthy := probeJudged("githubApi", githubRaw)
	out["judged"] = map[string]any{
		"oss": ossHealthy, "githubApi": githubHealthy,
		"raw": map[string]any{"oss": ossRaw, "githubApi": githubRaw},
	}
	ossNeed = []string{}
	if !ossConfig {
		ossNeed = append(ossNeed, "OSS_ACCESS_KEY_ID/SECRET")
	} else if !ossRaw {
		ossNeed = append(ossNeed, "OSS 连接失败")
	}

	// 8. Features (exact 6 entries, fixed order).
	features := []map[string]any{
		{"key": "announce", "name": "教室喊话", "ok": gateOK,
			"need": func() []string {
				if gateOK {
					return []string{}
				}
				return []string{"状态存储（Blob/KV）"}
			}()},
		{"key": "submit", "name": "软件投稿", "ok": ossHealthy && gateOK,
			"need": statusConcat(ossNeed, func() []string {
				if gateOK {
					return []string{}
				}
				return []string{"状态存储"}
			}())},
		{"key": "ossSign", "name": "投稿直传签名", "ok": ossHealthy, "need": ossNeed},
		{"key": "echoCave", "name": "回声洞提交", "ok": githubHealthy, "need": missingGithub},
		{"key": "feedback", "name": "问题反馈", "ok": githubHealthy, "need": missingGithub},
		{"key": "dl", "name": "下载闸门/加速", "ok": ossHealthy && a.Cfg.Get("SIGN_API_KEY", "") != "" && gateOK,
			"need": statusConcat(ossNeed, func() []string {
				if a.Cfg.Get("SIGN_API_KEY", "") != "" {
					return []string{}
				}
				return []string{"SIGN_API_KEY"}
			}(), func() []string {
				if gateOK {
					return []string{}
				}
				return []string{"状态存储"}
			}())},
	}
	out["features"] = features

	// 9. Probe fields.
	services["oss"] = ossRaw
	out["ossProbeMs"] = probes["ossProbeMs"]
	out["ossObjectsProbed"] = probes["ossObjects"]
	out["ossFiles"] = probes["ossFiles"]
	services["githubApi"] = githubRaw

	// 10. Health record (fire-and-forget prune).
	func() {
		defer func() { _ = recover() }()
		a.healthRecord(map[string]any{
			"kv": services["kv"], "oss": services["oss"],
			"githubApi": services["githubApi"], "adminConfig": services["adminConfig"],
			"__ms": time.Now().UnixMilli() - started,
		})
	}()
	go a.healthPrune()

	// 12. History & activity.
	out["history"] = safeHistory(func() map[string]any { return a.healthHistory(90) })
	out["historyDays"] = 90
	out["activity"] = safeHistory(func() map[string]any { return a.healthBusinessDays(90) })

	// 13. Registry stats.
	s := a.statusRegistryStats()
	if s["ok"] == true {
		out["stats"] = map[string]any{
			"files": s["files"], "icons": s["icons"], "pending": s["pending"],
			"month": s["month"], "relay": s["relay"], "direct": s["direct"],
		}
	}

	// 14. Last GC.
	cfgRes := a.statusRegistryCfg()
	if cfg, ok := cfgRes["cfg"].(map[string]any); ok && cfg != nil {
		if gc := cfg["lastGc"]; gc != nil {
			out["lastGc"] = gc
		}
	}

	// 15. Download status.
	relayStatus := a.statusRelayProbeStatus()
	out["dl"] = map[string]any{
		"mode":            a.statusDlModeWanted(),
		"relayConfigured": relayStatus != nil,
		"relayStatus":     relayStatus,
		"backendReady":    a.Cfg.Get("OSS_BUCKET", "") != "" && a.Cfg.Get("OSS_ACCESS_KEY_ID", "") != "" && a.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") != "",
	}

	// 16. Final status.
	out["ok"] = services["kv"] == true && services["oss"] == true && services["githubApi"] == true
	out["ms"] = time.Now().UnixMilli() - started
	code := http.StatusOK
	if out["ok"] != true {
		code = http.StatusServiceUnavailable
	}
	// Publish the complete immutable snapshot only after all fields are filled.
	statusMu.Lock()
	statusLastGood = &statusGood{data: out, at: time.Now().UnixMilli(), code: code}
	statusMu.Unlock()
	a.jsonResponse(c, code, out)
}

func safeHistory(fn func() map[string]any) (out map[string]any) {
	out = map[string]any{}
	defer func() {
		if recover() != nil {
			out = map[string]any{}
		}
	}()
	if v := fn(); v != nil {
		return v
	}
	return out
}

func statusConcat(parts ...[]string) []string {
	out := []string{}
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}
