package api

// dl_shared.go contains download/submit/admin helpers shared across the files
// owned by impl-download. Every identifier here is prefixed with "dl" (or is a
// distinctly named type) so it cannot collide with impl-core / impl-risk helper
// names such as ossSignedUrl, kvJson, settingsOf, ctEqual, or adminOk.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"classsoftwarehub-backend/internal/crypto"
)

const (
	dlGateRegistryID = "__index__"
	dlKVFiles        = "gate:files"
	dlKVMeta         = "gate:meta"
	dlKVCfg          = "gate:cfg"
	dlKVSubmit       = "gate:submit"
	dlSettingsKey    = "cfg:settings"
	dlFileListMax    = 1000
	dlSubmitWindowMs = 24 * 60 * 60 * 1000
	dlOssMaxBytes    = float64(2.5 * 1024 * 1024 * 1024)
	dlIconSignMax    = float64(1024 * 1024)
	dlPreviewMax     = float64(5 * 1024 * 1024)
	dlIconMaxBytes   = float64(5 * 1024 * 1024)
	dlDefaultTtl     = 900
	dlDefaultDaily   = 25
)

var (
	dlIDRe          = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	dlPlatformKeyRe = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9.-]{0,30}$`)
	dlAppIDRe       = regexp.MustCompile(`^[a-z0-9-]{1,60}$`)
	dlURLSchemeRe   = regexp.MustCompile(`(?i)^([a-z][a-z0-9+.-]*):`)
	dlHTTPRe        = regexp.MustCompile(`(?i)^https?://`)
	dlDeviceOkRe    = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
	dlDangerRe      = regexp.MustCompile("[\x00-\x1f\x7f\\\\]")
	dlPreviewBadRe  = regexp.MustCompile("[\x00-\x1f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\\\\?#]")
	dlFileNameBadRe = regexp.MustCompile("[\x00-\x1f\x7f\\\\:*?\"<>|]+")
	dlHexStripRe    = regexp.MustCompile(`(?i)[^0-9a-f]`)
	dlSpaceRe       = regexp.MustCompile(`\s+`)
	dlNewlinesRe    = regexp.MustCompile(`\n{3,}`)
	dlControlRe     = regexp.MustCompile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
	dlInvisibleRe   = regexp.MustCompile("[\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
	dlCRRe          = regexp.MustCompile(`\r\n?`)
)

// ---- small value helpers ------------------------------------------------

func dlStr(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func dlTrim(v any) string { return strings.TrimSpace(dlStr(v)) }

func dlLower(v any) string { return strings.ToLower(dlTrim(v)) }

func dlNum(v any) float64 {
	switch x := v.(type) {
	case float64:
		return x
	case float32:
		return float64(x)
	case int:
		return float64(x)
	case int64:
		return float64(x)
	case json.Number:
		f, _ := x.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f
	}
	return 0
}

func dlFinite(v any) (float64, bool) {
	f := dlNum(v)
	return f, !math.IsNaN(f) && !math.IsInf(f, 0)
}

func dlInt(v any) int64 { return int64(math.Round(dlNum(v))) }

func dlClamp(f, lo, hi float64) float64 {
	if f < lo {
		return lo
	}
	if f > hi {
		return hi
	}
	return f
}

func dlBool(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1":
			return true
		case "false", "0":
			return false
		}
	case float64:
		return x == 1
	case int:
		return x == 1
	case int64:
		return x == 1
	}
	return false
}

func dlPickBool(cfg, envv any, fb bool) bool {
	for _, v := range []any{cfg, envv} {
		if v == nil {
			continue
		}
		switch x := v.(type) {
		case bool:
			return x
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case "true", "1":
				return true
			case "false", "0":
				return false
			}
		case float64:
			if x == 1 || x == 0 {
				return x == 1
			}
		case int:
			if x == 1 || x == 0 {
				return x == 1
			}
		}
	}
	return fb
}

func dlPickNum(cfg, envv any, fb float64) float64 {
	for _, v := range []any{cfg, envv} {
		if v == nil {
			continue
		}
		if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
			continue
		}
		f, ok := dlFinite(v)
		if ok {
			return f
		}
	}
	return fb
}

func dlStringSlice(v any) []string {
	var out []string
	if arr, ok := v.([]any); ok {
		for _, it := range arr {
			out = append(out, dlStr(it))
		}
	} else if arr, ok := v.([]string); ok {
		out = append(out, arr...)
	}
	return out
}

func dlMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func dlKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func dlSortedKeys(m map[string]any) []string {
	out := dlKeys(m)
	sort.Strings(out)
	return out
}

func dlRandom6() string {
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var b [6]byte
	// math/rand is deterministic per process in Go >=1.20 only if not seeded;
	// use a time-derived seed through a package-local source for uniqueness.
	dlRandMu.Lock()
	dlRandState = dlRandState*6364136223846793005 + 1442695040888963407
	n := dlRandState
	dlRandMu.Unlock()
	for i := range b {
		b[i] = alphabet[int(uint64(n>>(i*8))%uint64(len(alphabet)))]
	}
	return string(b[:])
}

var (
	dlRandMu    sync.Mutex
	dlRandState = uint64(time.Now().UnixNano()) | 1
)

// ---- crypto / constants --------------------------------------------------

func dlSHA256Hex(s string) string {
	return crypto.SHA256Hex([]byte(s))
}

func dlHMACSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

func dlCTEqual(a, b string) bool {
	// mirrors JS ctEqual: String() coercion happens in callers; byte compare with
	// equal-length guard reproduces the integer diff logic in constant time.
	if len(a) != len(b) {
		return false
	}
	return hmac.Equal([]byte(a), []byte(b))
}

func dlURIEncode(s string) string {
	// encodeURIComponent leaves A-Z a-z 0-9 - _ . ! ~ * ' ( ) unescaped;
	// AWS/OSS additionally escapes ! ' ( ) * with uppercase hex.
	var b strings.Builder
	for _, r := range []byte(s) {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '~':
			b.WriteByte(r)
		default:
			fmt.Fprintf(&b, "%%%02X", r)
		}
	}
	return b.String()
}

// dlEncodePath encodes each path segment with encodeURIComponent semantics
// (Go's PathEscape/QueryEscape don't match exactly, so do it byte-wise).
func dlEncodePath(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = dlJSUriComponent(p)
	}
	return strings.Join(parts, "/")
}

func dlJSUriComponent(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '_', c == '.', c == '!', c == '~', c == '*', c == '\'', c == '(', c == ')':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func dlPathEscape(v string) string { return dlJSUriComponent(v) }

// errBodyTooLarge：分块（无 Content-Length）请求体超过 16MiB 上限。
var errBodyTooLarge = errors.New("请求体过大")

func dlParseJSON(b []byte) (any, error) {
	var v any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func dlJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func dlJSONPretty(v any) string {
	b, _ := json.MarshalIndent(v, "", "  ")
	return string(b)
}

func dlCopyMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// ---- KV helpers ----------------------------------------------------------

func dlKvJson(app *App, key string) any {
	if app == nil || app.KV == nil {
		return nil
	}
	s, ok := app.KV.Get(key)
	if !ok {
		return nil
	}
	v, err := dlParseJSON([]byte(s))
	if err != nil {
		return nil
	}
	return v
}

func dlKvSave(app *App, key string, value any) error {
	if app == nil || app.KV == nil {
		return errors.New("kv unavailable")
	}
	return app.KV.Put(key, string(dlJSON(value)))
}

func dlKvUpdate(app *App, key string, update func(any) (any, bool)) (any, bool) {
	// Go port of kvUpdate's per-key serialized chain.
	unlock := lockKVKey(key)
	defer unlock()
	cur := dlKvJson(app, key)
	next, ok := update(cur)
	if !ok || next == nil {
		return nil, false
	}
	if err := dlKvSave(app, key, next); err != nil {
		return nil, false
	}
	return next, true
}

func dlAlive(v any) bool {
	m := dlMap(v)
	if m == nil {
		return false
	}
	// 与 Worker alive() 一致：没有 _exp（或非数值）表示永不过期；
	// 之前把缺失的 _exp 当成已过期，导致 gate:q / gate:m 记录每次都被重置。
	raw, exists := m["_exp"]
	if !exists || raw == nil {
		return true
	}
	e, ok := dlFinite(raw)
	if !ok || e <= 0 {
		return true
	}
	return e > float64(time.Now().UnixMilli())
}

func dlGateDay() string {
	return time.Now().UTC().Add(8 * time.Hour).Format("2006-01-02")
}

func dlGateMonth() string {
	return time.Now().UTC().Add(8 * time.Hour).Format("2006-01")
}

// ---- settings ------------------------------------------------------------

var (
	dlSettingsMu    sync.Mutex
	dlSettingsCache map[string]any
	dlSettingsAt    time.Time
)

func dlSettingsOf(app *App) map[string]any {
	// 15s request-level / 10s isolate-wide caching, merged into one cache here.
	dlSettingsMu.Lock()
	if dlSettingsCache != nil && time.Since(dlSettingsAt) < 10*time.Second {
		v := dlSettingsCache
		dlSettingsMu.Unlock()
		return dlCopyMap(v)
	}
	dlSettingsMu.Unlock()

	cfg := app.Cfg
	values := map[string]any{
		"dlDailyLimit":        dlPickNum(nil, cfg.Get("DL_DAILY_LIMIT", ""), dlDefaultDaily),
		"dlIpDailyCap":        float64(0),
		"dlTicketMinutes":     float64(15),
		"dlMode":              strings.ToLower(cfg.Get("DL_MODE", "auto")),
		"signPerIpPerDay":     dlPickNum(nil, cfg.Get("SIGN_PER_IP_PER_DAY", ""), 20),
		"signGlobalPerDay":    dlPickNum(nil, cfg.Get("SIGN_GLOBAL_PER_DAY", ""), 3000),
		"signGlobalGbPerDay":  math.Round(dlPickNum(nil, cfg.Get("SIGN_GLOBAL_BYTES_PER_DAY", ""), float64(20*1024*1024*1024)) / float64(1024*1024*1024)),
		"submitMaxPerDay":     dlPickNum(nil, cfg.Get("SUBMIT_MAX_PER_DAY", ""), 8),
		"submitMaxPending":    dlPickNum(nil, cfg.Get("SUBMIT_MAX_PENDING", ""), 3),
		"submitRequireSource": dlPickBool(nil, cfg.Get("SUBMIT_REQUIRE_SOURCE", ""), true),
		"echoMaxPerDay":       float64(10),
		"echoMaxLen":          float64(200),
		"feedbackMaxPerDay":   float64(10),
	}
	stored := dlKvJson(app, dlSettingsKey)
	if sm := dlMap(stored); sm != nil {
		if raw := dlMap(sm["v"]); raw != nil {
			for k, v := range raw {
				if _, known := values[k]; !known {
					continue
				}
				switch k {
				case "submitRequireSource":
					if b, ok := coerceSettingBool(v); ok {
						values[k] = b
					}
				case "dlMode":
					if s, ok := coerceSettingEnum(v, []string{"auto", "relay", "backend", "direct"}); ok {
						values[k] = s
					}
				default:
					if n, ok := coerceSettingNum(v); ok {
						values[k] = n
					}
				}
			}
		}
	}
	dlSettingsMu.Lock()
	dlSettingsCache = values
	dlSettingsAt = time.Now()
	dlSettingsMu.Unlock()
	return dlCopyMap(values)
}

func dlSettingsInvalidate() {
	dlSettingsMu.Lock()
	dlSettingsCache = nil
	dlSettingsAt = time.Time{}
	dlSettingsMu.Unlock()
}

func dlSettingsOverrides(app *App) map[string]any {
	out := map[string]any{}
	stored := dlKvJson(app, dlSettingsKey)
	if sm := dlMap(stored); sm != nil {
		if raw := dlMap(sm["v"]); raw != nil {
			for k, v := range raw {
				switch k {
				case "submitRequireSource":
					if b, ok := coerceSettingBool(v); ok {
						out[k] = b
					}
				case "dlMode":
					if s, ok := coerceSettingEnum(v, []string{"auto", "relay", "backend", "direct"}); ok {
						out[k] = s
					}
				default:
					if n, ok := coerceSettingNum(v); ok {
						out[k] = n
					}
				}
			}
		}
	}
	return out
}

func coerceSettingBool(v any) (bool, bool) {
	switch x := v.(type) {
	case bool:
		return x, true
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "true", "1":
			return true, true
		case "false", "0":
			return false, true
		}
	case float64:
		if x == 0 || x == 1 {
			return x == 1, true
		}
	}
	return false, false
}

func coerceSettingNum(v any) (float64, bool) {
	f, ok := dlFinite(v)
	if !ok {
		return 0, false
	}
	return math.Round(f*1000) / 1000, true
}

func coerceSettingEnum(v any, allowed []string) (string, bool) {
	s := strings.ToLower(dlTrim(v))
	for _, a := range allowed {
		if s == a {
			return s, true
		}
	}
	return "", false
}

// ---- auth / validators ---------------------------------------------------

func dlAdminOk(app *App, r *http.Request) bool {
	expect := app.Cfg.Get("PURGE_TOKEN", "")
	if expect == "" {
		return false
	}
	return dlCTEqual(r.Header.Get("x-purge-token"), expect)
}

func dlDeviceOk(s string) bool { return dlDeviceOkRe.MatchString(s) }

func dlGetOrigin(app *App, r *http.Request) string {
	raw := strings.TrimSpace(app.Cfg.Get("ALLOWED_ORIGIN", ""))
	if raw == "" {
		return "*"
	}
	origin := r.Header.Get("Origin")
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "*" {
			return "*"
		}
		if item == origin {
			return origin
		}
	}
	return ""
}

func dlKeyOk(key string) bool {
	if len(key) < 8 || len(key) > 400 {
		return false
	}
	if !strings.HasPrefix(key, "upload/") && !strings.HasPrefix(key, "soft/") && !strings.HasPrefix(key, "releases/") {
		return false
	}
	if strings.Contains(key, "..") || strings.Contains(key, "//") || dlDangerRe.MatchString(key) {
		return false
	}
	return true
}

func dlIconKeyOk(key string) bool {
	if len(key) < 6 || len(key) > 300 || !strings.HasPrefix(key, "icon/") {
		return false
	}
	if strings.Contains(key, "..") || strings.Contains(key, "//") || dlDangerRe.MatchString(key) {
		return false
	}
	return true
}

func dlPreviewKeyOk(key string) bool {
	if len(key) < 8 || len(key) > 300 || !strings.HasPrefix(key, "preview/") {
		return false
	}
	if strings.Contains(key, "..") || strings.Contains(key, "//") || strings.Contains(key, "%") || dlPreviewBadRe.MatchString(key) {
		return false
	}
	for _, part := range strings.Split(key, "/") {
		if part == "" || part == "." || part == ".." {
			return false
		}
	}
	return true
}

func dlObjectKeyOk(key string) bool {
	return dlKeyOk(key) || dlIconKeyOk(key) || dlPreviewKeyOk(key)
}

func dlFileName(key, override string) string {
	raw := override
	if raw == "" {
		parts := strings.Split(key, "/")
		raw = parts[len(parts)-1]
	}
	if raw == "" {
		raw = "download"
	}
	if i := strings.LastIndexAny(raw, `\/`); i >= 0 {
		raw = raw[i+1:]
	}
	clean := dlFileNameBadRe.ReplaceAllString(raw, "_")
	clean = strings.TrimLeft(clean, ".")
	clean = strings.TrimSpace(clean)
	if clean == "" {
		return "download"
	}
	return clean
}

// MigrateLegacyFileRegistry 把旧版 oss-sign 误写到 gate:files:<key> 单键的记录
// 并入统一登记表 gate:files（并修正 gate:meta 计数），随后清理这些单键。幂等，启动时调用。
func MigrateLegacyFileRegistry(app *App) int {
	if app == nil || app.KV == nil {
		return 0
	}
	unlock := lockKVKey(dlKVFiles)
	defer unlock()
	legacyKeys, err := app.KV.List("gate:files:")
	if err != nil || len(legacyKeys) == 0 {
		return 0
	}
	files := dlMap(dlKvJson(app, dlKVFiles))
	if files == nil {
		files = map[string]any{}
	}
	meta := dlMap(dlKvJson(app, dlKVMeta))
	if meta == nil {
		meta = map[string]any{"files": float64(0), "icons": float64(0), "pending": float64(0)}
	}
	migrated := 0
	metaDirty := false
	var toDelete []string
	for _, kvKey := range legacyKeys {
		if !strings.HasPrefix(kvKey, "gate:files:") {
			continue
		}
		rec := dlMap(dlKvJson(app, kvKey))
		if rec == nil {
			toDelete = append(toDelete, kvKey)
			continue
		}
		key := dlStr(rec["key"])
		if key == "" {
			key = strings.TrimPrefix(kvKey, "gate:files:")
		}
		if key != "" {
			if _, exists := files[key]; !exists {
				r := dlCopyMap(rec)
				r["key"] = key
				files[key] = r
				migrated++
				if dlNum(r["deleted"]) == 0 {
					meta["files"] = dlNum(meta["files"]) + 1
					if dlStr(r["origin"]) == "icon" {
						meta["icons"] = dlNum(meta["icons"]) + 1
					}
					if dlNum(r["claimed"]) == 0 && dlNum(r["synced"]) == 0 {
						meta["pending"] = dlNum(meta["pending"]) + 1
					}
					metaDirty = true
				}
			}
		}
		toDelete = append(toDelete, kvKey)
	}
	if migrated > 0 {
		if err := dlKvSave(app, dlKVFiles, files); err != nil {
			// 写入失败时保留单键，下次启动重试，避免记录丢失
			return 0
		}
	}
	for _, k := range toDelete {
		_ = app.KV.Delete(k)
	}
	if metaDirty {
		meta["updated"] = float64(time.Now().UnixMilli())
		_ = dlKvSave(app, dlKVMeta, meta)
	}
	return migrated
}

// ---- registry protocol ---------------------------------------------------

var dlRegistryMu sync.RWMutex

// dlRegistryOp implements registryOp over the file-backed KV: since there is no
// Durable Object, the gate operations are performed directly on app.KV.
func dlRegistryOp(app *App, payload map[string]any) map[string]any {
	if app == nil || app.KV == nil {
		return nil
	}
	op := dlStr(payload["op"])
	switch op {
	case "file-get", "file-gets", "unclaimed-list", "file-map", "file-list", "stats", "cfg-get":
		dlRegistryMu.RLock()
		defer dlRegistryMu.RUnlock()
	default:
		// 登记表整张 map 是读改写，写操作必须串行化，否则并发上传/登记会互相覆盖
		dlRegistryMu.Lock()
		defer dlRegistryMu.Unlock()
	}
	out := func() map[string]any { return map[string]any{"ok": true} }

	switch op {
	case "file-put":
		rec := dlMap(payload["record"])
		if rec == nil {
			rec = map[string]any{}
		}
		key := dlStr(rec["key"])
		if key == "" {
			return map[string]any{"ok": false, "error": "key 为空"}
		}
		files := dlMap(dlKvJson(app, dlKVFiles))
		if files == nil {
			files = map[string]any{}
		}
		prev := dlMap(files[key])
		r := dlCopyMap(rec)
		r["key"] = key
		files[key] = r
		if err := dlKvSave(app, dlKVFiles, files); err != nil {
			return nil
		}
		if prev == nil || dlNum(prev["deleted"]) != 0 {
			meta := dlMap(dlKvJson(app, dlKVMeta))
			if meta == nil {
				meta = map[string]any{"files": float64(0), "icons": float64(0), "pending": float64(0)}
			}
			meta["files"] = dlNum(meta["files"]) + 1
			if dlStr(rec["origin"]) == "icon" {
				meta["icons"] = dlNum(meta["icons"]) + 1
			}
			if dlNum(rec["claimed"]) == 0 && dlNum(rec["synced"]) == 0 {
				meta["pending"] = dlNum(meta["pending"]) + 1
			}
			meta["updated"] = float64(time.Now().UnixMilli())
			_ = dlKvSave(app, dlKVMeta, meta)
		}
		res := out()
		res["key"] = key
		res["existed"] = prev != nil
		return res

	case "file-get":
		files := dlMap(dlKvJson(app, dlKVFiles))
		var f any
		if files != nil {
			f = files[dlStr(payload["key"])]
		}
		res := out()
		res["file"] = f
		return res

	case "file-gets":
		keys := dlStringSlice(payload["keys"])
		if len(keys) > 200 {
			keys = keys[:200]
		}
		files := dlMap(dlKvJson(app, dlKVFiles))
		got := map[string]any{}
		for _, k := range keys {
			if files != nil {
				got[k] = files[k]
			} else {
				got[k] = nil
			}
		}
		res := out()
		res["files"] = got
		return res

	case "file-del":
		files := dlMap(dlKvJson(app, dlKVFiles))
		if files == nil {
			files = map[string]any{}
		}
		key := dlStr(payload["key"])
		cur := dlMap(files[key])
		if cur == nil {
			res := out()
			res["existed"] = false
			return res
		}
		if dlNum(cur["deleted"]) == 0 {
			d := dlCopyMap(cur)
			d["deleted"] = float64(1)
			d["deletedAt"] = float64(time.Now().UnixMilli())
			files[key] = d
			_ = dlKvSave(app, dlKVFiles, files)
			meta := dlMap(dlKvJson(app, dlKVMeta))
			if meta == nil {
				meta = map[string]any{"files": float64(0), "icons": float64(0), "pending": float64(0)}
			}
			meta["files"] = math.Max(0, dlNum(meta["files"])-1)
			if dlStr(cur["origin"]) == "icon" {
				meta["icons"] = math.Max(0, dlNum(meta["icons"])-1)
			}
			if dlNum(cur["claimed"]) == 0 && dlNum(cur["synced"]) == 0 {
				meta["pending"] = math.Max(0, dlNum(meta["pending"])-1)
			}
			meta["updated"] = float64(time.Now().UnixMilli())
			_ = dlKvSave(app, dlKVMeta, meta)
		}
		res := out()
		res["existed"] = true
		return res

	case "file-claim":
		keys := dlStringSlice(payload["keys"])
		files := dlMap(dlKvJson(app, dlKVFiles))
		if files == nil {
			files = map[string]any{}
		}
		meta := dlMap(dlKvJson(app, dlKVMeta))
		if meta == nil {
			meta = map[string]any{"files": float64(0), "icons": float64(0), "pending": float64(0)}
		}
		claimed := []string{}
		metaDirty := false
		for _, k := range keys {
			cur := dlMap(files[k])
			// 已删除的记录不允许再认领：GC 标记删除后，迟到的投稿认领必须失效
			if cur == nil || dlNum(cur["claimed"]) != 0 || dlNum(cur["deleted"]) != 0 {
				continue
			}
			d := dlCopyMap(cur)
			d["claimed"] = float64(time.Now().UnixMilli())
			files[k] = d
			claimed = append(claimed, k)
			if dlNum(cur["deleted"]) == 0 && dlNum(cur["synced"]) == 0 {
				meta["pending"] = math.Max(0, dlNum(meta["pending"])-1)
				metaDirty = true
			}
		}
		if metaDirty {
			meta["updated"] = float64(time.Now().UnixMilli())
			_ = dlKvSave(app, dlKVMeta, meta)
		}
		_ = dlKvSave(app, dlKVFiles, files)
		res := out()
		res["claimed"] = claimed
		return res

	case "file-gc-claim":
		// GC 原子认领删除：仅在 key 仍为「未认领、未同步、未删除」时标记删除并确认。
		// 认领与 GC 的竞态在此收口——快照过期的 key 会因已被认领而被拒绝。
		keys := dlStringSlice(payload["keys"])
		files := dlMap(dlKvJson(app, dlKVFiles))
		if files == nil {
			files = map[string]any{}
		}
		approved := []string{}
		for _, k := range keys {
			cur := dlMap(files[k])
			if cur == nil || dlNum(cur["deleted"]) != 0 || dlNum(cur["claimed"]) != 0 || dlNum(cur["synced"]) != 0 {
				continue
			}
			d := dlCopyMap(cur)
			d["deleted"] = float64(time.Now().UnixMilli())
			d["deletedAt"] = d["deleted"]
			d["gc"] = float64(1)
			files[k] = d
			approved = append(approved, k)
		}
		if err := dlKvSave(app, dlKVFiles, files); err != nil {
			return map[string]any{"ok": false, "error": "登记表保存失败"}
		}
		res := out()
		res["approved"] = approved
		return res

	case "unclaimed-list", "file-map", "file-list":
		files := dlMap(dlKvJson(app, dlKVFiles))
		var list []any
		if op == "unclaimed-list" {
			for _, k := range dlSortedKeys(files) {
				v := dlMap(files[k])
				if v == nil || dlNum(v["deleted"]) != 0 || dlNum(v["claimed"]) != 0 || dlNum(v["synced"]) != 0 {
					continue
				}
				list = append(list, v)
				if len(list) >= dlFileListMax {
					break
				}
			}
		} else if op == "file-map" {
			for _, k := range dlSortedKeys(files) {
				if v := dlMap(files[k]); v != nil {
					list = append(list, v)
				}
				if len(list) >= dlFileListMax {
					break
				}
			}
		} else {
			prefix := dlStr(payload["prefix"])
			limit := int(dlNum(payload["limit"]))
			if limit <= 0 || limit > dlFileListMax {
				limit = dlFileListMax
			}
			all := dlBool(payload["all"])
			for _, k := range dlSortedKeys(files) {
				if !strings.HasPrefix(k, prefix) {
					continue
				}
				v := dlMap(files[k])
				if v == nil || (!all && dlNum(v["deleted"]) != 0) {
					continue
				}
				list = append(list, v)
			}
			sort.SliceStable(list, func(i, j int) bool {
				return dlNum(dlMap(list[i])["ts"]) > dlNum(dlMap(list[j])["ts"])
			})
			if len(list) > limit {
				list = list[:limit]
			}
		}
		if list == nil {
			list = []any{}
		}
		res := out()
		res["count"] = float64(len(list))
		res["files"] = list
		return res

	case "bytes-add":
		mode := "direct"
		if dlStr(payload["mode"]) == "relay" {
			mode = "relay"
		}
		bytesv := math.Max(0, dlNum(payload["bytes"]))
		month := dlGateMonth()
		key := "gate:m:" + month
		rec := dlMap(dlKvJson(app, key))
		if rec == nil || !dlAlive(rec) || dlStr(rec["month"]) != month {
			rec = map[string]any{"month": month, "relay": float64(0), "direct": float64(0)}
		}
		rec[mode] = dlNum(rec[mode]) + bytesv
		_ = dlKvSave(app, key, rec)
		res := out()
		res["month"] = month
		res["relay"] = rec["relay"]
		res["direct"] = rec["direct"]
		return res

	case "stats":
		month := dlGateMonth()
		used := dlMap(dlKvJson(app, "gate:m:"+month))
		meta := dlMap(dlKvJson(app, dlKVMeta))
		if meta == nil {
			meta = map[string]any{}
		}
		return map[string]any{
			"ok": true, "month": month,
			"relay": dlNum(used["relay"]), "direct": dlNum(used["direct"]),
			"files": dlNum(meta["files"]), "icons": dlNum(meta["icons"]), "pending": dlNum(meta["pending"]),
		}

	case "cfg-get":
		res := out()
		res["cfg"] = dlKvJson(app, dlKVCfg)
		return res

	case "cfg-set":
		cur := dlMap(dlKvJson(app, dlKVCfg))
		if cur == nil {
			cur = map[string]any{}
		}
		next := dlCopyMap(cur)
		patch := dlMap(payload["cfg"])
		if patch == nil {
			patch = map[string]any{}
		}
		for _, k := range dlKeys(patch) {
			v := patch[k]
			if v == nil {
				delete(next, k)
			} else {
				next[k] = v
			}
		}
		now := float64(time.Now().UnixMilli())
		next["updatedAt"] = now
		if err := dlKvSave(app, dlKVCfg, next); err != nil {
			return nil
		}
		res := out()
		res["cfg"] = next
		res["updatedAt"] = now
		return res

	case "submit-tick":
		sid := dlStr(payload["sid"])
		if len(sid) > 32 {
			sid = sid[:32]
		}
		if sid == "" {
			return map[string]any{"ok": false, "error": "sid 为空"}
		}
		max := dlNum(payload["max"])
		blob := dlMap(dlKvJson(app, dlKVSubmit))
		if blob == nil {
			blob = map[string]any{}
		}
		now := float64(time.Now().UnixMilli())
		var prevEntry map[string]any
		if pe := dlMap(blob[sid]); pe != nil {
			prevEntry = pe
		} else {
			prevEntry = map[string]any{}
		}
		ts := []float64{}
		addTs := func(v any) {
			f := dlNum(v)
			if now-f < dlSubmitWindowMs {
				ts = append(ts, f)
			}
		}
		if arr, ok := prevEntry["ts"].([]any); ok {
			for _, t := range arr {
				addTs(t)
			}
		} else {
			for _, t := range dlStringSlice(prevEntry["ts"]) {
				addTs(t)
			}
		}
		used := len(ts)
		allowed := max <= 0 || float64(used) < max
		if allowed {
			ts = append(ts, now)
			arr := make([]any, len(ts))
			for i, f := range ts {
				arr[i] = f
			}
			blob[sid] = map[string]any{"ts": arr, "updated": now}
			for _, k := range dlKeys(blob) {
				e := dlMap(blob[k])
				u, ok := dlFinite(e["updated"])
				if !ok || now-u > 30*86400*1000 {
					delete(blob, k)
				}
			}
			_ = dlKvSave(app, dlKVSubmit, blob)
			used = len(ts)
		}
		res := out()
		res["allowed"] = allowed
		res["used"] = float64(used)
		res["t"] = now
		return res

	case "submit-untick":
		// 投稿失败时回退一次配额占用（只移除与 t 匹配的最后一条，缺省移除最新一条）
		sid := dlStr(payload["sid"])
		if len(sid) > 32 {
			sid = sid[:32]
		}
		if sid == "" {
			return map[string]any{"ok": false, "error": "sid 为空"}
		}
		t := dlNum(payload["t"])
		blob := dlMap(dlKvJson(app, dlKVSubmit))
		if blob == nil {
			res := out()
			res["used"] = float64(0)
			return res
		}
		entry := dlMap(blob[sid])
		if entry == nil {
			res := out()
			res["used"] = float64(0)
			return res
		}
		ts := []float64{}
		if arr, ok := entry["ts"].([]any); ok {
			for _, v := range arr {
				ts = append(ts, dlNum(v))
			}
		} else {
			for _, v := range dlStringSlice(entry["ts"]) {
				ts = append(ts, dlNum(v))
			}
		}
		removeIdx := -1
		if t > 0 {
			for i := len(ts) - 1; i >= 0; i-- {
				if math.Abs(ts[i]-t) < 1 {
					removeIdx = i
					break
				}
			}
		}
		if removeIdx < 0 && len(ts) > 0 {
			removeIdx = len(ts) - 1
		}
		if removeIdx >= 0 {
			ts = append(ts[:removeIdx], ts[removeIdx+1:]...)
		}
		if len(ts) == 0 {
			delete(blob, sid)
		} else {
			arr := make([]any, len(ts))
			for i, f := range ts {
				arr[i] = f
			}
			entry["ts"] = arr
			entry["updated"] = float64(time.Now().UnixMilli())
			blob[sid] = entry
		}
		_ = dlKvSave(app, dlKVSubmit, blob)
		res := out()
		res["used"] = float64(len(ts))
		return res

	case "submit-prune":
		days := dlNum(payload["days"])
		if !(days > 0) {
			days = 30
		}
		cutoff := float64(time.Now().UnixMilli()) - days*86400*1000
		blob := dlMap(dlKvJson(app, dlKVSubmit))
		if blob == nil {
			blob = map[string]any{}
		}
		removed := float64(0)
		for _, k := range dlKeys(blob) {
			e := dlMap(blob[k])
			u, ok := dlFinite(e["updated"])
			if !ok || u < cutoff {
				delete(blob, k)
				removed++
			}
		}
		if removed > 0 {
			_ = dlKvSave(app, dlKVSubmit, blob)
		}
		res := out()
		res["removed"] = removed
		return res
	}
	return map[string]any{"ok": false, "error": "unknown op"}
}

func dlRegistryCfgGet(app *App) map[string]any {
	out := dlRegistryOp(app, map[string]any{"op": "cfg-get"})
	if out == nil {
		return nil
	}
	return dlMap(out["cfg"])
}

func dlRegistryCfgSet(app *App, patch map[string]any) map[string]any {
	return dlRegistryOp(app, map[string]any{"op": "cfg-set", "cfg": patch})
}

func dlRegistryGet(app *App, key string) map[string]any {
	out := dlRegistryOp(app, map[string]any{"op": "file-get", "key": key})
	if out == nil {
		return nil
	}
	return dlMap(out["file"])
}

func dlRegistryHas(app *App, key string) any {
	out := dlRegistryOp(app, map[string]any{"op": "file-get", "key": key})
	if out == nil {
		return nil
	}
	f := dlMap(out["file"])
	if f == nil {
		return false
	}
	return dlNum(f["deleted"]) == 0
}

func dlRegistryGetMany(app *App, keys []string) map[string]any {
	out := dlRegistryOp(app, map[string]any{"op": "file-gets", "keys": keys})
	if out == nil {
		return nil
	}
	return dlMap(out["files"])
}

func dlRegistryUnclaimed(app *App) []any {
	out := dlRegistryOp(app, map[string]any{"op": "unclaimed-list"})
	if out == nil {
		return nil
	}
	files, _ := out["files"].([]any)
	return files
}

func dlSubmitLimits(app *App) map[string]any {
	cfg := dlRegistryCfgGet(app)
	overrides := dlSettingsOverrides(app)
	_, hasReq := overrides["submitRequireSource"]
	_, hasPending := overrides["submitMaxPending"]
	_, hasDay := overrides["submitMaxPerDay"]
	return map[string]any{
		"requireSource": func() bool {
			if hasReq {
				return dlBool(overrides["submitRequireSource"])
			}
			cfgv := any(nil)
			if cfg != nil {
				cfgv = cfg["requireSource"]
			}
			return dlPickBool(cfgv, app.Cfg.Get("SUBMIT_REQUIRE_SOURCE", ""), true)
		}(),
		"maxPending": func() float64 {
			if hasPending {
				return dlNum(overrides["submitMaxPending"])
			}
			cfgv := any(nil)
			if cfg != nil {
				cfgv = cfg["maxPending"]
			}
			return dlPickNum(cfgv, app.Cfg.Get("SUBMIT_MAX_PENDING", ""), 3)
		}(),
		"maxPerDay": func() float64 {
			if hasDay {
				return dlNum(overrides["submitMaxPerDay"])
			}
			cfgv := any(nil)
			if cfg != nil {
				cfgv = cfg["maxPerDay"]
			}
			return dlPickNum(cfgv, app.Cfg.Get("SUBMIT_MAX_PER_DAY", ""), 8)
		}(),
	}
}

func dlDailyLimit(app *App, s map[string]any) float64 {
	if v, ok := dlFinite(s["dlDailyLimit"]); ok && v >= 0 {
		return v
	}
	return dlDefaultDaily
}

func dlIpDailyCapOf(s map[string]any, dayLimit float64) float64 {
	explicit, ok := dlFinite(s["dlIpDailyCap"])
	if ok && explicit > 0 {
		return explicit
	}
	if dayLimit > 0 {
		return dayLimit * 8
	}
	return 0
}

func dlModeWanted(app *App) string {
	overrides := dlSettingsOverrides(app)
	if m := dlStr(overrides["dlMode"]); m != "" {
		return m
	}
	cfg := dlRegistryCfgGet(app)
	var stored any
	if cfg != nil {
		stored = cfg["mode"]
	}
	s := dlSettingsOf(app)
	raw := strings.ToLower(strings.TrimSpace(dlStr(stored)))
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(dlStr(s["dlMode"])))
	}
	if raw == "" {
		raw = strings.ToLower(strings.TrimSpace(app.Cfg.Get("DL_MODE", "auto")))
	}
	switch raw {
	case "relay", "backend", "direct":
		return raw
	}
	return "auto"
}

func dlGcStaleRecordHours(app *App) float64 {
	cfg := dlRegistryCfgGet(app)
	if cfg != nil {
		if n, ok := dlFinite(cfg["staleRecordHours"]); ok && n > 0 {
			return n
		}
	}
	if n, ok := dlFinite(app.Cfg.Get("GC_STALE_RECORD_HOURS", "")); ok && n > 0 {
		return n
	}
	return 24
}

func dlGcOrphanMinutes(app *App) float64 {
	cfg := dlRegistryCfgGet(app)
	if cfg != nil {
		if n, ok := dlFinite(cfg["orphanMinutes"]); ok && n > 0 {
			return n
		}
	}
	if n, ok := dlFinite(app.Cfg.Get("GC_ORPHAN_MINUTES", "")); ok && n > 0 {
		return n
	}
	return 15
}

func dlGcMinutesForKey(key string, globalMinutes float64) float64 {
	if strings.HasPrefix(key, "preview/") {
		if globalMinutes > 0 && globalMinutes < 15 {
			return globalMinutes
		}
		return 15
	}
	if globalMinutes > 0 {
		return globalMinutes
	}
	return 15
}

func dlDirectTtlFor(size float64) int {
	tiers := []struct {
		limit float64
		ttl   int
	}{
		{50 * 1024 * 1024, 300},
		{250 * 1024 * 1024, 900},
		{1024 * 1024 * 1024, 1200},
		{math.Inf(1), 1800},
	}
	if size <= 0 {
		return 1800
	}
	for _, t := range tiers {
		if size <= t.limit {
			return t.ttl
		}
	}
	return 1800
}

// ---- generic helpers -----------------------------------------------------

func dlUnique(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func dlJSONString(v any) string { return string(dlJSON(v)) }

// dlIPOf mirrors reqIp(request): trusted proxy headers override RemoteAddr via
// httpkit.NewRequestContext; this derives the same value from the request.
func dlIPOf(c *RequestContext) string {
	if c != nil {
		return c.IP
	}
	return "unknown"
}

func dlHeader(r *http.Request, name string) string { return strings.TrimSpace(r.Header.Get(name)) }

func dlQuote(v string) string { return url.QueryEscape(v) }

func dlParseTime(s string) (time.Time, bool) {
	if s == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, s)
	if err == nil {
		return t, true
	}
	t, err = time.Parse("2006-01-02T15:04:05.000Z", s)
	if err == nil {
		return t, true
	}
	t, err = time.Parse("2006-01-02T15:04:05Z", s)
	if err == nil {
		return t, true
	}
	t, err = time.Parse("2006-01-02", s)
	if err == nil {
		return t, true
	}
	return time.Time{}, false
}

func dlISO(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02T15:04:05.000Z")
}

func dlCleanText(raw any, max int) string {
	s := dlStr(raw)
	s = dlControlRe.ReplaceAllString(s, "")
	s = dlInvisibleRe.ReplaceAllString(s, "")
	s = dlCRRe.ReplaceAllString(s, "\n")
	s = dlNewlinesRe.ReplaceAllString(s, "\n\n")
	s = strings.TrimSpace(s)
	if max > 0 && utf8.RuneCountInString(s) > max {
		r := []rune(s)
		s = string(r[:max])
	}
	return s
}

func dlSliceRunes(s string, max int) string {
	r := []rune(s)
	if len(r) > max {
		return string(r[:max])
	}
	return s
}

func dlJSONNumber(n float64) json.Number { return json.Number(strconv.FormatFloat(n, 'f', -1, 64)) }

// dlHmacChain mirrors the OSS V4 key derivation: 'aliyun_v4' + secret.
func dlOssSigningKey(secret, dateStr, region string) []byte {
	kDate := dlHMACSHA256([]byte("aliyun_v4"+secret), []byte(dateStr))
	kRegion := dlHMACSHA256(kDate, []byte(region))
	kService := dlHMACSHA256(kRegion, []byte("oss"))
	return dlHMACSHA256(kService, []byte("aliyun_v4_request"))
}

func dlHex(b []byte) string { return hex.EncodeToString(b) }

// ---- insertion-ordered JSON (JSON.stringify preserves insertion order;
// Go's encoding/json sorts map keys, so GitHub draft payloads need this) ----

type dlObj struct {
	keys []string
	m    map[string]any
}

func newDlObj() *dlObj { return &dlObj{m: map[string]any{}} }

func (o *dlObj) set(k string, v any) {
	if _, exists := o.m[k]; !exists {
		o.keys = append(o.keys, k)
	}
	o.m[k] = v
}

func (o *dlObj) has(k string) bool {
	_, ok := o.m[k]
	return ok
}

func dlMarshalCompact(v any) []byte {
	switch x := v.(type) {
	case *dlObj:
		if x == nil {
			return []byte("null")
		}
		var b bytes.Buffer
		b.WriteByte('{')
		for i, k := range x.keys {
			if i > 0 {
				b.WriteByte(',')
			}
			kb, _ := json.Marshal(k)
			b.Write(kb)
			b.WriteByte(':')
			b.Write(dlMarshalCompact(x.m[k]))
		}
		b.WriteByte('}')
		return b.Bytes()
	case dlObj:
		return dlMarshalCompact(&x)
	case []*dlObj:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(dlMarshalCompact(e))
		}
		b.WriteByte(']')
		return b.Bytes()
	case []dlObj:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(dlMarshalCompact(e))
		}
		b.WriteByte(']')
		return b.Bytes()
	case []any:
		var b bytes.Buffer
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			b.Write(dlMarshalCompact(e))
		}
		b.WriteByte(']')
		return b.Bytes()
	case map[string]any:
		// fallback: deterministic sorted order for maps built as plain maps
		ks := dlSortedKeys(x)
		o := newDlObj()
		for _, k := range ks {
			o.set(k, x[k])
		}
		return dlMarshalCompact(o)
	default:
		b, _ := json.Marshal(v)
		return b
	}
}

func dlPrettyJSON(v any) string {
	compact := dlMarshalCompact(v)
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return string(compact)
	}
	return out.String()
}
