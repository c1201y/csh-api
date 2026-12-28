package api

// Signing endpoints: POST /api/oss-sign, GET /api/mirror-sign, GET /api/embed-sign.
// Ported from spec-core.md §9 against the original [[default]].js lines 1839-2138.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var contentTypeRE = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$`)

// randomBase36 生成固定长度的随机 base36 串。用 crypto/rand 直接取字节，
// 不再对可变长度的 big.Int.Text(36) 做切片（曾因随机数位数不足 panic）。
func randomBase36(n int) string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		ts := strconv.FormatInt(time.Now().UnixNano(), 36)
		for len(ts) < n {
			ts = "0" + ts
		}
		return ts[len(ts)-n:]
	}
	out := make([]byte, n)
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out)
}

var previewSignTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/jpg": true, "image/webp": true,
	"image/gif": true, "image/bmp": true, "image/x-ms-bmp": true, "application/octet-stream": true,
}

// handleOssSign implements POST /api/oss-sign.
func (a *App) handleOssSign(c *RequestContext) {
	var data map[string]any
	if err := json.Unmarshal(c.BodyBytes(), &data); err != nil {
		a.jsonResponse(c, 400, errBody("请求格式错误"))
		return
	}
	env := a.Cfg
	if env.Get("OSS_BUCKET", "") == "" || env.Get("OSS_ACCESS_KEY_ID", "") == "" || env.Get("OSS_ACCESS_KEY_SECRET", "") == "" {
		a.jsonResponse(c, 503, errBody("上传服务未配置"))
		return
	}
	purpose := strings.ToLower(strings.TrimSpace(strVal(data["purpose"])))
	isIcon := purpose == "icon"
	isPreview := purpose == "preview"

	size, ok := numVal(data["size"])
	if !ok || size <= 0 {
		a.jsonResponse(c, 400, errBody("缺少文件大小"))
		return
	}
	contentType := strings.TrimSpace(strings.ToLower(strVal(data["contentType"])))
	if i := strings.IndexByte(contentType, ';'); i >= 0 {
		contentType = contentType[:i]
	}
	if !contentTypeRE.MatchString(contentType) {
		contentType = "application/octet-stream"
	}
	sizeLimit := int64(2684354560)
	if isPreview {
		sizeLimit = 5 * 1024 * 1024
	} else if isIcon {
		sizeLimit = 1024 * 1024
	}
	if size > float64(sizeLimit) {
		msg := "文件太大"
		if isPreview {
			msg = "预览图太大"
		} else if isIcon {
			msg = "图标文件太大"
		}
		a.jsonResponse(c, 413, errBody(msg))
		return
	}
	if isPreview && !previewSignTypes[contentType] {
		a.jsonResponse(c, 415, errBody("预览图只支持 PNG / JPEG / WebP / GIF / BMP"))
		return
	}

	src := sha256Hex(c.IP)
	if len(src) > 24 {
		src = src[:24]
	}
	if gate := a.ossSignGate(src, size); gate != nil {
		a.jsonResponse(c, 429, gate)
		return
	}

	now := time.Now().UTC()
	stamp := now.Format("20060102")
	uniq := strconv.FormatInt(now.UnixMilli(), 36) + "-" + randomBase36(6)
	prefix := strings.Trim(env.Get("OSS_PREFIX", "upload"), "/")
	if isPreview {
		prefix = "preview"
	} else if isIcon {
		prefix = "icon"
	}
	name := ossSafeName(strVal(data["name"]))
	key := prefix + "/" + stamp[:4] + "/" + stamp[4:6] + "/" + uniq + "-" + name

	putURL, publicURL, _ := ossPresignPut(env, key, contentType, 3600, now)
	var postFields map[string]any
	var postHost string
	postURL, fields := ossPresignPost(env, key, contentType, int64(math.Min(size, float64(sizeLimit))), 3600, now)
	if postURL != "" {
		postHost = postURL
		postFields = fields
	}
	var post any
	if postFields != nil {
		post = map[string]any{"host": postHost, "fields": postFields}
	}

	fph := ""
	if fp := strVal(data["fp"]); fp != "" {
		h := sha256Hex(fp)
		if len(h) > 16 {
			h = h[:16]
		}
		fph = h
	}
	origin := "file"
	if isPreview {
		origin = "preview"
	} else if isIcon {
		origin = "icon"
	}
	// 登记进统一的文件登记表 gate:files（对应原 Worker 的 registryPut）。
	// 之前误写到 gate:files:<key> 单键，导致 /api/files 与 dl-ticket 查不到。
	// 登记失败必须终止签发：否则用户拿到一个登记表里不存在的上传对象，
	// 投稿校验必然拒绝（F12）。
	if regRes := dlRegistryOp(a, map[string]any{
		"op": "file-put",
		"record": map[string]any{
			"key": key, "size": size, "name": name, "ctype": contentType,
			"origin": origin, "fph": fph, "ts": now.UnixMilli(), "deleted": 0,
		},
	}); regRes == nil || !dlBool(regRes["ok"]) {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("登记服务暂不可用，请稍后重试"))
		return
	}

	orphanMinutes := env.Int("GC_ORPHAN_MINUTES", 15)
	if isPreview {
		orphanMinutes = 15
	}
	a.jsonResponse(c, 200, map[string]any{
		"success": true, "uploadMode": map[bool]string{true: "post", false: "put"}[post != nil],
		"url": putURL, "post": post, "publicUrl": publicURL, "key": key,
		"contentType": contentType, "expiresIn": 3600,
		"maxBytes": sizeLimit, "orphanMinutes": orphanMinutes,
	})
}

// ossSignGate implements signGate from spec-core §7 (per-IP + global daily quota).
func (a *App) ossSignGate(src string, size float64) map[string]any {
	day := gateDayKey()
	ipKey := "sg:" + day + ":" + src
	globalKey := "sg:" + day + ":__global__"
	unlockIP := lockKVKey(ipKey)
	defer unlockIP()
	unlockGlobal := lockKVKey(globalKey)
	defer unlockGlobal()
	perIP := a.Cfg.Int("SIGN_PER_IP_PER_DAY", 20)
	globalLimit := a.Cfg.Int("SIGN_GLOBAL_PER_DAY", 3000)
	globalBytes := int64(a.Cfg.Int("SIGN_GLOBAL_BYTES_PER_DAY", 20*1024*1024*1024))

	ipRec := map[string]any{}
	gRec := map[string]any{}
	if v, ok := a.KV.Get(ipKey); ok {
		_ = json.Unmarshal([]byte(v), &ipRec)
	}
	if v, ok := a.KV.Get(globalKey); ok {
		_ = json.Unmarshal([]byte(v), &gRec)
	}
	if ipRec == nil {
		ipRec = map[string]any{}
	}
	if gRec == nil {
		gRec = map[string]any{}
	}
	ipN, _ := numVal(ipRec["n"])
	gN, _ := numVal(gRec["n"])
	gB, _ := numVal(gRec["bytes"])
	if gN >= float64(globalLimit) || gB+size > float64(globalBytes) {
		return map[string]any{"error": "今天的上传配额已用完，请明天再试，或改用官网 / GitHub 外链。", "scope": "global"}
	}
	if ipN >= float64(perIP) {
		return map[string]any{"error": "上传请求过于频繁，请稍后再试。", "scope": "ip"}
	}
	ipRec["n"] = ipN + 1
	gRec["n"] = gN + 1
	gRec["bytes"] = gB + size
	a.KV.Put(ipKey, mustJSON(ipRec))
	a.KV.Put(globalKey, mustJSON(gRec))
	return nil
}

// handleMirrorSign implements GET /api/mirror-sign?url=...
func (a *App) handleMirrorSign(c *RequestContext) {
	key := a.Cfg.Get("SIGN_API_KEY", "")
	if key == "" {
		a.jsonResponse(c, 503, errBody("加速服务未配置"))
		return
	}
	target := strings.TrimSpace(Query(c.R, "url"))
	if !isGithubFileURL(target) {
		a.jsonResponse(c, 400, errBody("仅支持 GitHub 文件直链"))
		return
	}
	src := c.IP
	if len(src) > 64 {
		src = src[:64]
	}
	srcHash := sha256Hex(src)
	if len(srcHash) > 24 {
		srcHash = srcHash[:24]
	}
	if gate := a.mirrorSignGate(srcHash); gate != nil {
		a.jsonResponse(c, 429, gate)
		return
	}
	u := "https://download.classsoftwarehub.cn/sign?url=" + url.QueryEscape(target) + "&ip=" + url.QueryEscape(src)
	req, err := http.NewRequestWithContext(c.R.Context(), http.MethodGet, u, nil)
	if err != nil {
		a.jsonResponse(c, 502, errBody("签发加速链接失败"))
		return
	}
	req.Header.Set("X-Api-Key", key)
	req.Header.Set("User-Agent", "classsoftwarehub-worker")
	resp, err := a.HTTPClient.Do(req)
	if err != nil {
		a.jsonResponse(c, 502, errBody("签发加速链接失败"))
		return
	}
	defer resp.Body.Close()
	var payload map[string]any
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || json.NewDecoder(resp.Body).Decode(&payload) != nil || payload["url"] == nil {
		a.jsonResponse(c, 502, errBody("签发加速链接失败"))
		return
	}
	out := map[string]any{"success": true, "url": payload["url"], "expiresAt": nil, "ttl": nil}
	if n, ok := numVal(payload["expiresAt"]); ok {
		out["expiresAt"] = int64(n)
	}
	if n, ok := numVal(payload["ttl"]); ok {
		out["ttl"] = int64(n)
	}
	a.jsonResponse(c, 200, out)
}

func (a *App) mirrorSignGate(srcHash string) map[string]any {
	day := gateDayKey()
	key := "gate:ms:" + day
	unlock := lockKVKey(key)
	defer unlock()
	rec := map[string]any{}
	if v, ok := a.KV.Get(key); ok {
		_ = json.Unmarshal([]byte(v), &rec)
	}
	perIP, global := a.Cfg.Int("MIRROR_SIGN_PER_IP_PER_DAY", 300), a.Cfg.Int("MIRROR_SIGN_GLOBAL_PER_DAY", 20000)
	ips, _ := rec["ips"].(map[string]any)
	if ips == nil {
		ips = map[string]any{}
	}
	n, _ := numVal(rec["n"])
	ipN, _ := numVal(ips[srcHash])
	if n >= float64(global) || ipN >= float64(perIP) {
		scope := "ip"
		msg := "加速链接申请过于频繁，请稍后再试。"
		used, limit := ipN, float64(perIP)
		if n >= float64(global) {
			scope, msg, used, limit = "global", "今天的加速链接配额已用完，请明天再试。", n, float64(global)
		}
		return map[string]any{"error": msg, "scope": scope, "used": int64(used), "limit": int64(limit)}
	}
	rec["n"] = n + 1
	ips[srcHash] = ipN + 1
	rec["ips"] = ips
	rec["day"] = day
	a.KV.Put(key, mustJSON(rec))
	return nil
}

var embedRepoRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
var embedPathEscapeRE = regexp.MustCompile(`(?i)/%(?:2e|2f|5c)/`)
var embedCtrlRE = regexp.MustCompile(`[\x00-\x1f]`)

var embedHits = struct {
	sync.Mutex
	m map[string]*embedBucket
}{m: map[string]*embedBucket{}}

type embedBucket struct{ n int; reset int64 }

// handleEmbedSign implements GET /api/embed-sign.
func (a *App) handleEmbedSign(c *RequestContext) {
	secret := a.Cfg.Get("EMBED_SECRET", "")
	if secret == "" {
		a.jsonResponse(c, 503, errBody("内嵌签名未配置"))
		return
	}
	if !embedRateOK(c.IP) {
		a.jsonResponse(c, 429, errBody("打开过于频繁，请稍后再试"))
		return
	}
	raw := strings.TrimSpace(Query(c.R, "url"))
	var repo, path, q string
	if raw != "" {
		u, err := url.Parse(raw)
		if err != nil {
			a.jsonResponse(c, 400, errBody("GitHub 页面地址不合法"))
			return
		}
		if u.Scheme != "https" || (strings.ToLower(u.Host) != "github.com" && strings.ToLower(u.Host) != "www.github.com") ||
			u.User != nil || u.Port() != "" {
			a.jsonResponse(c, 400, errBody("仅支持 https://github.com 页面"))
			return
		}
		segs := splitNonEmpty(u.Path, '/')
		if len(segs) < 2 {
			a.jsonResponse(c, 400, errBody("GitHub 页面需包含 owner/repo"))
			return
		}
		repo = embedRepoOK(segs[0] + "/" + segs[1])
		path, q = u.Path, u.RawQuery
	} else {
		repo = embedRepoOK(Query(c.R, "repo"))
		if repo != "" {
			path = "/" + repo
		}
	}
	if repo == "" || path == "" || len(path) > 1200 || len(q) > 600 {
		a.jsonResponse(c, 400, errBody("仅支持 owner/repo 形式的 GitHub 仓库页面"))
		return
	}
	if !strings.HasPrefix(path, "/"+repo) || strings.ContainsRune(path, '\\') || embedPathEscapeRE.MatchString(path) ||
		embedCtrlRE.MatchString(path) || embedCtrlRE.MatchString(q) || hasDotSegment(path) {
		a.jsonResponse(c, 400, errBody("GitHub 页面路径不合法"))
		return
	}
	uaFp := sha256Hex(c.R.Header.Get("User-Agent"))
	if len(uaFp) > 24 {
		uaFp = uaFp[:24]
	}
	jti := make([]byte, 12)
	_, _ = rand.Read(jti)
	now := time.Now().UnixMilli()
	claim := map[string]any{
		"v": 1, "typ": "launch", "mode": "root", "repo": repo, "path": path, "q": q,
		"ua": uaFp, "exp": now + 120000, "jti": base64.RawURLEncoding.EncodeToString(jti),
	}
	payload := base64.RawURLEncoding.EncodeToString([]byte(mustJSON(claim)))
	sig := cshHMACBase64URL([]byte(secret), []byte(payload))
	token := payload + "." + sig
	launchURL := "https://gh.classsoftwarehub.cn:8083/_embed_auth?t=" + url.QueryEscape(token)
	c.W.Header().Set("Cache-Control", "no-store")
	a.jsonResponse(c, 200, map[string]any{
		"success": true, "url": launchURL, "repo": repo, "path": path,
		"launchExpiresAt": now + 120000, "grantExpiresAt": now + 900000,
	})
}

func embedRateOK(ip string) bool {
	now := time.Now().UnixMilli()
	embedHits.Lock()
	defer embedHits.Unlock()
	if len(embedHits.m) > 5000 {
		for k, v := range embedHits.m {
			if now >= v.reset {
				delete(embedHits.m, k)
			}
		}
	}
	b := embedHits.m[ip]
	if b == nil || now >= b.reset {
		b = &embedBucket{reset: now + 60000}
		embedHits.m[ip] = b
	}
	b.n++
	return b.n <= 12
}

// ---------- small shared helpers ----------

func strVal(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func numVal(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, !math.IsNaN(n)
	case float32:
		return float64(n), true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	}
	return 0, false
}

// Query returns a query parameter from the request.
func Query(r *http.Request, name string) string {
	return r.URL.Query().Get(name)
}

func gateDayKey() string {
	t := time.Now().Add(8 * time.Hour).UTC()
	return t.Format("2006-01-02")
}

func isGithubFileURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host == "github.com" || host == "www.github.com" {
		return matchedReleasePath.MatchString(u.Path)
	}
	return host == "objects.githubusercontent.com" || host == "github-releases.githubusercontent.com" ||
		host == "codeload.github.com" || host == "raw.githubusercontent.com"
}

var matchedReleasePath = regexp.MustCompile(`^/[^/]+/[^/]+/(releases/download|archive)/`)

func embedRepoOK(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) < 1 || len(s) > 220 || !embedRepoRE.MatchString(s) {
		return ""
	}
	parts := strings.Split(s, "/")
	if len(parts) != 2 || parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." ||
		strings.HasSuffix(parts[0], ".git") || strings.HasSuffix(parts[1], ".git") {
		return ""
	}
	return s
}

func splitNonEmpty(s string, sep byte) []string {
	out := []string{}
	for _, p := range strings.Split(s, string(sep)) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func hasDotSegment(path string) bool {
	for _, seg := range strings.Split(path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func cshHMACBase64URL(key, data []byte) string {
	return base64.RawURLEncoding.EncodeToString(hmacSHA256(key, data))
}
