package api

// License helpers and activation handler. Ported from the behavioral spec:
// code format (Crockford base32 + HMAC), token format, ban checks, per-device
// reputation and per-IP daily try caps. All helpers are prefixed with "risk" or
// "lic" to avoid collisions with other agents' files.

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	cshcrypto "classsoftwarehub-backend/internal/crypto"
)

// ---------- generic risk-prefixed KV helpers (shared with risk/admin files) ----------

func riskNow() int64 { return time.Now().UnixMilli() }

func riskEnvNum(cfg interface{ Get(string, string) string }, key string, fallback, min, max float64) float64 {
	raw := strings.TrimSpace(cfg.Get(key, ""))
	if raw == "" {
		return fallback
	}
	n, err := strconv.ParseFloat(raw, 64)
	if err != nil || math.IsNaN(n) {
		return fallback
	}
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func riskEnvFlag(s string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "off", "0", "false", "no", "":
		if s == "" {
			return fallback
		}
		return false
	case "on", "1", "true", "yes":
		return true
	}
	return fallback
}

func riskKvGet(kv riskKvStore, key string) map[string]any {
	if kv == nil {
		return nil
	}
	s, ok := kv.Get(key)
	if !ok {
		return nil
	}
	var v map[string]any
	if json.Unmarshal([]byte(s), &v) != nil || v == nil {
		return nil
	}
	return v
}

func riskKvAny(kv riskKvStore, key string) any {
	if kv == nil {
		return nil
	}
	s, ok := kv.Get(key)
	if !ok {
		return nil
	}
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return nil
	}
	return v
}

// riskDevIdxLoad 兼容 Node 裸数组与 {items:[...]} 两种设备索引形状；写回统一为数组。
func riskDevIdxLoad(kv riskKvStore) []any {
	items := riskSlice(riskKvAny(kv, "lic:dev:idx"))
	if items == nil {
		items = riskSlice(riskKvJson(kv, "lic:dev:idx")["items"])
	}
	if items == nil {
		items = []any{}
	}
	return items
}

func riskKvJson(kv riskKvStore, key string) map[string]any { return riskKvGet(kv, key) }

func riskKvSave(kv riskKvStore, key string, v any) {
	if kv == nil {
		return
	}
	b, err := json.Marshal(v)
	if err == nil {
		_ = kv.Put(key, string(b))
	}
}

func riskKvDelete(kv riskKvStore, key string) {
	if kv == nil {
		return
	}
	_ = kv.Delete(key)
}

func riskKvList(kv riskKvStore, prefix string) []string {
	if kv == nil {
		return nil
	}
	keys, err := kv.List(prefix)
	if err != nil {
		return nil
	}
	return keys
}

// riskKvStore is the minimal KV interface used by all helpers.
type riskKvStore interface {
	Get(key string) (string, bool)
	Put(key, value string) error
	Delete(key string) error
	List(prefix string) ([]string, error)
}

func riskAlive(v map[string]any, now int64) bool {
	if v == nil {
		return false
	}
	exp, ok := v["_exp"]
	if !ok || exp == nil {
		return true
	}
	e, ok := exp.(float64)
	if !ok {
		return true
	}
	return int64(e) > now
}

func riskNum(v any, fallback float64) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	case json.Number:
		f, _ := n.Float64()
		return f
	case string:
		text := strings.TrimSpace(n)
		if text == "" {
			return fallback
		}
		f, err := strconv.ParseFloat(text, 64)
		if err != nil {
			return fallback
		}
		return f
	}
	return fallback
}

func riskStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

func riskInt(v any, fallback int) int {
	n := int(riskNum(v, float64(fallback)))
	if n == 0 && v == nil {
		return fallback
	}
	return n
}

func riskSlice(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func riskMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func riskGateDay(now int64) string {
	return time.UnixMilli(now + 8*3600*1000).UTC().Format("2006-01-02")
}

func riskUtcDay(now int64) string {
	return time.UnixMilli(now).UTC().Format("2006-01-02")
}

// riskHtmlTime renders a timestamp in zh-CN style for error messages.
func riskHtmlTime(ms int64) string {
	t := time.UnixMilli(ms).In(time.FixedZone("CST", 8*3600))
	return t.Format("2006/1/2 15:04:05")
}

// ---------- license code / token ----------

const (
	licCodeAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
	licCodeEpochMs  = int64(1577836800000) // Date.UTC(2020,0,1)
	licCodeLen      = 16
)

var deviceIdRe = regexp.MustCompile(`(?i)[0-9a-f]{16,64}`)

func riskDeviceIdOk(s string) bool {
	if s == "" || len(s) < 16 || len(s) > 64 {
		return false
	}
	return deviceIdRe.MatchString(s)
}

func riskLicNormalize(input string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(input) {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'Z') {
			b.WriteRune(r)
		}
	}
	s := b.String()
	if len(s) == licCodeLen+3 && strings.HasPrefix(s, "CSH") {
		s = s[3:]
	}
	return s
}

func riskLicHex(b []byte) string { return hex.EncodeToString(b) }

func riskLicBase32Encode(raw []byte) string {
	var out strings.Builder
	var acc uint32
	var bits uint
	for _, v := range raw {
		acc = (acc << 8) | uint32(v)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out.WriteByte(licCodeAlphabet[(acc>>bits)&31])
		}
	}
	if bits > 0 {
		out.WriteByte(licCodeAlphabet[(acc<<(5-bits))&31])
	}
	return out.String()
}

func riskLicBase32Decode(code string) []byte {
	var acc uint32
	var bits uint
	out := make([]byte, 0, 16)
	for _, ch := range strings.ToUpper(code) {
		i := strings.IndexByte(licCodeAlphabet, byte(ch))
		if i < 0 {
			continue
		}
		acc = (acc << 5) | uint32(i)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out
}

func riskLicSecret(a *App) string { return a.Cfg.Get("CSH_LICENSE_SECRET", "") }

func riskLicMakeCode(a *App, serial int) (string, int) {
	now := riskNow()
	day := int((now-licCodeEpochMs)/86400000) & 0xffff
	payload := []byte{byte(day >> 8), byte(day), byte(serial >> 16), byte(serial >> 8), byte(serial)}
	mac := cshcrypto.HMACSHA256([]byte(riskLicSecret(a)), []byte("code|"+riskLicHex(payload)))[:5]
	body := riskLicBase32Encode(append(payload, mac...))
	var parts []string
	for i := 0; i < len(body); i += 4 {
		parts = append(parts, body[i:min(i+4, len(body))])
	}
	return "CSH-" + strings.Join(parts, "-"), serial
}

type licVerifyResult struct {
	OK       bool
	Reason   string
	IssuedAt int64
	Serial   int
}

func riskLicVerifyCode(a *App, code string) licVerifyResult {
	raw := riskLicBase32Decode(code)
	if len(raw) != 10 {
		return licVerifyResult{Reason: "format"}
	}
	payload, mac := raw[:5], raw[5:10]
	expected := cshcrypto.HMACSHA256([]byte(riskLicSecret(a)), []byte("code|"+riskLicHex(payload)))[:5]
	if !cshcrypto.ConstantTimeEqual(hex.EncodeToString(mac), hex.EncodeToString(expected)) {
		return licVerifyResult{Reason: "signature"}
	}
	days := (int(payload[0]) << 8) | int(payload[1])
	serial := (int(payload[2]) << 16) | (int(payload[3]) << 8) | int(payload[4])
	return licVerifyResult{OK: true, IssuedAt: licCodeEpochMs + int64(days)*86400000, Serial: serial}
}

func riskLicB64UrlEncode(b []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(b), "=")
}

func riskLicB64UrlDecode(s string) ([]byte, error) {
	pad := len(s) % 4
	if pad != 0 {
		s += strings.Repeat("=", 4-pad)
	}
	return base64.URLEncoding.DecodeString(s)
}

type licTokenPayload struct {
	V int    `json:"v"`
	D string `json:"d"`
	E int64  `json:"e"`
	N string `json:"n"`
}

func riskLicIssueToken(a *App, device, hint string, days int) (string, *licTokenPayload) {
	life := days
	if life <= 0 {
		life = a.Cfg.Int("CSH_LICENSE_DAYS", 365)
	}
	p := &licTokenPayload{V: 1, D: device, N: hint}
	if life > 0 {
		p.E = riskNow()/1000 + int64(life)*86400
	}
	body, _ := json.Marshal(p)
	mac := cshcrypto.HMACSHA256([]byte(riskLicSecret(a)), body)[:16]
	return riskLicB64UrlEncode(body) + "." + riskLicB64UrlEncode(mac), p
}

func riskLicVerifyToken(a *App, token, device string) *licTokenPayload {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return nil
	}
	body, err := riskLicB64UrlDecode(parts[0])
	if err != nil || len(body) == 0 {
		return nil
	}
	mac, err := riskLicB64UrlDecode(parts[1])
	if err != nil || len(mac) != 16 {
		return nil
	}
	expected := cshcrypto.HMACSHA256([]byte(riskLicSecret(a)), body)[:16]
	if !cshcrypto.ConstantTimeEqual(hex.EncodeToString(mac), hex.EncodeToString(expected)) {
		return nil
	}
	var p licTokenPayload
	if json.Unmarshal(body, &p) != nil {
		return nil
	}
	if p.V != 1 || p.D == "" || p.D != device {
		return nil
	}
	if p.E != 0 && p.E*1000 <= riskNow() {
		return nil
	}
	return &p
}

func riskLicVerifyBuild(a *App, buildID, signature string) bool {
	if buildID == "" || len(buildID) > 96 || strings.Contains(buildID, "|") {
		return false
	}
	sig, err := hex.DecodeString(signature)
	if err != nil || len(sig) != 32 {
		return false
	}
	payload := []byte("v1|" + buildID)
	for _, key := range []string{a.Cfg.Get("CSH_BUILD_SECRET", ""), a.Cfg.Get("CSH_BUILD_SECRET_OLD", "")} {
		if key == "" {
			continue
		}
		if cshcrypto.ConstantTimeEqual(hex.EncodeToString(sig), hex.EncodeToString(cshcrypto.HMACSHA256([]byte(key), payload))) {
			return true
		}
	}
	return false
}

// ---------- bans, bans message, activation record ----------

func riskLicBanInfo(kv riskKvStore, device string) map[string]any {
	if kv == nil || device == "" {
		return nil
	}
	rec := riskKvJson(kv, "lic:ban:"+device)
	if rec == nil {
		return nil
	}
	until := int64(riskNum(rec["until"], 0))
	if until > 0 && until <= riskNow() {
		return nil
	}
	return rec
}

func riskLicBanMessage(ban map[string]any) string {
	until := int64(riskNum(ban["until"], 0))
	reason := strings.TrimSpace(riskStr(ban["reason"]))
	tail := "永久停用"
	if until > 0 {
		tail = "解封时间 " + riskHtmlTime(until)
	}
	if reason != "" {
		return fmt.Sprintf("该设备已被停用（%s），%s。如有疑问请联系开发者。", reason, tail)
	}
	return fmt.Sprintf("该设备已被停用，%s。如有疑问请联系开发者。", tail)
}

func riskCodeIndexItems(kv riskKvStore) []any {
	items := []any{}
	if kv == nil {
		return items
	}
	raw, ok := kv.Get("lic:c:idx")
	if !ok {
		return items
	}
	txt := strings.TrimSpace(raw)
	if strings.HasPrefix(txt, "[") {
		if json.Unmarshal([]byte(txt), &items) != nil {
			items = []any{}
		}
		return items
	}
	var m map[string]any
	if json.Unmarshal([]byte(txt), &m) == nil {
		items = riskSlice(m["items"])
		if items == nil {
			items = riskSlice(m["list"])
		}
	}
	if items == nil {
		items = []any{}
	}
	return items
}

func riskCodeIndexSave(kv riskKvStore, items []any) {
	if kv == nil {
		return
	}
	if len(items) > 200 {
		items = items[:200]
	}
	if b, err := json.Marshal(items); err == nil {
		_ = kv.Put("lic:c:idx", string(b))
	}
}

func riskLicRecordActivation(kv riskKvStore, device, tail string, serial int, build, version string) {
	if kv == nil {
		return
	}
	now := riskNow()
	unlockCode := lockKVKey("lic:c:idx")
	defer unlockCode()
	entries := riskCodeIndexItems(kv)
	hit := false
	for _, item := range entries {
		m := riskMap(item)
		if m != nil && riskInt(m["s"], 0) == serial {
			m["u"] = device
			m["ua"] = now
			m["n"] = riskInt(m["n"], 0) + 1
			hit = true
			break
		}
	}
	if !hit && serial > 0 {
		entries = append([]any{map[string]any{
			"s": serial, "c": "", "at": 0, "note": "外部签发", "ext": 1,
			"u": device, "ua": now, "n": 1,
		}}, entries...)
	}
	riskCodeIndexSave(kv, entries)

	unlockDev := lockKVKey("lic:dev:idx")
	defer unlockDev()
	devs := riskDevIdxLoad(kv)
	row := map[string]any{
		"d": device, "at": now, "first": now, "tail": tail,
		"s": serial, "build": build, "ver": version,
	}
	found := false
	for i, item := range devs {
		m := riskMap(item)
		if m != nil && riskStr(m["d"]) == device {
			prevFirst := riskNum(m["first"], float64(now))
			row["first"] = int64(prevFirst)
			devs = append(devs[:i], devs[i+1:]...)
			found = true
			break
		}
	}
	_ = found
	devs = append([]any{row}, devs...)
	if len(devs) > 500 {
		devs = devs[:500]
	}
	riskKvSave(kv, "lic:dev:idx", devs)
}

// ---------- reputation helpers (used by activation and deviceGuard) ----------

type repTier struct{ PerMin, PerDay int }

var repTierRows = []struct {
	Path, MinKey, DayKey string
	DefMin, DefDay       int
}{
	{"/api/dl-ticket", "repDlTicketMin", "repDlTicketDay", 60, 1200},
	{"/api/oss-sign", "repOssSignMin", "repOssSignDay", 40, 800},
	{"/api/mirror-sign", "repMirrorSignMin", "repMirrorSignDay", 40, 800},
	{"/api/submit", "repSubmitMin", "repSubmitDay", 6, 30},
	{"/api/echocave", "repEchoMin", "repEchoDay", 20, 200},
	{"/api/feedback", "repFeedbackMin", "repFeedbackDay", 10, 100},
	{"/api/license/activate", "repActivateMin", "repActivateDay", 10, 60},
	{"/api/ping", "repPingMin", "repPingDay", 12, 2000},
}

func riskRepTierOf(path string, S map[string]any) *repTier {
	for _, row := range repTierRows {
		if path == row.Path || strings.HasPrefix(path, row.Path+"/") {
			min := row.DefMin
			day := row.DefDay
			if S != nil {
				if v, ok := S[row.MinKey]; ok {
					if n := riskInt(v, 0); n > 0 {
						min = n
					}
				}
				if v, ok := S[row.DayKey]; ok {
					if n := riskInt(v, 0); n > 0 {
						day = n
					}
				}
			}
			return &repTier{PerMin: min, PerDay: day}
		}
	}
	return nil
}

type repCheckResult struct {
	OK    bool
	Scope string
	Limit int
	Used  int
	Burst bool
}

func riskRepCheck(kv riskKvStore, device string, tier *repTier, path string, S map[string]any) repCheckResult {
	if tier == nil {
		return repCheckResult{OK: true}
	}
	now := riskNow()
	day := riskGateDay(now)
	minute := now / 60000
	key := "lic:rep:" + device + ":" + day
	unlock := lockKVKey(key)
	defer unlock()
	rec := riskKvJson(kv, key)
	if rec == nil || riskStr(rec["day"]) != day {
		rec = map[string]any{"day": day, "m": minute, "mn": 0, "n": 0}
	}
	if int64(riskNum(rec["m"], -1)) != minute {
		rec["m"] = minute
		rec["mn"] = 0
	}
	rec["_exp"] = now + 2*86400000
	n := riskInt(rec["n"], 0)
	mn := riskInt(rec["mn"], 0)
	if n >= tier.PerDay {
		return repCheckResult{Scope: "day", Limit: tier.PerDay, Used: n}
	}
	if mn >= tier.PerMin {
		return repCheckResult{Scope: "minute", Limit: tier.PerMin, Used: mn}
	}
	n++
	mn++
	rec["n"] = n
	rec["mn"] = mn
	riskKvSave(kv, key, rec)
	riskRepLogEvent(kv, device, map[string]any{"kind": "request", "path": path})
	threshold := 3
	if x := int(math.Ceil(float64(tier.PerMin) * 0.75)); x > threshold {
		threshold = x
	}
	return repCheckResult{OK: true, Used: n, Limit: tier.PerDay, Burst: mn >= threshold}
}

func riskRepLogEvent(kv riskKvStore, device string, ev map[string]any) {
	if kv == nil || device == "" {
		return
	}
	now := riskNow()
	key := "lic:ev:" + device
	unlock := lockKVKey(key)
	defer unlock()
	rec := riskKvJson(kv, key)
	events := []any{}
	prevKind := ""
	prevAt := int64(0)
	if rec != nil {
		events = riskSlice(rec["events"])
		prevKind = riskStr(rec["k"])
		prevAt = int64(riskNum(rec["at"], 0))
	}
	kind := riskStr(ev["kind"])
	if prevAt > 0 && now-prevAt < 600000 && prevKind == kind {
		return
	}
	item := map[string]any{"ts": now}
	for k, v := range ev {
		item[k] = v
	}
	events = append([]any{item}, events...)
	if len(events) > 80 {
		events = events[:80]
	}
	riskKvSave(kv, key, map[string]any{"at": now, "k": kind, "events": events})
}

// ---------- POST /api/license/activate ----------

func (a *App) handleLicenseActivate(c *RequestContext) {
	if c.Method != http.MethodPost {
		a.jsonResponse(c, http.StatusMethodNotAllowed, errBody("只接受 POST"))
		return
	}
	if riskLicSecret(a) == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("激活服务未配置"))
		return
	}
	var body map[string]any
	if json.Unmarshal(c.BodyBytes(), &body) != nil || body == nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	code := riskLicNormalize(riskStr(body["code"]))
	device := riskStr(body["device"])
	if len(device) > 64 {
		device = device[:64]
	}
	if len(code) != licCodeLen {
		a.jsonResponse(c, http.StatusBadRequest, errBody("激活码长度不对（应为 16 个字符）。"))
		return
	}
	if device == "" {
		a.jsonResponse(c, http.StatusBadRequest, errBody("缺少设备码。"))
		return
	}
	if !riskDeviceIdOk(device) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("设备码格式不对。"))
		return
	}

	S := riskSettingsOf(a)
	kv := a.KV
	if kv != nil {
		if ban := riskLicBanInfo(kv, device); ban != nil {
			a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
				"error": riskLicBanMessage(ban), "code": "csh_device_banned",
				"until": int64(riskNum(ban["until"], 0)),
			})
			return
		}
		tier := &repTier{PerMin: 10, PerDay: 60}
		chk := riskRepCheck(kv, device, tier, "/api/license/activate", S)
		if !chk.OK {
			riskRepLogEvent(kv, device, map[string]any{"kind": "rate_limited", "path": "/api/license/activate", "scope": chk.Scope, "used": chk.Used, "limit": chk.Limit})
			msg := "今日激活尝试次数过多，请明天再试。"
			if chk.Scope == "minute" {
				msg = "激活尝试过于频繁，请稍后再试。"
			}
			a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
				"error": msg, "code": "csh_device_rate_limited",
				"scope": chk.Scope, "limit": chk.Limit, "used": chk.Used,
			})
			return
		}
	}

	// Per-IP daily try cap.
	srcHash := cshcrypto.SHA256Hex([]byte(c.IP))[:24]
	tryLimit := int(max(1, riskNum(S["licTryPerDay"], 30)))
	now := riskNow()
	tryKey := "lic:try:" + riskGateDay(now) + ":" + srcHash
	if kv != nil {
		unlockTry := lockKVKey(tryKey)
		rec := riskKvJson(kv, tryKey)
		if rec == nil {
			rec = map[string]any{"day": riskGateDay(now), "n": 0}
		}
		if riskInt(rec["n"], 0) >= tryLimit {
			unlockTry()
			a.jsonResponse(c, http.StatusTooManyRequests, errBody("今日激活尝试次数过多，请明天再试或把设备码发给开发者。"))
			return
		}
		rec["n"] = riskInt(rec["n"], 0) + 1
		rec["_exp"] = now + 36*3600000
		riskKvSave(kv, tryKey, rec)
		unlockTry()
	}

	check := riskLicVerifyCode(a, code)
	if !check.OK {
		msg := "激活码格式不对。"
		if check.Reason == "signature" {
			msg = "激活码无效。"
		}
		a.jsonResponse(c, http.StatusBadRequest, errBody(msg))
		return
	}
	serial := check.Serial

	// Revocation via code index.
	if kv != nil {
		entries := riskCodeIndexItems(kv)
		for _, item := range entries {
			m := riskMap(item)
			if m != nil && riskInt(m["s"], 0) == serial && riskNum(m["r"], 0) > 0 {
				a.jsonResponse(c, http.StatusForbidden, errBody("激活码已被吊销，请联系开发者重新获取。"))
				return
			}
		}
	}

	// One-code-many-devices cap.
	maxDevices := int(math.Max(0, riskNum(S["licCodeMaxDevices"], 0)))
	if kv != nil && maxDevices > 0 {
		codeHash := cshcrypto.SHA256Hex([]byte(code))[:16]
		key := "lic:cu:" + codeHash
		unlockBind := lockKVKey(key)
		rec := riskKvJson(kv, key)
		bound := []string{}
		if rec != nil {
			for _, d := range riskSlice(rec["d"]) {
				bound = append(bound, riskStr(d))
			}
		}
		devHash := cshcrypto.SHA256Hex([]byte(device))[:16]
		newDev := true
		for _, d := range bound {
			if d == devHash {
				newDev = false
				break
			}
		}
		if newDev && len(bound) >= maxDevices {
			unlockBind()
			a.jsonResponse(c, http.StatusConflict, map[string]any{
				"error": fmt.Sprintf("这个激活码已绑定 %d 台设备（上限 %d 台）。换机请把设备码 %s 发给开发者申请解绑。", len(bound), maxDevices, device),
				"code":  "csh_code_exhausted", "bound": len(bound), "limit": maxDevices,
			})
			return
		}
		if newDev {
			bound = append(bound, devHash)
			riskKvSave(kv, key, map[string]any{"d": bound, "at": now, "_exp": now + 400*86400000})
		}
		unlockBind()
	}

	licDays := int(math.Max(1, riskNum(S["licDays"], 365)))
	token, payload := riskLicIssueToken(a, device, code[len(code)-4:], licDays)
	tail := code[len(code)-4:]
	build := riskStr(body["build"])
	if len(build) > 96 {
		build = build[:96]
	}
	version := riskStr(body["version"])
	if len(version) > 32 {
		version = version[:32]
	}
	if kv != nil {
		riskKvSave(kv, "lic:d:"+device, map[string]any{
			"at": now, "tail": tail, "serial": serial, "build": build, "ver": version,
			"_exp": now + 400*86400000,
		})
		riskRepLogEvent(kv, device, map[string]any{"kind": "activate", "serial": serial})
		riskLicRecordActivation(kv, device, tail, serial, build, version)
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": true, "message": "激活成功。", "token": token, "expiresAt": payload.E,
	})
}
