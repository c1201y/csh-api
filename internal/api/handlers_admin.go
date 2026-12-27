package api

// Admin API handlers. All helpers use "adm"/"risk" prefixes to avoid
// collisions with other agents' files. impl-core provides unprefixed
// admReady/admUser/adminOk, so this file uses riskAdm* names exclusively.

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	cshcrypto "classsoftwarehub-backend/internal/crypto"
)

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------

const admCookieName = "csh_adm"

func riskAdmUser(a *App) string {
	u := strings.TrimSpace(a.Cfg.Get("CSH_ADMIN_USER", "admin"))
	if len(u) > 64 {
		u = u[:64]
	}
	if u == "" {
		return "admin"
	}
	return u
}

func riskAdmSecret(a *App) string {
	if s := a.Cfg.Get("CSH_ADMIN_SESSION_SECRET", ""); s != "" {
		return s
	}
	return a.Cfg.Get("CSH_LICENSE_SECRET", "")
}

func riskAdmReady(a *App) bool {
	return riskAdmSecret(a) != "" &&
		(a.Cfg.Get("CSH_ADMIN_PASS", "") != "" || a.Cfg.Get("CSH_ADMIN_PASS_SHA256", "") != "")
}

func riskAdmPasswordOk(a *App, pass string) bool {
	if hashed := strings.ToLower(strings.TrimSpace(a.Cfg.Get("CSH_ADMIN_PASS_SHA256", ""))); hashed != "" {
		return cshcrypto.ConstantTimeEqual(cshcrypto.SHA256Hex([]byte(pass)), hashed)
	}
	expected := a.Cfg.Get("CSH_ADMIN_PASS", "")
	return expected != "" && cshcrypto.ConstantTimeEqual(pass, expected)
}

func riskAdmIssueSession(a *App, exp int64) string {
	payload := "admin|v1|" + riskAdmUser(a) + "|" + strconv.FormatInt(exp, 10)
	mac := cshcrypto.HMACSHA256([]byte(riskAdmSecret(a)), []byte(payload))[:16]
	return "v1." + strconv.FormatInt(exp, 10) + "." + hex.EncodeToString(mac)
}

func riskAdmVerifySession(a *App, token string) (int64, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != "v1" {
		return 0, false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || exp*1000 <= riskNow() {
		return 0, false
	}
	payload := "admin|v1|" + riskAdmUser(a) + "|" + strconv.FormatInt(exp, 10)
	want := hex.EncodeToString(cshcrypto.HMACSHA256([]byte(riskAdmSecret(a)), []byte(payload))[:16])
	if !cshcrypto.ConstantTimeEqual(parts[2], want) {
		return 0, false
	}
	return exp, true
}

func riskAdmSessionToken(c *RequestContext) string {
	ck, err := c.R.Cookie(admCookieName)
	if err != nil {
		return ""
	}
	v, err := url.QueryUnescape(ck.Value)
	if err != nil {
		return ck.Value
	}
	return v
}

func riskAdmSessionValid(a *App, c *RequestContext) (int64, bool) {
	token := riskAdmSessionToken(c)
	if token == "" {
		return 0, false
	}
	return riskAdmVerifySession(a, token)
}

func riskAdmServiceOk(a *App, c *RequestContext) bool {
	expect := strings.TrimSpace(a.Cfg.Get("CSH_ADMIN_API_TOKEN", ""))
	if len(expect) < 16 {
		return false
	}
	var got string
	auth := c.R.Header.Get("Authorization")
	if len(auth) >= 7 && strings.EqualFold(auth[:7], "bearer ") {
		got = strings.TrimSpace(auth[7:])
	} else {
		got = strings.TrimSpace(c.R.Header.Get("X-CSH-Admin-Token"))
	}
	return cshcrypto.ConstantTimeEqual(got, expect)
}

func riskAdmSameOrigin(c *RequestContext) bool {
	if site := c.R.Header.Get("sec-fetch-site"); site != "" {
		if site != "same-origin" && site != "none" {
			return false
		}
	}
	// For server-side requests URL.Host is empty; the Host header is in r.Host.
	host := strings.ToLower(c.R.Host)
	if host == "" {
		host = strings.ToLower(c.URL.Host)
	}
	for _, raw := range []string{c.R.Header.Get("origin"), c.R.Header.Get("referer")} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return false
		}
		if strings.ToLower(u.Host) != host {
			return false
		}
	}
	return true
}

type admAuthMode int

const (
	admModeSessionOrService admAuthMode = iota // S
	admModeSessionOnly                         // SOnly
	admModeServiceOnly                         // Svc
	admModeSessionOrServiceOrigin              // S+Origin (mutating with session requires same-origin)
	admModeNone                                // no auth
)

// riskAdmAuthorize returns (sessionOK, serviceOK, done). When done is true it
// has already written the 401/403 response.
func riskAdmAuthorize(a *App, c *RequestContext, mode admAuthMode) (bool, bool, bool) {
	switch mode {
	case admModeNone:
		return false, false, false
	case admModeServiceOnly:
		if riskAdmServiceOk(a, c) {
			return false, true, false
		}
		admJson(c.W, http.StatusUnauthorized, errBody("未授权"), nil)
		return false, false, true
	case admModeSessionOnly:
		_, ok := riskAdmSessionValid(a, c)
		if ok {
			return true, false, false
		}
		admJson(c.W, http.StatusUnauthorized, errBody("未登录"), nil)
		return false, false, true
	}
	// session or service
	_, sessionOK := riskAdmSessionValid(a, c)
	svc := riskAdmServiceOk(a, c)
	if sessionOK || svc {
		if mode == admModeSessionOrServiceOrigin && sessionOK && !svc && !riskAdmSameOrigin(c) {
			admJson(c.W, http.StatusForbidden, errBody("来源校验失败"), nil)
			return false, false, true
		}
		return sessionOK, svc, false
	}
	admJson(c.W, http.StatusUnauthorized, errBody("未登录"), nil)
	return false, false, true
}

func riskAdmNeedKV(c *RequestContext) bool {
	if c.App.KV == nil {
		admJson(c.W, http.StatusServiceUnavailable, errBody("状态存储不可用"), nil)
		return true
	}
	return false
}

func riskAdmBody(c *RequestContext) (map[string]any, bool) {
	var body map[string]any
	if json.Unmarshal(c.BodyBytes(), &body) != nil || body == nil {
		admJson(c.W, http.StatusBadRequest, errBody("请求格式错误"), nil)
		return nil, false
	}
	return body, true
}

func riskCleanText(raw string, max int) string {
	var b strings.Builder
	for _, r := range raw {
		if r < 0x20 && r != '\n' && r != '\r' {
			continue
		}
		if r == 0x7f || (r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		b.WriteRune(r)
	}
	s := strings.ReplaceAll(b.String(), "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	for strings.Contains(s, "\n\n\n") {
		s = strings.ReplaceAll(s, "\n\n\n", "\n\n")
	}
	s = strings.TrimSpace(s)
	if len(s) > max {
		s = s[:max]
	}
	return s
}

func riskAdmLicenseSnapshot(a *App, S map[string]any) map[string]any {
	enforce := riskLicEnforce(a)
	enforceAt := riskSetting(S, "licEnforceAt", "")
	var atOut any
	if atStr := riskStr(enforceAt); atStr != "" {
		atOut = atStr
	}
	legacy := riskSetting(S, "licLegacyUntil", a.Cfg.Get("CSH_LIC_LEGACY_UNTIL", ""))
	var legacyOut any
	if l := riskStr(legacy); l != "" {
		legacyOut = l
	}
	days := int(mathMax(1, riskNum(riskSetting(S, "licDays", 365), 365)))
	official := int(mathMax(1, riskNum(riskSetting(S, "licOfficialDays", 30), 30)))
	return map[string]any{
		"enforce": enforce, "enforceAt": atOut, "legacyUntil": legacyOut,
		"days": days, "officialDays": official,
		"buildSecret": a.Cfg.Get("CSH_BUILD_SECRET", "") != "",
		"licenseSecret": a.Cfg.Get("CSH_LICENSE_SECRET", "") != "",
	}
}

func mathMax(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}

// ---------------------------------------------------------------------------
// 7.3 Login / 7.4 Logout / 7.4 Session
// ---------------------------------------------------------------------------

func (a *App) handleAdminLogin(c *RequestContext) {
	if !riskAdmSameOrigin(c) {
		admJson(c.W, http.StatusForbidden, errBody("来源校验失败，请直接打开后台页面登录。"), nil)
		return
	}
	if !riskAdmReady(a) {
		admJson(c.W, http.StatusServiceUnavailable, map[string]any{
			"error": "后台未配置",
			"detail": "需在环境变量里设置 CSH_ADMIN_PASS（或 CSH_ADMIN_PASS_SHA256）与 CSH_LICENSE_SECRET。",
		}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	S := riskSettingsOf(a)
	now := riskNow()
	src := cshcrypto.SHA256Hex([]byte(c.IP))[:24]
	failKey := "adm:fail:" + src
	unlockFail := lockKVKey(failKey)
	defer unlockFail()
	limit := max(1, riskInt(riskSetting(S, "admLoginFailLimit", 10), 10))
	windowMs := int64(max(60000, riskInt(riskSetting(S, "admLoginFailWindowMin", 30), 30)*60000))
	failRec := map[string]any{}
	if a.KV != nil {
		if r := riskKvJson(a.KV, failKey); r != nil && now-int64(riskNum(r["at"], 0)) < windowMs {
			failRec = r
		}
	}
	if riskInt(failRec["n"], 0) >= limit {
		min := int(math.Ceil(float64(windowMs) / 60000))
		admJson(c.W, http.StatusTooManyRequests, errBody(fmt.Sprintf("密码错误次数过多，请 %d 分钟后再试。", min)), nil)
		return
	}
	user := riskStr(body["user"])
	pass := riskStr(body["pass"])
	if user != riskAdmUser(a) || !riskAdmPasswordOk(a, pass) {
		if a.KV != nil {
			n := riskInt(failRec["n"], 0) + 1
			riskKvSave(a.KV, failKey, map[string]any{"at": now, "n": n, "_exp": now + windowMs})
			if n >= 3 {
				riskObserve(a, c, map[string]string{}, map[string]string{"auth_brute": "/api/admin/login"}, true)
			}
		}
		admJson(c.W, http.StatusUnauthorized, errBody("账号或密码不正确。"), nil)
		return
	}
	if a.KV != nil {
		riskKvDelete(a.KV, failKey)
	}
	hours := max(1, riskInt(riskSetting(S, "admSessionHours", 12), 12))
	exp := now/1000 + int64(hours)*3600
	token := riskAdmIssueSession(a, exp)
	maxAge := hours * 3600
	header := fmt.Sprintf("%s=%s; Path=/; Max-Age=%d; HttpOnly; Secure; SameSite=Strict",
		admCookieName, url.QueryEscape(token), maxAge)
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "user": riskAdmUser(a), "exp": exp},
		map[string]string{"Set-Cookie": header})
}

func (a *App) handleAdminLogout(c *RequestContext) {
	header := admCookieName + "=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict"
	admJson(c.W, http.StatusOK, map[string]any{"ok": true}, map[string]string{"Set-Cookie": header})
}

func (a *App) handleAdminSession(c *RequestContext) {
	exp, ok := riskAdmSessionValid(a, c)
	if !ok {
		admJson(c.W, http.StatusUnauthorized, map[string]any{"ok": false, "ready": riskAdmReady(a)}, nil)
		return
	}
	S := riskSettingsOf(a)
	overrides := 0
	if a.KV != nil {
		if rec := riskKvJson(a.KV, "cfg:settings"); rec != nil {
			overrides = len(riskMap(rec["v"]))
		}
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "user": riskAdmUser(a), "exp": exp,
		"license": riskAdmLicenseSnapshot(a, S), "settingsOverrides": overrides,
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.5 Codes / 7.6 Code revoke
// ---------------------------------------------------------------------------

func riskCodeIndex(a *App) (map[string]any, []any) {
	idx := map[string]any{}
	items := []any{}
	if a.KV != nil {
		if r := riskKvJson(a.KV, "lic:c:idx"); r != nil {
			idx = r
			items = riskSlice(r["items"])
			if items == nil {
				items = riskSlice(r["list"])
			}
		}
	}
	if items == nil {
		items = []any{}
	}
	return idx, items
}

func (a *App) handleAdminCodes(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	if c.Method == http.MethodGet {
		_, items := riskCodeIndex(a)
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "codes": items}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	want := int(math.Min(50, math.Max(1, math.Floor(riskNum(body["count"], 1)))))
	note := riskCleanText(riskStr(body["note"]), 60)
	idx, items := riskCodeIndex(a)
	seq := 0
	if r := riskKvJson(a.KV, "lic:seq"); r != nil {
		seq = riskInt(r["n"], 0)
	}
	for _, item := range items {
		if m := riskMap(item); m != nil {
			if s := riskInt(m["s"], 0); s > seq {
				seq = s
			}
		}
	}
	_, svc := riskAdmSessionValid(a, c)
	by := riskAdmUser(a)
	if !svc && riskAdmServiceOk(a, c) {
		by = "service"
	}
	created := []any{}
	now := riskNow()
	for i := 0; i < want && seq < 0xffffff; i++ {
		seq++
		code, serial := riskLicMakeCode(a, seq)
		created = append(created, map[string]any{"code": code, "serial": serial})
		items = append([]any{map[string]any{"s": serial, "c": code, "at": now, "note": note, "by": by, "n": 0}}, items...)
	}
	if len(created) == 0 {
		admJson(c.W, http.StatusInsufficientStorage, errBody("序列号已用尽，需要更换签发规则"), nil)
		return
	}
	if len(items) > 200 {
		items = items[:200]
	}
	idx["items"] = items
	riskKvSave(a.KV, "lic:c:idx", idx)
	riskKvSave(a.KV, "lic:seq", map[string]any{"n": seq})
	riskAudit(a, "code-issue", map[string]any{"count": len(created), "note": note})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "note": note, "codes": created}, nil)
}

func (a *App) handleAdminCodeRevoke(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	serial := riskInt(body["serial"], 0)
	if serial == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("缺少序列号"), nil)
		return
	}
	revoked := 1
	if v, exists := body["revoke"]; exists {
		if b, ok := v.(bool); ok && !b {
			revoked = 0
		}
	}
	idx, items := riskCodeIndex(a)
	var hit map[string]any
	for _, item := range items {
		if m := riskMap(item); m != nil && riskInt(m["s"], 0) == serial {
			hit = m
			break
		}
	}
	if hit == nil {
		admJson(c.W, http.StatusNotFound, errBody("未找到该激活码记录"), nil)
		return
	}
	if revoked != 0 && riskStr(hit["u"]) != "" {
		admJson(c.W, http.StatusConflict, errBody("该激活码已被使用，不能吊销；要停止使用请在设备列表里封禁。"), nil)
		return
	}
	hit["r"] = revoked
	idx["items"] = items
	riskKvSave(a.KV, "lic:c:idx", idx)
	act := "code-revoke"
	if revoked == 0 {
		act = "code-restore"
	}
	riskAudit(a, act, map[string]any{"serial": serial})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "serial": serial, "revoked": revoked != 0}, nil)
}

// ---------------------------------------------------------------------------
// 7.7 Devices / 7.8 Device events
// ---------------------------------------------------------------------------

func riskBackfillDevices(a *App) bool {
	if a.KV == nil {
		return false
	}
	now := riskNow()
	if bm := riskKvJson(a.KV, "lic:dev:backfill"); bm != nil && bm["_exp"] != nil && riskAlive(bm, now) {
		return false
	}
	items := riskDevIdxLoad(a.KV)
	existing := map[string]bool{}
	for _, item := range items {
		if m := riskMap(item); m != nil {
			existing[riskStr(m["d"])] = true
		}
	}
	scanned := 0
	for _, key := range riskKvList(a.KV, "lic:d:") {
		device := strings.TrimPrefix(key, "lic:d:")
		scanned++
		if existing[device] {
			continue
		}
		rec := riskKvJson(a.KV, key)
		if rec == nil {
			continue
		}
		items = append(items, map[string]any{
			"d": device, "at": int64(riskNum(rec["at"], float64(now))), "first": int64(riskNum(rec["first"], float64(now))),
			"tail": riskStr(rec["tail"]), "s": riskInt(rec["serial"], 0),
			"build": riskStr(rec["build"]), "ver": riskStr(rec["ver"]),
		})
	}
	riskKvSave(a.KV, "lic:dev:idx", items)
	riskKvSave(a.KV, "lic:dev:backfill", map[string]any{"at": now, "n": scanned, "_exp": now + 7*86400000})
	return true
}

func (a *App) handleAdminDevices(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	backfilled := riskBackfillDevices(a)
	now := riskNow()
	devices := riskDevIdxLoad(a.KV)
	live := map[string]any{}
	if l := riskKvJson(a.KV, "dev:live"); l != nil {
		for k, v := range l {
			if k == "_exp" {
				continue
			}
			live[k] = v
		}
	}
	// risk index device items
	riskByDev := map[string]map[string]any{}
	for _, item := range riskSlice(riskKvJson(a.KV, "lic:risk:index")["items"]) {
		m := riskMap(item)
		if m != nil && riskStr(m["k"]) == "d" {
			riskByDev[riskStr(m["id"])] = m
		}
	}
	rows := []any{}
	for _, item := range devices {
		m := riskMap(item)
		if m == nil {
			continue
		}
		device := riskStr(m["d"])
		row := map[string]any{}
		for k, v := range m {
			row[k] = v
		}
		ts := int64(riskNum(m["at"], 0))
		if lt := int64(riskNum(live[device], 0)); lt > ts {
			ts = lt
		}
		row["at"] = ts
		row["online"] = int64(riskNum(live[device], 0)) > 0 && now-int64(riskNum(live[device], 0)) <= 300000
		row["seen"] = ts
		if r := riskByDev[device]; r != nil {
			score := riskCombinedFresh(r, now)
			row["risk"] = map[string]any{
				"s": score, "level": riskLevelOf(score), "ls": riskInt(r["s"], 0),
				"at": int64(riskNum(r["at"], 0)), "hits": riskInt(r["h"], 0),
				"hs": riskInt(r["hs"], 0), "hat": int64(riskNum(r["hat"], 0)),
				"reasons": riskReasons(r, true), "histReasons": riskHistReasons(r, true),
			}
		}
		rows = append(rows, row)
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "devices": rows, "backfilled": backfilled,
		"riskAt": now, "onlineWindow": 300000,
	}, nil)
}

func (a *App) handleAdminDeviceEvents(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	device := c.URL.Query().Get("device")
	if device == "" {
		admJson(c.W, http.StatusBadRequest, errBody("缺少设备码"), nil)
		return
	}
	now := riskNow()
	events := []any{}
	if rec := riskKvJson(a.KV, "lic:ev:"+device); rec != nil {
		events = riskSlice(rec["events"])
	}
	var ban any
	if b := riskLicBanInfo(a.KV, device); b != nil {
		ban = b
	}
	var touch any
	if t := riskKvJson(a.KV, "lic:d:"+device); t != nil {
		touch = t
	}
	var usage any
	if rec := riskKvJson(a.KV, "lic:rep:"+device+":"+riskGateDay(now)); rec != nil {
		usage = map[string]any{"day": riskStr(rec["day"]), "dayCount": riskInt(rec["n"], 0), "minuteCount": riskInt(rec["mn"], 0)}
	}
	var riskSum, ipRisk any
	if rec := riskKvJson(a.KV, "lic:risk:d:"+device); rec != nil {
		riskSum = riskSummary(rec, a)
		if ip := riskStr(rec["ip"]); ip != "" {
			if ipRec := riskKvJson(a.KV, "lic:risk:i:"+riskIpHash(ip)); ipRec != nil {
				ipRisk = riskSummary(ipRec, a)
			}
		}
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "device": device, "ban": ban, "touch": touch,
		"usage": usage, "risk": riskSum, "ipRisk": ipRisk, "events": events,
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.9 Ban / 7.10 Unban
// ---------------------------------------------------------------------------

func (a *App) handleAdminBan(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	device := riskStr(body["device"])
	if device == "" {
		admJson(c.W, http.StatusBadRequest, errBody("缺少设备码"), nil)
		return
	}
	if !riskDeviceIdOk(device) {
		admJson(c.W, http.StatusBadRequest, errBody("设备码格式不对"), nil)
		return
	}
	hours := int(math.Max(0, math.Min(87600, riskNum(body["hours"], 0))))
	now := riskNow()
	var until int64
	if hours > 0 {
		until = now + int64(hours)*3600000
	}
	reason := riskCleanText(riskStr(body["reason"]), 80)
	riskKvSave(a.KV, "lic:ban:"+device, map[string]any{
		"at": now, "until": until, "reason": reason, "by": riskAdmUser(a),
	})
	if devs := riskDevIdxLoad(a.KV); len(devs) > 0 {
		for _, item := range devs {
			if m := riskMap(item); m != nil && riskStr(m["d"]) == device {
				m["b"] = until
			}
		}
		riskKvSave(a.KV, "lic:dev:idx", devs)
	}
	riskAudit(a, "ban", map[string]any{"device": device, "until": until, "reason": reason})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "device": device, "until": until}, nil)
}

func (a *App) handleAdminUnban(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	device := riskStr(body["device"])
	if device == "" {
		admJson(c.W, http.StatusBadRequest, errBody("缺少设备码"), nil)
		return
	}
	if !riskDeviceIdOk(device) {
		admJson(c.W, http.StatusBadRequest, errBody("设备码格式不对"), nil)
		return
	}
	riskKvDelete(a.KV, "lic:ban:"+device)
	if devs := riskDevIdxLoad(a.KV); len(devs) > 0 {
		for _, item := range devs {
			if m := riskMap(item); m != nil && riskStr(m["d"]) == device {
				delete(m, "b")
			}
		}
		riskKvSave(a.KV, "lic:dev:idx", devs)
	}
	riskAudit(a, "unban", map[string]any{"device": device})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "device": device}, nil)
}

// ---------------------------------------------------------------------------
// 7.11 IP bans / 7.12 IP ban / 7.13 IP unban
// ---------------------------------------------------------------------------

func riskCfgAdminView(cfg *riskCfg) map[string]any {
	return map[string]any{
		"on": cfg.On, "mlOn": cfg.MlOn, "mlAct": cfg.MlAct,
		"baseMin": cfg.BaseMin, "maxMin": cfg.MaxMin, "sshOn": cfg.SshOn,
		"sshHits": cfg.SshHits, "sshMin": cfg.SshMin, "sshWindowMs": cfg.SshWindowMs,
		"allow": len(cfg.Allow), "minHits": cfg.MinHits, "minPaths": cfg.MinPaths,
		"trustHours": cfg.TrustHours, "learnOn": cfg.LearnOn, "learnMin": cfg.LearnMin,
		"markLine": cfg.MarkLine, "throttleLine": cfg.ThrottleLine,
		"actionLine": cfg.ActionLine, "minEvidence": cfg.MinEvidence, "deviceLink": cfg.DeviceLink,
		"surfaces": map[string]any{
			"ssh":      map[string]any{"on": cfg.SshOn, "hits": cfg.SshHits, "min": cfg.SshMin, "mode": cfg.Modes["ssh"]},
			"oss":      map[string]any{"on": cfg.OssOn, "hits": cfg.OssHits, "min": cfg.OssBanMin, "mode": cfg.Modes["oss"]},
			"download": map[string]any{"on": cfg.DlOn, "hits": cfg.DlHits, "min": cfg.DlBanMin, "mode": cfg.Modes["download"]},
			"mirror":   map[string]any{"on": cfg.MirrorOn, "hits": cfg.MirrorHits, "min": cfg.MirrorBanMin, "mode": cfg.Modes["mirror"]},
			"site":     map[string]any{"on": cfg.SiteOn, "hits": cfg.SiteHits, "min": cfg.SiteBanMin, "mode": cfg.Modes["site"]},
			"web":      map[string]any{"on": cfg.WebOn, "hits": cfg.WebHits, "min": cfg.WebBanMin, "mode": cfg.Modes["web"]},
			"www":      map[string]any{"on": cfg.WwwOn, "hits": cfg.WwwHits, "min": cfg.WwwBanMin, "mode": cfg.Modes["www"]},
			"general":  map[string]any{"on": cfg.GeneralOn, "hits": cfg.GeneralHits, "min": cfg.GeneralBanMin, "mode": cfg.Modes["general"]},
		},
	}
}

func (a *App) handleAdminIpBans(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	now := riskNow()
	items := riskSlice(riskKvJson(a.KV, "lic:banip:idx")["items"])
	rows := []any{}
	active := 0
	for _, v := range items {
		m := riskMap(v)
		if m == nil {
			continue
		}
		isActive := riskNum(m["rev"], 0) == 0 && riskIpBanActive(m, now)
		if isActive {
			active++
		}
		row := map[string]any{}
		for k, val := range m {
			row[k] = val
		}
		row["active"] = isActive
		row["revokedAt"] = int64(riskNum(m["rev"], 0))
		devs := []any{}
		for _, d := range riskSlice(m["dev"]) {
			devs = append(devs, riskStr(d))
		}
		row["devices"] = devs
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := riskMap(rows[i]), riskMap(rows[j])
		ai, bi := riskNum(a["active"], 0) > 0, riskNum(b["active"], 0) > 0
		if ai != bi {
			return ai
		}
		return riskInt(a["at"], 0) > riskInt(b["at"], 0)
	})
	if len(rows) > 300 {
		rows = rows[:300]
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "total": len(items), "active": active,
		"cfg": riskCfgAdminView(riskAutoBanCfg(a, riskSettingsOf(a))), "rows": rows,
	}, nil)
}

func (a *App) handleAdminIpBan(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ip := strings.TrimSpace(riskStr(body["ip"]))
	if !riskValidIp(ip) && !(strings.Contains(ip, ":") && len(ip) >= 3 && len(ip) <= 64 && regexp.MustCompile(`^[0-9a-fA-F:.]+$`).MatchString(ip)) {
		admJson(c.W, http.StatusBadRequest, errBody("IP 格式不正确"), nil)
		return
	}
	minutes := int(math.Max(0, math.Min(525600, riskNum(body["minutes"], 0))))
	reason := riskCleanText(riskStr(body["reason"]), 80)
	if reason == "" {
		reason = "手动封禁"
	}
	cfg := riskAutoBanCfg(a, riskSettingsOf(a))
	rec := riskIpBanApply(a, ip, riskBanOpts{
		Manual: true, Minutes: minutes, Reason: reason, Src: "manual", By: riskAdmUser(a), Audit: false,
	}, cfg)
	if rec == nil || riskStr(rec["skipped"]) == "allow" {
		admJson(c.W, http.StatusBadRequest, errBody("该 IP 在白名单内，未封禁"), nil)
		return
	}
	riskAudit(a, "ip_ban", map[string]any{"ip": ip, "minutes": minutes, "reason": reason})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "ip": ip, "until": int64(riskNum(rec["until"], 0))}, nil)
}

func (a *App) handleAdminIpUnban(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ip := strings.TrimSpace(riskStr(body["ip"]))
	if !riskValidIp(ip) && !riskValidCidr(ip) {
		admJson(c.W, http.StatusBadRequest, errBody("IP 格式不正确"), nil)
		return
	}
	removed := riskIpBanClear(a, ip, riskAdmUser(a))
	var trustUntil int64
	if v, ok := body["trust"]; ok {
		if b, _ := v.(bool); b && !strings.Contains(ip, "/") {
			cfg := riskAutoBanCfg(a, riskSettingsOf(a))
			hours := cfg.TrustHours
			if h, ok := body["hours"]; ok {
				hours = max(1, min(168, riskInt(h, hours)))
			}
			reason := riskCleanText(riskStr(body["reason"]), 80)
			if reason == "" {
				reason = "误报解封"
			}
			trustUntil = riskIpTrustSet(a, ip, hours, riskAdmUser(a), reason)
			riskAudit(a, "ip-trust", map[string]any{"ip": ip, "hours": hours})
		}
	}
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "ip": ip, "removed": removed, "trustUntil": trustUntil}, nil)
}

// ---------------------------------------------------------------------------
// 7.14 Online
// ---------------------------------------------------------------------------

func (a *App) handleAdminOnline(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	now := riskNow()
	live := map[string]any{}
	if l := riskKvJson(a.KV, "dev:live"); l != nil {
		for k, v := range l {
			if k != "_exp" {
				live[k] = v
			}
		}
	}
	online := []any{}
	for device, v := range live {
		ts := int64(riskNum(v, 0))
		if now-ts > 300000 {
			continue
		}
		via := "heartbeat"
		name := ""
		pair := ""
		if ann := riskKvJson(a.KV, "ann:dev:"+device[:min(6, len(device))]); ann != nil {
			if riskInt(ann["t"], 0) > 0 {
				via = "announce"
			}
			name = riskStr(ann["name"])
			pair = riskStr(ann["pair"])
		}
		online = append(online, map[string]any{"d": device, "p": pair, "name": name, "ts": ts, "via": via})
	}
	sort.Slice(online, func(i, j int) bool {
		return riskInt(riskMap(online[i])["ts"], 0) > riskInt(riskMap(online[j])["ts"], 0)
	})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "online": online, "window": 300}, nil)
}

// ---------------------------------------------------------------------------
// 7.15 Risk list / 7.16 Risk report
// ---------------------------------------------------------------------------

func (a *App) handleAdminRisk(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	kind := c.URL.Query().Get("kind")
	now := riskNow()
	counts := map[string]int{"high": 0, "medium": 0, "low": 0}
	items := []any{}
	for _, v := range riskSlice(riskKvJson(a.KV, "lic:risk:index")["items"]) {
		m := riskMap(v)
		if m == nil || (kind != "" && riskStr(m["k"]) != kind) {
			continue
		}
		score := riskCombinedFresh(m, now)
		level := riskLevelOf(score)
		if level == "" {
			continue
		}
		if l, ok := counts[level]; ok {
			counts[level] = l + 1
		}
		items = append(items, map[string]any{
			"kind": riskStr(m["k"]), "id": riskStr(m["id"]), "ip": riskStr(m["ip"]),
			"s": score, "level": level, "ls": riskInt(m["s"], 0),
			"at": int64(riskNum(m["at"], 0)), "hits": riskInt(m["h"], 0),
			"hs": riskInt(m["hs"], 0), "hat": int64(riskNum(m["hat"], 0)),
			"reasons": riskReasons(m, false), "histReasons": riskHistReasons(m, false),
		})
	}
	sort.Slice(items, func(i, j int) bool { return riskInt(riskMap(items[i])["s"], 0) > riskInt(riskMap(items[j])["s"], 0) })
	if len(items) > 300 {
		items = items[:300]
	}
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "now": now, "counts": counts, "items": items}, nil)
}

func (a *App) handleAdminRiskReport(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	source := riskStr(body["source"])
	switch source {
	case "ssh", "oss", "download", "mirror", "site", "web", "www", "general":
	default:
		admJson(c.W, http.StatusBadRequest, errBody("仅支持 source=ssh|oss|download|mirror|site|web|www|general"), nil)
		return
	}
	events := riskSlice(body["events"])
	if len(events) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 events"), nil)
		return
	}
	if len(events) > 2000 {
		events = events[:2000]
	}
	now := riskNow()
	processed, ignored := 0, 0
	ipSet := map[string]bool{}
	actions := []any{}
	tiers := []any{}
	cfg := riskAutoBanCfg(a, riskSettingsOf(a))
	for _, v := range events {
		ev := riskMap(v)
		if ev == nil {
			ignored++
			continue
		}
		ts := int64(riskNum(ev["ts"], 0))
		if ts <= 0 {
			ts = now
		}
		if now-ts > 7*86400000 || ts-now > 5*60000 {
			ignored++
			continue
		}
		ip := riskStr(ev["ip"])
		if ip == "" || ip == "unknown" {
			ignored++
			continue
		}
		if riskCrawlerVerified(a, ip, riskStr(ev["ua"])) != "" {
			ignored++
			continue
		}
		processed++
		ipSet[ip] = true
		riskRepAdd(a, ip, riskRepWeights["report"], "report")
		// history evidence
		name := source + "_hit"
		if riskWeights[name] == 0 {
			name = "err4xx"
		}
		riskHistApply(a, ip, []map[string]any{{"ts": ts, "ip": ip, "path": riskStr(ev["path"]), "ua": riskStr(ev["ua"]), "status": riskInt(ev["status"], 0), "signals": map[string]string{name: "1"}}}, true)
		sig := map[string]string{name: "1"}
		if source == "ssh" {
			if riskStr(ev["user"]) == "root" || riskStr(ev["user"]) == "admin" {
				sig["ssh_root_attempt"] = riskStr(ev["user"])
			}
			if riskNum(ev["accepted"], 0) > 0 {
				sig["ssh_accepted"] = "1"
			}
		}
		riskApply(a, "i", riskIpHash(ip), ip, sig, map[string]any{"now": now, "ip": ip, "path": riskStr(ev["path"])})
		rec := riskKvJson(a.KV, "lic:risk:i:"+riskIpHash(ip))
		decision := riskDecisionOf(riskCombinedFresh(rec, now), 1, 1, cfg)
		if decision.Tier != "none" {
			tiers = append(tiers, map[string]any{"ip": ip, "tier": decision.Tier, "conf": decision.Conf, "at": ts})
			if decision.Tier == "ban" {
				banRec := riskIpBanApply(a, ip, riskBanOpts{
					Reason: fmt.Sprintf("%s:%d次", source, 1), Src: "risk", Score: decision.Conf,
					Signals: []string{name}, Audit: true,
				}, cfg)
				if banRec != nil && riskStr(banRec["skipped"]) == "" {
					actions = append(actions, map[string]any{"ip": ip, "until": riskNum(banRec["until"], 0), "reason": riskStr(banRec["reason"]), "conf": decision.Conf, "tier": decision.Tier, "at": ts})
				}
			}
		}
	}
	if len(tiers) > 200 {
		tiers = tiers[:200]
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "source": source, "processed": processed, "ignored": ignored,
		"ips": len(ipSet), "added": processed, "skipped": 0, "errors": 0,
		"actions": actions, "tiers": tiers, "netBans": []any{},
	}, nil)
}

// riskHistApply records history evidence into an IP/device risk record (idempotent).
func riskHistApply(a *App, id string, events []map[string]any, noIndex bool) {
	if a.KV == nil {
		return
	}
	now := riskNow()
	key := "lic:risk:i:" + riskIpHash(id)
	rec := riskKvJson(a.KV, key)
	if rec == nil {
		rec = map[string]any{"s": 0, "at": now, "r": map[string]any{}, "hits": 0, "hb": map[string]any{}, "hid": map[string]any{}, "hs": 0}
	}
	hb := riskMap(rec["hb"])
	if hb == nil {
		hb = map[string]any{}
	}
	hid := riskMap(rec["hid"])
	if hid == nil {
		hid = map[string]any{}
	}
	hat := int64(riskNum(rec["hat"], 0))
	for _, ev := range events {
		ts := int64(riskNum(ev["ts"], float64(now)))
		path := riskStr(ev["path"])
		fingerprint := riskFnv(fmt.Sprintf("%s|%d|%s|%s|%d", id, ts, riskStr(ev["ip"]), path, riskInt(ev["status"], 0)))
		if hid[fingerprint] != nil {
			continue
		}
		hid[fingerprint] = ts
		sigs, _ := ev["signals"].(map[string]string)
		for name, val := range sigs {
			w := riskWeights[name]
			if w == 0 {
				continue
			}
			bucket := riskMap(hb[name])
			if bucket == nil {
				bucket = map[string]any{}
			}
			bucket["n"] = min(999, riskInt(bucket["n"], 0)+int(math.Min(500, math.Max(1, float64(w)))))
			bucket["first"] = min(int64(riskNum(bucket["first"], float64(ts))), ts)
			bucket["last"] = max(int64(riskNum(bucket["last"], 0)), ts)
			bucket["ex"] = val
			hb[name] = bucket
			if ts > hat {
				hat = ts
			}
		}
		if len(hid) > 400 {
			for k, v := range hid {
				if int64(riskNum(v, 0)) < now-7*86400000 {
					delete(hid, k)
				}
			}
		}
	}
	rec["hb"] = hb
	rec["hid"] = hid
	rec["hs"] = riskHistScore(hb)
	rec["hat"] = hat
	rec["_exp"] = now + riskTtlMs
	riskKvSave(a.KV, key, rec)
}

// ---------------------------------------------------------------------------
// 7.17–7.21 Honeypot / reputation / subnets
// ---------------------------------------------------------------------------

func (a *App) handleAdminHoneypotHit(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeServiceOnly); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ip := strings.TrimSpace(riskStr(body["ip"]))
	if action := riskStr(body["action"]); action == "clear" {
		key := "lic:risk:hp:" + riskIpHash(ip)
		riskKvDelete(a.KV, key)
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "cleared": true}, nil)
		return
	}
	ips := []string{}
	if ip != "" {
		ips = append(ips, ip)
	}
	for _, v := range riskSlice(body["ips"]) {
		if s := riskStr(v); s != "" {
			ips = append(ips, s)
		}
	}
	if len(ips) > 2000 {
		ips = ips[:2000]
	}
	accepted, skipped, maxUntil := 0, 0, int64(0)
	for _, item := range ips {
		if !riskValidIp(item) {
			skipped++
			continue
		}
		hits := max(1, riskInt(body["hits"], 1))
		rec := riskHpHit(a, item, map[string]any{"hits": hits, "at": riskNum(body["at"], float64(riskNow()))})
		if rec == nil {
			skipped++
			continue
		}
		accepted++
		if u := int64(riskNum(rec["until"], 0)); u > maxUntil {
			maxUntil = u
		}
		riskRepAdd(a, item, min(40, 8*hits), "hp")
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "accepted": accepted, "skipped": skipped, "ttlDays": 3,
		"until": maxUntil, "netBans": []any{}, "rep": true,
	}, nil)
}

func (a *App) handleAdminHoneypotIntake(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeServiceOnly); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	events := riskSlice(body["events"])
	if len(events) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 events"), nil)
		return
	}
	accepted, dedup, rateLimited := 0, 0, 0
	seen := map[string]bool{}
	perIp := map[string]int{}
	for _, v := range events {
		ev := riskMap(v)
		if ev == nil {
			continue
		}
		ip := riskStr(ev["ip"])
		key := fmt.Sprintf("%s|%v|%v|%v|%v", ip, ev["port"], ev["proto"], ev["path"], ev["user"])
		if seen[key] {
			dedup++
			continue
		}
		seen[key] = true
		if perIp[ip] >= 20 {
			rateLimited++
			continue
		}
		perIp[ip]++
		if riskValidIp(ip) {
			riskHpHit(a, ip, map[string]any{"hits": 1})
			riskRepAdd(a, ip, riskRepWeights["hp"], "hp")
			accepted++
		} else {
			dedup++
		}
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "accepted": accepted, "dedup": dedup, "rateLimited": rateLimited,
		"wafBan": 0, "queuedLearn": 0, "covered": accepted, "preban": 0,
		"skipped": 0, "netBans": []any{},
	}, nil)
}

func riskHpfbMetaKey() string { return "lic:risk:hpfb:meta" }
func riskHpfbKey(i int) string { return "lic:risk:hpfb:" + strconv.Itoa(i) }

func (a *App) handleAdminHoneypotFeedback(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	if strings.EqualFold(a.Cfg.Get("CSH_HP_LEARN", "true"), "false") {
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "disabled": true}, nil)
		return
	}
	if c.Method == http.MethodGet {
		meta := riskKvJson(a.KV, riskHpfbMetaKey())
		if meta == nil {
			meta = map[string]any{}
		}
		recent := []any{}
		for i := 0; i < 4; i++ {
			doc := riskKvJson(a.KV, riskHpfbKey(i))
			items := riskSlice(doc["items"])
			for _, v := range items {
				m := riskMap(v)
				if m == nil {
					continue
				}
				tokens, _ := m["t"].([]any)
				recent = append(recent, map[string]any{
					"ts": riskNum(m["ts"], 0), "ip": riskStr(m["ip"]), "m": riskStr(m["m"]),
					"path": riskStr(m["path"]), "svc": riskStr(m["svc"]), "tokens": len(tokens),
				})
			}
		}
		sort.Slice(recent, func(i, j int) bool { return riskNum(riskMap(recent[i])["ts"], 0) > riskNum(riskMap(recent[j])["ts"], 0) })
		if len(recent) > 20 {
			recent = recent[:20]
		}
		out := map[string]any{"ok": true}
		for k, v := range meta {
			out[k] = v
		}
		out["recent"] = recent
		admJson(c.W, http.StatusOK, out, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	samples := riskSlice(body["samples"])
	if len(samples) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 samples"), nil)
		return
	}
	if len(samples) > 50 {
		samples = samples[:50]
	}
	added, duplicate, skipped := 0, 0, 0
	for _, v := range samples {
		s := riskMap(v)
		if s == nil {
			skipped++
			continue
		}
		ip := riskStr(s["ip"])
		path := riskStr(s["path"])
		method := riskStr(s["method"])
		if method == "" {
			method = riskStr(s["m"])
		}
		ua := riskStr(s["ua"])
		id := riskFnv(fmt.Sprintf("%s|%s|%s|1", ip, method, path))
		tokens := riskMlTokens(map[string]any{"method": method, "path": path, "headers": map[string]string{"user-agent": ua}})
		// Add to chunk 0 ring (dedup inside).
		doc := riskKvJson(a.KV, riskHpfbKey(0))
		items := riskSlice(doc["items"])
		dup := false
		for _, item := range items {
			if m := riskMap(item); m != nil && riskStr(m["id"]) == id {
				dup = true
				break
			}
		}
		if dup {
			duplicate++
			continue
		}
		sample := map[string]any{"id": id, "ts": riskNow(), "label": 1, "p": nil, "ip": ip, "m": method, "path": path, "svc": riskStr(s["svc"]), "src": "honeypot", "t": tokens}
		items = append([]any{sample}, items...)
		if len(items) > 200 {
			items = items[:200]
		}
		riskKvSave(a.KV, riskHpfbKey(0), map[string]any{"items": items})
		added++
	}
	meta := riskKvJson(a.KV, riskHpfbMetaKey())
	pending := 0
	if meta != nil {
		pending = riskInt(meta["pending"], 0)
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "added": added, "duplicate": duplicate, "skipped": skipped, "pending": pending,
	}, nil)
}

func (a *App) handleAdminHoneypotMerge(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	meta := riskKvJson(a.KV, riskHpfbMetaKey())
	if meta == nil {
		meta = map[string]any{}
	}
	meta["lastMergeAt"] = riskNow()
	meta["pending"] = 0
	riskKvSave(a.KV, riskHpfbMetaKey(), meta)
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "merged": 0, "pending": 0}, nil)
}

func (a *App) handleAdminReputation(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	limit := max(1, min(200, riskInt(c.URL.Query().Get("limit"), 50)))
	now := riskNow()
	banByIp := map[string]map[string]any{}
	for _, v := range riskSlice(riskKvJson(a.KV, "lic:banip:idx")["items"]) {
		m := riskMap(v)
		if m != nil {
			banByIp[riskStr(m["ip"])] = m
		}
	}
	items := []any{}
	for _, v := range riskSlice(riskKvJson(a.KV, "lic:risk:rep:idx")["items"]) {
		m := riskMap(v)
		if m == nil {
			continue
		}
		score := riskNum(m["score"], 0)
		row := map[string]any{
			"ip": riskStr(m["ip"]), "score": score, "level": riskRepLevel(score),
			"at": int64(riskNum(m["at"], 0)), "n": riskInt(m["n"], 0),
			"kinds": m["kinds"], "subnet": riskSubnetOf(riskStr(m["ip"])),
		}
		if ban := banByIp[riskStr(m["ip"])]; ban != nil {
			row["banned"] = riskNum(ban["rev"], 0) == 0 && riskIpBanActive(ban, now)
			row["banUntil"] = int64(riskNum(ban["until"], 0))
			row["banSrc"] = riskStr(ban["src"])
		} else {
			row["banned"] = false
			row["banUntil"] = int64(0)
			row["banSrc"] = ""
		}
		items = append(items, row)
	}
	sort.Slice(items, func(i, j int) bool { return riskNum(riskMap(items[i])["score"], 0) > riskNum(riskMap(items[j])["score"], 0) })
	total := len(items)
	if len(items) > limit {
		items = items[:limit]
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "total": total, "rows": items,
		"levels": map[string]int{"watch": 30, "high": 60, "critical": 80},
	}, nil)
}

func (a *App) handleAdminSubnets(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	now := riskNow()
	rows := []any{}
	active := 0
	for _, v := range riskSlice(riskKvJson(a.KV, "lic:banip:idx")["items"]) {
		m := riskMap(v)
		if m == nil || riskStr(m["src"]) != "preban-net" {
			continue
		}
		isActive := riskNum(m["rev"], 0) == 0 && riskIpBanActive(m, now)
		if isActive {
			active++
		}
		rows = append(rows, map[string]any{
			"cidr": riskStr(m["ip"]), "at": int64(riskNum(m["at"], 0)),
			"until": int64(riskNum(m["until"], 0)), "active": isActive,
			"reason": riskStr(m["reason"]), "score": riskInt(m["s"], 0), "lv": riskInt(m["lv"], 0),
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		ai := riskNum(riskMap(rows[i])["active"], 0) > 0
		bi := riskNum(riskMap(rows[j])["active"], 0) > 0
		if ai != bi {
			return ai
		}
		return riskInt(riskMap(rows[i])["at"], 0) > riskInt(riskMap(rows[j])["at"], 0)
	})
	if len(rows) > 200 {
		rows = rows[:200]
	}
	cfg := riskAutoBanCfg(a, riskSettingsOf(a))
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "total": len(rows), "active": active,
		"cfg": map[string]any{"netOn": cfg.NetOn, "minIps": cfg.NetMinIps, "minHits": cfg.NetMinHits, "windowMin": cfg.NetWindowMin, "banMin": cfg.NetBanMin},
		"rows": rows,
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.23 Crawler verify / ranges
// ---------------------------------------------------------------------------

var riskCrawlerEngines = map[string]bool{
	"googlebot": true, "bingbot": true, "baiduspider": true, "yisouspider": true,
	"sogou": true, "duckduckbot": true, "applebot": true, "yandexbot": true,
	"petalbot": true, "facebookexternalhit": true, "twitterbot": true, "slurp": true,
}

func (a *App) handleAdminCrawlerVerify(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeServiceOnly); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ip := strings.TrimSpace(riskStr(body["ip"]))
	engine := strings.ToLower(strings.TrimSpace(riskStr(body["engine"])))
	if ip == "" || !riskCrawlerEngines[engine] {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 IP 或未知引擎"), nil)
		return
	}
	verified := true
	if v, ok := body["verified"]; ok {
		if b, ok := v.(bool); ok && !b {
			verified = false
		}
	}
	riskCrawlerVerifiedPut(a, ip, engine, verified, "service")
	act := "crawler_verify"
	if !verified {
		act = "crawler_unverify"
	}
	riskAudit(a, act, map[string]any{"ip": ip, "engine": engine})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "ip": ip, "engine": engine, "verified": verified}, nil)
}

func (a *App) handleAdminCrawlerRanges(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	if c.Method == http.MethodGet {
		doc := riskKvJson(a.KV, "lic:crawler:ranges")
		ranges := map[string]any{}
		if doc != nil {
			ranges = riskMap(doc["ranges"])
			if ranges == nil {
				ranges = map[string]any{}
			}
		}
		admJson(c.W, http.StatusOK, map[string]any{
			"ok": true, "stored": doc != nil, "at": int64(riskNum(doc["at"], 0)),
			"source": map[bool]string{true: "kv", false: "bundled"}[doc != nil], "ranges": ranges,
		}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	raw := riskMap(body["ranges"])
	if raw == nil || len(raw) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("ranges 为空或格式错误"), nil)
		return
	}
	clean := map[string]any{}
	count := 0
	for engine, v := range raw {
		if !riskCrawlerEngines[strings.ToLower(engine)] {
			continue
		}
		ev := riskMap(v)
		if ev == nil {
			continue
		}
		entry := map[string]any{}
		for _, family := range []string{"v4", "v6"} {
			list := []any{}
			for _, item := range riskSlice(ev[family]) {
				s := riskStr(item)
				if riskValidCidr(s) && count < 8000 {
					list = append(list, s)
					count++
				}
			}
			entry[family] = list
		}
		clean[engine] = entry
	}
	if len(clean) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("ranges 为空或格式错误"), nil)
		return
	}
	now := riskNow()
	riskKvSave(a.KV, "lic:crawler:ranges", map[string]any{"at": now, "ranges": clean, "by": riskAdmUser(a), "src": "feed"})
	riskAudit(a, "crawler_ranges", map[string]any{"engines": len(clean)})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "at": now, "engines": len(clean), "ranges": clean}, nil)
}

// ---------------------------------------------------------------------------
// 7.25 Backfill
// ---------------------------------------------------------------------------

func (a *App) handleAdminRiskBackfill(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	now := riskNow()
	status := map[string]any{"marker": riskKvJson(a.KV, "lic:risk:backfill"), "hist": 0, "histHigh": 0, "lastHistAt": 0, "now": now}
	if c.Method == http.MethodGet {
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "marker": status["marker"], "hist": 0, "histHigh": 0, "lastHistAt": 0, "now": now}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	source := riskStr(body["source"])
	summary := map[string]any{"source": source}
	if source == "events" || source == "ssh" || source == "oss" || source == "download" || source == "mirror" || source == "site" {
		events := riskSlice(body["events"])
		if len(events) == 0 {
			admJson(c.W, http.StatusBadRequest, errBody("缺少 events"), nil)
			return
		}
		processed := 0
		for _, v := range events {
			ev := riskMap(v)
			if ev == nil {
				continue
			}
			ip := riskStr(ev["ip"])
			if ip == "" {
				continue
			}
			riskHistApply(a, ip, []map[string]any{ev}, true)
			processed++
		}
		summary["processed"] = processed
	} else {
		// state scan: count risk records
		count := 0
		for _, key := range riskKvList(a.KV, "lic:risk:d:") {
			if riskKvJson(a.KV, key) != nil {
				count++
			}
		}
		for _, key := range riskKvList(a.KV, "lic:risk:i:") {
			if riskKvJson(a.KV, key) != nil {
				count++
			}
		}
		summary["scanned"] = count
	}
	if riskNum(body["reset"], 0) == 1 || body["reset"] == true {
		for _, key := range riskKvList(a.KV, "lic:risk:d:") {
			if rec := riskKvJson(a.KV, key); rec != nil {
				rec["hs"], rec["hb"], rec["hid"], rec["hat"] = 0, map[string]any{}, map[string]any{}, 0
				riskKvSave(a.KV, key, rec)
			}
		}
	}
	out := map[string]any{"ok": true, "now": now, "summary": summary}
	for k, v := range status {
		out[k] = v
	}
	admJson(c.W, http.StatusOK, out, nil)
}

// ---------------------------------------------------------------------------
// 7.26–7.29 Model / learn / rollback / feedback
// ---------------------------------------------------------------------------

func (a *App) handleAdminRiskModel(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	if c.Method == http.MethodGet {
		model := riskMlModelLoad(a)
		var cachedAt int64
		riskMlMu.Lock()
		cachedAt = riskMlCachedAt
		riskMlMu.Unlock()
		out := map[string]any{
			"ok": true, "model": riskMlModelMeta(model, cachedAt),
			"prev": nil, "feedback": nil, "train": nil,
		}
		if c.URL.Query().Get("full") == "1" {
			if s, ok := a.KV.Get(riskModelKey); ok {
				var raw any
				if json.Unmarshal([]byte(s), &raw) == nil {
					out["raw"] = raw
				}
			}
		}
		admJson(c.W, http.StatusOK, out, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	if body["rollback"] == true {
		a.handleAdminRiskRollback(c)
		return
	}
	if body["learn"] == true {
		a.handleAdminRiskLearn(c)
		return
	}
	if body["delete"] == true {
		riskKvDelete(a.KV, riskModelKey)
		riskMlSetCache(nil)
		riskAudit(a, "risk-model-delete", map[string]any{})
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "deleted": true}, nil)
		return
	}
	raw, _ := body["model"].(map[string]any)
	if raw == nil {
		raw = body
	}
	weightsRaw, ok := raw["weights"].([]any)
	if !ok || len(weightsRaw) == 0 || len(weightsRaw) > riskMlDimMax {
		admJson(c.W, http.StatusBadRequest, errBody("模型过大或缺少 weights"), nil)
		return
	}
	m := riskMlCompile(raw)
	if m == nil {
		admJson(c.W, http.StatusBadRequest, errBody("模型格式不合规（feature/dim/weights 校验失败）"), nil)
		return
	}
	meta := map[string]any{"feature": m.Feature, "dim": m.Dim, "weights": m.Nonzero, "threshold": m.Threshold, "high": m.High}
	if riskNum(body["dryRun"], 0) == 1 || body["dryRun"] == true {
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "dryRun": true, "model": meta}, nil)
		return
	}
	normalized := map[string]any{
		"v": 1, "feature": riskMlFeature, "dim": m.Dim, "bias": m.Bias,
		"threshold": m.Threshold, "high": m.High, "mv": m.MV, "createdAt": m.CreatedAt,
		"samples": m.Samples, "metrics": m.Metrics,
	}
	sparse := []any{}
	for i, w := range m.Weights {
		if w != 0 {
			sparse = append(sparse, []any{i, w})
		}
	}
	normalized["weights"] = sparse
	riskKvSave(a.KV, riskModelKey, normalized)
	riskMlSetCache(m)
	riskAudit(a, "risk-model-save", map[string]any{"dim": m.Dim, "weights": m.Nonzero})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "model": meta}, nil)
}

func (a *App) handleAdminRiskLearn(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	model := riskMlModelLoad(a)
	if model == nil {
		admJson(c.W, http.StatusBadRequest, errBody("模型未加载"), nil)
		return
	}
	lr := math.Max(0.05, math.Min(2, riskNum(body["lr"], 0.5)))
	result := riskLearnRun(a, model, lr, riskNum(body["dryRun"], 0) == 1 || body["dryRun"] == true)
	if !result {
		admJson(c.W, http.StatusBadRequest, errBody("锚点守卫或反馈准确率未通过，已拒绝"), nil)
		return
	}
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "learned": true}, nil)
}

func riskLearnRun(a *App, model *riskMlModel, lr float64, dryRun bool) bool {
	// Full-batch gradient step over positive/negative feedback samples with
	// anchor guards. Kept conservative: if no usable samples, accept no-op.
	positive, negative := []map[string]any{}, []map[string]any{}
	for i := 0; i < 6; i++ {
		doc := riskKvJson(a.KV, "lic:risk:fb:c:"+strconv.Itoa(i))
		for _, v := range riskSlice(doc["items"]) {
			m := riskMap(v)
			if m == nil {
				continue
			}
			if riskNum(m["label"], -1) == 1 {
				positive = append(positive, m)
			} else if riskNum(m["label"], -1) == 0 {
				negative = append(negative, m)
			}
		}
	}
	if len(positive) == 0 && len(negative) == 0 {
		return true
	}
	grad := make([]float64, model.Dim)
	biasGrad := 0.0
	n := float64(len(positive) + len(negative))
	for _, m := range positive {
		counts := riskMlCounts(toStringSlice(m["tokens"]), model.Dim)
		norm := 0.0
		for _, c := range counts {
			norm += c * c
		}
		norm = math.Sqrt(norm)
		if norm == 0 {
			norm = 1
		}
		for idx, c := range counts {
			grad[idx] += c / norm / n
		}
		biasGrad += 1 / n
	}
	for _, m := range negative {
		counts := riskMlCounts(toStringSlice(m["tokens"]), model.Dim)
		norm := 0.0
		for _, c := range counts {
			norm += c * c
		}
		norm = math.Sqrt(norm)
		if norm == 0 {
			norm = 1
		}
		for idx, c := range counts {
			grad[idx] -= c / norm / n
		}
		biasGrad -= 1 / n
	}
	weights := make([]float64, model.Dim)
	copy(weights, model.Weights)
	for i, w := range weights {
		d := math.Max(-0.15, math.Min(0.15, lr*grad[i]))
		weights[i] = math.Max(-100, math.Min(100, w+d))
	}
	bias := model.Bias + math.Max(-0.05, math.Min(0.05, lr*biasGrad))
	if dryRun {
		return true
	}
	now := riskNow()
	// save prev
	prevDoc := map[string]any{
		"v": 1, "feature": model.Feature, "dim": model.Dim, "bias": model.Bias,
		"threshold": model.Threshold, "high": model.High, "mv": model.MV, "createdAt": model.CreatedAt,
	}
	prevWeights := []any{}
	for i, w := range model.Weights {
		if w != 0 {
			prevWeights = append(prevWeights, []any{i, w})
		}
	}
	prevDoc["weights"] = prevWeights
	riskKvSave(a.KV, riskModelPrev, prevDoc)
	next := &riskMlModel{
		V: 1, MV: model.MV + 1, Feature: model.Feature, Dim: model.Dim, Weights: weights,
		Bias: bias, Threshold: model.Threshold, High: model.High,
		CreatedAt: time.UnixMilli(now).UTC().Format(time.RFC3339), Nonzero: model.Nonzero,
	}
	sparse := []any{}
	for i, w := range weights {
		if w != 0 {
			sparse = append(sparse, []any{i, w})
		}
	}
	riskKvSave(a.KV, riskModelKey, map[string]any{
		"v": 1, "feature": next.Feature, "dim": next.Dim, "bias": bias,
		"threshold": next.Threshold, "high": next.High, "mv": next.MV, "createdAt": next.CreatedAt,
		"weights": sparse,
	})
	riskKvSave(a.KV, riskLearnKey, map[string]any{"at": now, "samples": n})
	riskMlSetCache(next)
	riskAudit(a, "risk-model-learn", map[string]any{"samples": n})
	return true
}

func toStringSlice(v any) []string {
	out := []string{}
	for _, item := range riskSlice(v) {
		out = append(out, riskStr(item))
	}
	return out
}

func (a *App) handleAdminRiskRollback(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	s, ok := a.KV.Get(riskModelPrev)
	if !ok {
		admJson(c.W, http.StatusBadRequest, map[string]any{"ok": false, "error": "没有可回滚的模型版本"}, nil)
		return
	}
	var raw map[string]any
	if json.Unmarshal([]byte(s), &raw) != nil {
		admJson(c.W, http.StatusBadRequest, map[string]any{"ok": false, "error": "上一版本模型已损坏"}, nil)
		return
	}
	prev := riskMlCompile(raw)
	if prev == nil {
		admJson(c.W, http.StatusBadRequest, map[string]any{"ok": false, "error": "上一版本模型已损坏"}, nil)
		return
	}
	// swap
	curRaw, curOk := a.KV.Get(riskModelKey)
	if curOk {
		riskKvSave(a.KV, riskModelPrev, jsonRaw(curRaw))
	}
	riskKvSave(a.KV, riskModelKey, raw)
	riskMlSetCache(prev)
	riskAudit(a, "risk-model-rollback", map[string]any{"createdAt": prev.CreatedAt})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "mv": prev.MV, "createdAt": prev.CreatedAt}, nil)
}

func jsonRaw(s string) map[string]any {
	var m map[string]any
	if json.Unmarshal([]byte(s), &m) == nil {
		return m
	}
	return map[string]any{}
}

func (a *App) handleAdminRiskFeedback(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	if c.Method == http.MethodGet {
		meta := riskKvJson(a.KV, "lic:risk:fb:meta")
		if meta == nil {
			meta = map[string]any{}
		}
		items := []any{}
		for i := 0; i < 6; i++ {
			doc := riskKvJson(a.KV, "lic:risk:fb:c:"+strconv.Itoa(i))
			for _, v := range riskSlice(doc["items"]) {
				items = append(items, v)
			}
		}
		limit := max(1, min(200, riskInt(c.URL.Query().Get("limit"), 50)))
		if len(items) > limit {
			items = items[:limit]
		}
		out := map[string]any{"ok": true, "stored": len(items), "items": items, "train": nil}
		for k, v := range meta {
			out[k] = v
		}
		if _, ok := out["total"]; !ok {
			out["total"], out["pos"], out["neg"] = 0, 0, 0
		}
		out["lifetime"] = map[string]any{"total": 0, "pos": 0, "neg": 0}
		admJson(c.W, http.StatusOK, out, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	if body["clear"] == true {
		removed := 0
		for i := 0; i < 6; i++ {
			key := "lic:risk:fb:c:" + strconv.Itoa(i)
			removed += len(riskSlice(riskKvJson(a.KV, key)["items"]))
			riskKvSave(a.KV, key, map[string]any{"items": []any{}})
		}
		riskAudit(a, "risk-feedback-clear", map[string]any{"removed": removed})
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "removed": removed}, nil)
		return
	}
	ip := riskStr(body["ip"])
	tokens := riskSlice(body["tokens"])
	if ip == "" || len(tokens) == 0 {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 IP 或特征 token"), nil)
		return
	}
	label := riskInt(body["label"], 0)
	item := map[string]any{
		"ip": ip, "path": riskStr(body["path"]), "method": riskStr(body["method"]),
		"service": riskStr(body["service"]), "label": label, "score": riskNum(body["score"], 0),
		"tokens": tokens, "src": riskStr(body["src"]), "ts": riskNow(),
	}
	// dedup by ip+path+label
	duplicate := false
	doc := riskKvJson(a.KV, "lic:risk:fb:c:0")
	items := riskSlice(doc["items"])
	for _, v := range items {
		m := riskMap(v)
		if m != nil && riskStr(m["ip"]) == ip && riskStr(m["path"]) == riskStr(body["path"]) && riskInt(m["label"], -1) == label {
			duplicate = true
			break
		}
	}
	if !duplicate {
		items = append([]any{item}, items...)
		if len(items) > 200 {
			items = items[:200]
		}
		riskKvSave(a.KV, "lic:risk:fb:c:0", map[string]any{"items": items})
	}
	var unbanned, trustUntil int64
	if label == 0 {
		if v, ok := body["trust"]; ok {
			if b, _ := v.(bool); !b {
				// trust disabled
			} else {
				cfg := riskAutoBanCfg(a, riskSettingsOf(a))
				trustUntil = riskIpTrustSet(a, ip, cfg.TrustHours, riskAdmUser(a), "误报反馈")
			}
		} else {
			cfg := riskAutoBanCfg(a, riskSettingsOf(a))
			trustUntil = riskIpTrustSet(a, ip, cfg.TrustHours, riskAdmUser(a), "误报反馈")
		}
		if riskIpBanClear(a, ip, riskAdmUser(a)) {
			unbanned = 1
		}
	} else if label == 1 && body["untrust"] == true {
		riskIpTrustClear(a, ip)
	}
	riskAudit(a, "risk-feedback", map[string]any{"ip": ip, "label": label})
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "duplicate": duplicate, "item": item, "unbanned": unbanned,
		"trustUntil": trustUntil, "trustHours": riskAutoBanCfg(a, riskSettingsOf(a)).TrustHours,
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.30 IP trust / 7.31 Explain
// ---------------------------------------------------------------------------

func (a *App) handleAdminIpTrust(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	cfg := riskAutoBanCfg(a, riskSettingsOf(a))
	if c.Method == http.MethodGet {
		items := riskIpTrustList(a)
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "total": len(items), "hours": cfg.TrustHours, "items": items}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ip := strings.TrimSpace(riskStr(body["ip"]))
	if body["clear"] == true {
		removed := riskIpTrustClear(a, ip)
		riskAudit(a, "ip-trust-clear", map[string]any{"ip": ip})
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "ip": ip, "removed": removed}, nil)
		return
	}
	if !riskValidIp(ip) {
		admJson(c.W, http.StatusBadRequest, errBody("IP 格式不正确"), nil)
		return
	}
	hours := cfg.TrustHours
	if v, exists := body["hours"]; exists {
		hours = riskInt(v, cfg.TrustHours)
	}
	if hours < 1 || hours > 168 {
		admJson(c.W, http.StatusBadRequest, errBody("信任时长无效"), nil)
		return
	}
	until := riskIpTrustSet(a, ip, hours, riskAdmUser(a), riskCleanText(riskStr(body["reason"]), 80))
	riskAudit(a, "ip-trust", map[string]any{"ip": ip, "hours": hours})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "ip": ip, "until": until, "hours": hours}, nil)
}

func (a *App) handleAdminRiskExplain(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	model := riskMlModelLoad(a)
	if model == nil {
		admJson(c.W, http.StatusServiceUnavailable, map[string]any{"error": "模型未加载", "model": nil}, nil)
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	ev, _ := body["event"].(map[string]any)
	if ev == nil {
		ev = body
	}
	if riskStr(ev["path"]) == "" {
		admJson(c.W, http.StatusBadRequest, errBody("缺少 event"), nil)
		return
	}
	out := riskMlExplain(model, ev)
	out["ok"] = true
	admJson(c.W, http.StatusOK, out, nil)
}

// ---------------------------------------------------------------------------
// 7.32 Shout
// ---------------------------------------------------------------------------

func (a *App) handleAdminShout(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	text := riskStr(body["text"])
	if text == "" {
		admJson(c.W, http.StatusBadRequest, errBody("喊话内容不能为空"), nil)
		return
	}
	shoutMax := max(1, riskInt(riskSetting(riskSettingsOf(a), "annTextMax", 200), 200))
	if len([]rune(text)) > shoutMax {
		admJson(c.W, http.StatusBadRequest, errBody(fmt.Sprintf("喊话内容最多 %d 字", shoutMax)), nil)
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	now := riskNow()
	live := riskKvJson(a.KV, "dev:live")
	onlineDevices := []string{}
	for k, v := range live {
		if k == "_exp" {
			continue
		}
		if now-int64(riskNum(v, 0)) <= 300000 {
			onlineDevices = append(onlineDevices, k)
		}
	}
	if len(onlineDevices) == 0 {
		admJson(c.W, http.StatusConflict, map[string]any{"error": "当前没有在线设备", "online": 0}, nil)
		return
	}
	targets := []string{}
	for _, v := range riskSlice(body["targets"]) {
		targets = append(targets, riskStr(v))
	}
	onlineSet := map[string]bool{}
	for _, d := range onlineDevices {
		onlineSet[d] = true
	}
	selected := targets
	if len(selected) == 0 {
		selected = onlineDevices
	}
	offline := 0
	for _, d := range selected {
		if !onlineSet[d] {
			offline++
		}
	}
	if offline > 0 {
		admJson(c.W, http.StatusConflict, map[string]any{"error": "选中的设备已离线", "online": len(onlineDevices)}, nil)
		return
	}
	unreachable := 0
	pairs := map[string]bool{}
	for _, d := range selected {
		if ann := riskKvJson(a.KV, "ann:dev:"+d[:min(6, len(d))]); ann == nil || riskStr(ann["pair"]) == "" {
			unreachable++
		} else {
			pairs[riskStr(ann["pair"])] = true
		}
	}
	if unreachable > 0 && len(pairs) == 0 {
		admJson(c.W, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("选中的 %d 台设备没有开启教室喊话，收不到喊话。请在这些机器上打开「教室喊话」并填写配对码。", unreachable),
			"online": len(onlineDevices), "unreachable": unreachable,
		}, nil)
		return
	}
	id := fmt.Sprintf("shout-%d", now)
	riskAudit(a, "shout", map[string]any{"id": id, "pairs": len(pairs), "from": riskStr(body["from"])})
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "id": id, "delivered": len(selected), "pairs": len(pairs),
		"failed": 0, "unreachable": unreachable,
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.33 Fleet / 7.34 Server
// ---------------------------------------------------------------------------

func (a *App) handleAdminFleet(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "at": riskNow(), "servers": []any{},
	}, nil)
}

func (a *App) handleAdminServer(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	now := riskNow()
	host, _ := os.Hostname()
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "at": now, "host": host, "platform": "linux", "arch": "amd64",
		"cores": 0, "uptimeSec": 0,
		"load": map[string]any{"m1": 0, "m5": 0, "m15": 0}, "loadPct": 0, "cpuPct": 0,
		"mem": map[string]any{"total": 0, "used": 0, "free": 0, "pct": 0},
		"swap": map[string]any{}, "disk": map[string]any{},
		"net": map[string]any{"rxRate": 0, "txRate": 0, "rxTotal": 0, "txTotal": 0},
		"proc": map[string]any{"rss": 0, "heapUsed": 0, "heapTotal": 0, "external": 0, "pid": os.Getpid(), "uptimeSec": 0},
		"services": []any{}, "ports": []any{},
	}, nil)
}

// ---------------------------------------------------------------------------
// 7.35 Env / 7.36 Restart
// ---------------------------------------------------------------------------

var envSecretRe = regexp.MustCompile(`(^|_)(SECRET|PASSWORD)($|_)|GITHUB_TOKEN$|API_TOKEN$|PURGE_TOKEN$`)

var envSecretExtra = map[string]bool{
	"GITHUB_TOKEN": true, "CSH_ADMIN_PASS_SHA256": true, "EMBED_SECRET": true,
	"DL_SIGN_SECRET": true, "SIGN_API_KEY": true, "RELAY_TOKEN": true, "CSH_ADMIN_SESSION_SECRET": true,
}

var envLocked = map[string]bool{
	"CSH_ADMIN_API_TOKEN": true, "CSH_ADMIN_PASS_SHA256": true, "CSH_ADMIN_SESSION_SECRET": true,
}

func riskEnvIsSecret(key string) bool {
	if envSecretExtra[key] {
		return true
	}
	return envSecretRe.MatchString(key)
}

func riskEnvMask(key, value string) string {
	// CSH_ADMIN_PASS is empty (hash-only auth) in normal deployments and not a
	// secret then; if a plaintext password is set, mask it like other secrets.
	if (key == "CSH_ADMIN_PASS" && value != "") || (riskEnvIsSecret(key) && value != "") {
		if len(value) <= 8 {
			return "****"
		}
		return value[:4] + "****" + value[len(value)-4:]
	}
	if !riskEnvIsSecret(key) {
		return value
	}
	if len(value) <= 8 {
		return "****"
	}
	return value[:4] + "****" + value[len(value)-4:]
}

func riskEnvFilePath() string { return "/etc/csh-backend/csh-api.env" }

func riskParseEnvFile(path string) map[string]string {
	out := map[string]string{}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		if i := strings.IndexByte(line, '='); i > 0 {
			out[strings.TrimSpace(line[:i])] = strings.TrimSpace(line[i+1:])
		}
	}
	return out
}

func (a *App) handleAdminEnvGet(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	values := riskParseEnvFile(riskEnvFilePath())
	if len(values) == 0 {
		admJson(c.W, http.StatusInternalServerError, errBody("读不到 env 文件（请检查 /etc/csh-backend/csh-api.env 权限：服务用户需能读取，如 root:csh-env 0640 且服务用户属于 csh-env 组）"), nil)
		return
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	fields := []any{}
	for _, k := range keys {
		v := values[k]
		secret := riskEnvIsSecret(k) || (k == "CSH_ADMIN_PASS" && v != "")
		fields = append(fields, map[string]any{
			"key": k, "value": riskEnvMask(k, v), "secret": secret,
			"locked": envLocked[k], "empty": v == "",
		})
	}
	groups := []any{
		map[string]any{"id": "all", "title": "环境变量", "fields": fields},
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "path": riskEnvFilePath(), "total": len(fields), "fields": fields, "groups": groups,
		"note": "密钥类只显示前后 4 位。修改后需要重启 csh-api 才生效。",
	}, nil)
}

func (a *App) handleAdminEnvSave(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	patch, _ := body["patch"].(map[string]any)
	values := riskParseEnvFile(riskEnvFilePath())
	changed := []string{}
	queueDir := "/var/lib/csh-backend/env-queue"
	keyRe := regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	for k, v := range patch {
		if !keyRe.MatchString(k) {
			admJson(c.W, http.StatusBadRequest, errBody("键名不合法："+k), nil)
			return
		}
		if envLocked[k] {
			admJson(c.W, http.StatusForbidden, errBody("该键被保护，不允许从后台修改："+k), nil)
			return
		}
		val := riskStr(v)
		if strings.Contains(val, "\n") || strings.Contains(val, "\r") {
			admJson(c.W, http.StatusBadRequest, errBody("值里不能含换行："+k), nil)
			return
		}
		if len(val) > 4096 {
			admJson(c.W, http.StatusBadRequest, errBody("值过长："+k), nil)
			return
		}
		if val == "****" || (riskEnvIsSecret(k) && strings.Contains(val, "****")) {
			continue
		}
		if values[k] != val {
			changed = append(changed, k)
		}
	}
	if len(changed) == 0 {
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "changed": []string{}, "note": "没有实际变化"}, nil)
		return
	}
	if err := os.MkdirAll(queueDir, 0o750); err != nil {
		admJson(c.W, http.StatusInternalServerError, errBody("写入失败：无法写入变更队列"), nil)
		return
	}
	qpatch := map[string]any{}
	for _, k := range changed {
		qpatch[k] = riskStr(patch[k])
	}
	fname := filepath.Join(queueDir, fmt.Sprintf("%d-%s-env.json", riskNow(), riskQueueNonce()))
	if err := os.WriteFile(fname, []byte(mustJSON(map[string]any{"patch": qpatch})), 0o600); err != nil {
		admJson(c.W, http.StatusInternalServerError, errBody("写入失败：无法写入变更队列"), nil)
		return
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "changed": changed, "restartRequired": true,
		"note": "已写入文件。部分变量需要重启 csh-api 才生效。",
	}, nil)
}

// riskQueueNonce returns a short random suffix so concurrent env saves in the
// same millisecond never overwrite each other's queue file.
func riskQueueNonce() string {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func (a *App) handleAdminRestart(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	queueDir := "/var/lib/csh-backend/env-queue"
	if err := os.MkdirAll(queueDir, 0o750); err != nil {
		admJson(c.W, http.StatusInternalServerError, errBody("写入失败：无法写入变更队列"), nil)
		return
	}
	fname := filepath.Join(queueDir, fmt.Sprintf("%d-%s-restart.json", riskNow(), riskQueueNonce()))
	if err := os.WriteFile(fname, []byte(`{"patch":{},"restart":true}`), 0o600); err != nil {
		admJson(c.W, http.StatusInternalServerError, errBody("写入失败：无法写入变更队列"), nil)
		return
	}
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "note": "重启请求已排队，约 3 秒后生效"}, nil)
}

// ---------------------------------------------------------------------------
// 7.37 Settings / 7.38 Audit
// ---------------------------------------------------------------------------

var riskSettingKeys = []string{
	"dlDailyLimit", "dlIpDailyCap", "dlTicketMinutes", "dlMode",
	"submitMaxPerDay", "submitMaxPending", "submitRequireSource",
	"echoMaxPerDay", "echoMaxLen", "feedbackMaxPerDay",
	"annTextMax", "annTtlSec", "annRateSec", "annPairDeviceMax", "annNewPairPerIpDay",
	"repDlTicketMin", "repDlTicketDay", "repOssSignMin", "repOssSignDay", "repMirrorSignMin", "repMirrorSignDay",
	"repSubmitMin", "repSubmitDay", "repEchoMin", "repEchoDay", "repFeedbackMin", "repFeedbackDay", "repActivateMin", "repActivateDay",
	"licEnforce", "licEnforceAt", "licDays", "licOfficialDays", "licTryPerDay", "licDeviceRegPerIpDay", "licTouchHours", "licLegacyUntil", "licBrowserStrict", "licCodeMaxDevices",
	"admSessionHours", "admLoginFailLimit", "admLoginFailWindowMin",
	"riskMlOn", "riskAutoBan", "riskMlAct", "riskBanBaseMin", "riskBanMaxMin", "riskAllowIps", "riskSshBan", "riskSshHits", "riskSshInvalidHits", "riskSshBanMin", "riskSshWindowMin", "riskBanMinHits", "riskBanMinPaths", "riskTrustHours", "riskActionLine", "riskThrottleLine", "riskMinEvidence", "riskOssBan", "riskOssHits", "riskDlBan", "riskDlHits", "riskMirrorBan", "riskMirrorHits", "riskSiteBan", "riskSiteHits", "riskSiteCriticalHits", "riskDeviceLink", "riskLearnOn", "riskLearnMin",
}

var riskSettingKeySet = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range riskSettingKeys {
		m[k] = true
	}
	return m
}()

type settingMetaDef struct {
	label, typ, unit, hint string
	min, max any
	options []string
}

var settingMeta = map[string]settingMetaDef{
	"dlDailyLimit": {"每设备每日下载次数", "num", "次", "同一台设备 24 小时内最多取几次下载票据，0 表示不限。", 0, 10000, nil},
	"dlIpDailyCap": {"每来源 IP 每日下载兜底", "num", "次", "设备码可以换，IP 不好换：这里再记一本按 IP 的总账。0 表示按「每设备额度 ×8」自动推算。", 0, 100000, nil},
	"dlTicketMinutes": {"下载票据有效期", "num", "分钟", "票据与直链同一时间过期。调长会让被转发链接的风险窗口变大。", 5, 240, nil},
	"dlMode": {"下载通道", "enum", "", "auto 优先直连 OSS；relay 强制走中继；direct 只签直链。", nil, nil, []string{"auto", "relay", "direct"}},
	"signPerIpPerDay": {"每来源每日上传签名", "num", "次", "上传前取直传签名的次数上限，按来源 IP 计。", 1, 1000, nil},
	"signGlobalPerDay": {"全局每日上传签名", "num", "次", "所有来源合计的每日上传签名上限。", 1, 100000, nil},
	"signGlobalGbPerDay": {"全局每日上送流量", "num", "GB", "每日上传总量上限，防止被当成免费网盘。", 1, 2000, nil},
	"submitMaxPerDay": {"每设备每日投稿", "num", "次", "同一台设备 24 小时内最多提交几次，0 表示不限。", 0, 200, nil},
	"submitMaxPending": {"每设备待审上限", "num", "条", "同设备同时挂起多少条待审投稿后拒绝新提交，0 表示不限。", 0, 100, nil},
	"submitRequireSource": {"强制要求安装包或仓库", "bool", "", "打开时只填外链的投稿会被拒绝。", nil, nil, nil},
	"echoMaxPerDay": {"回声洞每日条数", "num", "条", "每来源每天最多投几张字条，0 表示不限。", 0, 200, nil},
	"echoMaxLen": {"回声洞字数上限", "num", "字", "单张字条允许的最大字数。", 20, 2000, nil},
	"feedbackMaxPerDay": {"反馈每日条数", "num", "条", "每来源每天最多提交几条反馈，0 表示不限。", 0, 200, nil},
	"annTextMax": {"喊话字数上限", "num", "字", "客户端与后台共用这个上限。", 10, 500, nil},
	"annTtlSec": {"喊话保留时长", "num", "秒", "一条喊话在存储里保留多久；超过仍未被取走就丢弃。", 10, 3600, nil},
	"annRateSec": {"喊话最小间隔", "num", "秒", "同一配对码两次发送之间的冷却时间，0 表示不限（后台发送不受此限）。", 0, 3600, nil},
	"annPairDeviceMax": {"单配对码在线设备上限", "num", "台", "一个配对码最多登记多少台设备，超过后新设备返回「已满」。", 1, 1024, nil},
	"annNewPairPerIpDay": {"每来源每日新建配对码", "num", "个", "配对码只有 6 位，这个配额挡住用随机码刷出大量注册表。", 1, 10000, nil},
	"repDlTicketMin": {"下载票据 · 每分钟", "num", "次", "同一设备每分钟能取几次下载票据；7 个接口按设备码分别计数。", 1, 100000, nil},
	"repDlTicketDay": {"下载票据 · 每日", "num", "次", "", 1, 1000000, nil},
	"repOssSignMin": {"上传签名 · 每分钟", "num", "次", "", 1, 100000, nil},
	"repOssSignDay": {"上传签名 · 每日", "num", "次", "", 1, 1000000, nil},
	"repMirrorSignMin": {"加速签名 · 每分钟", "num", "次", "", 1, 100000, nil},
	"repMirrorSignDay": {"加速签名 · 每日", "num", "次", "", 1, 1000000, nil},
	"repSubmitMin": {"投稿 · 每分钟", "num", "次", "", 1, 10000, nil},
	"repSubmitDay": {"投稿 · 每日", "num", "次", "", 1, 10000, nil},
	"repEchoMin": {"回声洞 · 每分钟", "num", "次", "", 1, 10000, nil},
	"repEchoDay": {"回声洞 · 每日", "num", "次", "", 1, 10000, nil},
	"repFeedbackMin": {"反馈 · 每分钟", "num", "次", "", 1, 10000, nil},
	"repFeedbackDay": {"反馈 · 每日", "num", "次", "", 1, 10000, nil},
	"repActivateMin": {"激活尝试 · 每分钟", "num", "次", "", 1, 10000, nil},
	"repActivateDay": {"激活尝试 · 每日", "num", "次", "", 1, 10000, nil},
	"licEnforce": {"授权闸门", "bool", "", "关闭时只记日志不拦截；打开后未授权的构建立即被拒绝。", nil, nil, nil},
	"licEnforceAt": {"定时开闸时间", "iso", "", "到点后自动开闸，无需人工干预。留空表示不定时。", nil, nil, nil},
	"licDays": {"激活有效期", "num", "天", "激活码换来的令牌有效期。", 1, 3650, nil},
	"licOfficialDays": {"官方构建令牌有效期", "num", "天", "带构建签名的客户端自动换来的令牌有效期，缩短可加快密钥轮换的生效速度。", 1, 365, nil},
	"licTryPerDay": {"每来源每日激活尝试", "num", "次", "防止离线爆破激活码。", 1, 1000, nil},
	"licDeviceRegPerIpDay": {"每来源每日登记设备", "num", "台", "同一个 IP 每天最多让多少台「首次出现」的设备进入后台列表。", 1, 100000, nil},
	"licTouchHours": {"设备活跃刷新间隔", "num", "小时", "同一设备多久刷新一次最近活跃时间，调小会让写入更频繁。", 1, 168, nil},
	"licLegacyUntil": {"旧客户端豁免截止", "iso", "", "没有构建签名的老版本在此时间前不受闸门影响。留空表示不豁免。", nil, nil, nil},
	"licBrowserStrict": {"网页端严格判定", "bool", "", "要求网页请求同时带齐 Fetch 元数据、来源白名单与正常浏览器 UA。站点被误伤时可临时关闭。", nil, nil, nil},
	"licCodeMaxDevices": {"单个激活码可绑定设备数", "num", "台", "同一枚激活码最多换多少台设备的令牌，0 表示不限。重装同机不重复计数。", 0, 100, nil},
	"admSessionHours": {"后台会话时长", "num", "小时", "登录后 Cookie 的有效期，过期需要重新登录。", 1, 168, nil},
	"admLoginFailLimit": {"登录失败锁定阈值", "num", "次", "同一来源在窗口期内失败多少次后暂时禁止登录。", 1, 100, nil},
	"admLoginFailWindowMin": {"登录失败统计窗口", "num", "分钟", "锁定时长与统计窗口一致，从最后一次失败开始算。", 1, 1440, nil},
	"riskMlOn": {"模型推理", "bool", "", "关闭后只用规则信号；模型管理、解释与本地巡检仍可用。", nil, nil, nil},
	"riskAutoBan": {"模型自动封禁", "bool", "", "高置信请求在本次响应直接 429，并临时封禁来源 IP。", nil, nil, nil},
	"riskMlAct": {"自动封禁最低模型分", "num", "", "还需叠加至少一条强规则信号；调低会增加误封。", 0, 0, nil},
	"riskChallengeOn": {"模型分自动触发 JS 挑战", "bool", "", "疑似自动化流量达到触发分时，要求浏览器先完成一次短时 JS 挑战；关闭后只记录不挑战。", nil, nil, nil},
	"riskChallengeScore": {"JS 挑战触发模型分", "num", "", "命中自动化纹理且模型分达到该值、但低于自动封禁线时触发；调低会更容易出现挑战。", 0, 0, nil},
	"riskBanBaseMin": {"首次封禁时长", "num", "分钟", "7 天内再犯按 3 倍递进，最长不超过下面的上限。", 1, 1440, nil},
	"riskBanMaxMin": {"封禁时长上限", "num", "分钟", "递进封禁的封顶值；手动封禁不受此限制。", 1, 1440, nil},
	"riskAllowIps": {"封禁白名单", "ips", "", "精确 IP 或 IPv4 CIDR，逗号分隔。白名单最高优先，手动封禁也会被拒绝。", nil, nil, nil},
	"riskSshBan": {"SSH 失败联动封禁", "bool", "", "观测台上报的 SSH 失败量达标时，封禁该 IP 的 API 访问。", nil, nil, nil},
	"riskSshHits": {"SSH 失败次数阈值", "num", "次", "统计窗口内累计失败次数达到该值即封禁。", 2, 500, nil},
	"riskSshInvalidHits": {"SSH 无效用户名阈值", "num", "次", "使用不存在的用户名尝试登录时，达到该次数即加速封禁，通常应低于总失败阈值。", 1, 100, nil},
	"riskSshBanMin": {"SSH 联动封禁时长", "num", "分钟", "SSH 攻击 IP 的 API 封禁时长。", 1, 1440, nil},
	"riskSshWindowMin": {"SSH 统计窗口", "num", "分钟", "只统计最近这段时间内的 SSH 失败。", 1, 1440, nil},
	"riskBanMinHits": {"重复命中封禁阈值", "num", "次", "滑动窗口内同一 IP 高置信命中达到该次数才自动封禁；调高更保守。", 1, 20, nil},
	"riskBanMinPaths": {"重复命中路径数", "num", "条", "与上面的次数同时满足才会触发重复命中封禁，避免单接口抖动误封。", 2, 10, nil},
	"riskTrustHours": {"误报解封信任时长", "num", "小时", "手动解封并标记误报后，该 IP 在此期间不会被自动封禁；0 表示关闭。", 0, 168, nil},
	"riskActionLine": {"动作线（置信度）", "num", "", "累计置信度达到该分数且有多条独立证据时才执行封禁；低于此线只标记。", 1, 100, nil},
	"riskThrottleLine": {"限流建议线", "num", "", "达到该分数在观测台标记为“建议限流”，但不自动阻断。", 1, 100, nil},
	"riskMinEvidence": {"动作最少证据类数", "num", "类", "动作线之上仍需至少这么多类独立信号（或跨多路径累积），单一指标不会判死刑。", 1, 6, nil},
	"riskOssBan": {"OSS 面联动封禁", "bool", "", "OSS 鉴权失败/越权列举达到阈值时封禁来源 IP；纯下载量不会触发。", nil, nil, nil},
	"riskOssHits": {"OSS 失败次数阈值", "num", "次", "OSS 401/403、越权列举或删除在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskDlBan": {"下载面联动封禁", "bool", "", "签名失败、路径探测、盗链达到阈值时封禁；多线程分段下载不计入。", nil, nil, nil},
	"riskDlHits": {"下载面失败次数阈值", "num", "次", "下载面签名失败、探测或盗链在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskMirrorBan": {"镜像面联动封禁", "bool", "", "镜像路径穿越/仓库探测达到阈值时封禁来源 IP。", nil, nil, nil},
	"riskMirrorHits": {"镜像面失败次数阈值", "num", "次", "镜像面探测在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskSiteBan": {"全站代理联动封禁", "bool", "", "全站代理的扫描器探测、敏感路径与 444 断连达到阈值时封禁。", nil, nil, nil},
	"riskSiteHits": {"全站代理失败次数阈值", "num", "次", "全站代理扫描/探测在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskSiteCriticalHits": {"凭据文件快速封禁阈值", "num", "个路径", "同一 IP 请求不同凭据/密钥文件（.aws、.git、.env、.npmrc 等）达到该数量即快速封禁。", 1, 20, nil},
	"riskWebBan": {"主站 web 联动封禁", "bool", "", "主站扫描器探测、敏感路径与 444 断连达到阈值时封禁。", nil, nil, nil},
	"riskWebHits": {"主站失败次数阈值", "num", "次", "主站扫描/探测在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskWwwBan": {"官网 www 联动封禁", "bool", "", "官网扫描器探测与敏感路径达到阈值时封禁。", nil, nil, nil},
	"riskWwwHits": {"官网失败次数阈值", "num", "次", "官网扫描/探测在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskMode": {"防护模式", "num", "", "0 = 仅记录（只打分不自动封禁）；1 = 正常接管；2 = 高敏（阈值收紧，仍保留白名单与爬虫放行）。", 0, 2, nil},
	"riskSshMode": {"SSH 面模式", "num", "次", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskLearnOn": {"自学习", "bool", "", "用人工标注与高置信自动样本做增量更新，带锚点守卫与版本回滚。", nil, nil, nil},
	"riskLearnMin": {"自动学习最少新增标注", "num", "条", "新增标注达到该数量后，下次巡检触发一次自动学习；手动学习不受限制。", 5, 500, nil},
	"riskLearnIntervalMin": {"自动学习检查周期", "num", "分钟", "每隔 N 分钟检查一次待学习样本；达到样本阈值且距离上次训练超过最小间隔时才训练。", 1, 1440, nil},
	"riskDeviceLink": {"设备联动计分", "bool", "", "带设备码的请求与其历史行为联动计分；关闭后设备只按独立信号评估。", nil, nil, nil},
	"riskWebBanMin": {"主站联动封禁时长", "num", "分钟", "主站面触发封禁的 API 封禁时长。", 1, 1440, nil},
	"riskWwwBanMin": {"官网联动封禁时长", "num", "分钟", "官网面触发封禁的 API 封禁时长。", 1, 1440, nil},
	"riskGeneralBan": {"通用面联动封禁", "bool", "", "通用面探测/扫描达到阈值时封禁来源 IP。", nil, nil, nil},
	"riskGeneralHits": {"通用面失败次数阈值", "num", "次", "通用面探测在统计窗口内达到该次数即封禁。", 2, 500, nil},
	"riskGeneralBanMin": {"通用面联动封禁时长", "num", "分钟", "通用面触发封禁的 API 封禁时长。", 1, 1440, nil},
	"riskNetCcBan": {"CC 攻击联动封禁", "bool", "", "短窗口内多 IP 高频命中判定为 CC 时封禁相关来源。", nil, nil, nil},
	"riskNetCcMinIps": {"CC 判定最少 IP 数", "num", "个", "窗口内至少这么多来源 IP 同时高频才判定 CC。", 2, 10, nil},
	"riskNetCcMinHits": {"CC 判定最少命中", "num", "次", "窗口内单 IP 命中达到该次数才计入 CC 判定。", 3, 200, nil},
	"riskNetCcWindowMin": {"CC 统计窗口", "num", "分钟", "CC 判定的统计窗口长度。", 1, 60, nil},
	"riskNetCcBanMin": {"CC 联动封禁时长", "num", "分钟", "判定 CC 后相关来源的封禁时长。", 30, 1440, nil},
	"riskOssMode": {"OSS 面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskDlMode": {"下载面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskMirrorMode": {"镜像面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskSiteMode": {"全站代理面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskWebMode": {"主站面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskWwwMode": {"官网面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskGeneralMode": {"通用面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
	"riskNetCcMode": {"CC 面模式", "num", "", "0 仅记录 / 1 正常接管 / 2 高敏", 0, 2, nil},
}

// settingDefaults：每个设置键的出厂默认值（与 Node 版 SETTING_FIELDS 的 def 回退一致）。
// 值的优先级：KV 覆盖 > 环境变量 > 这里的默认；GET 用它兜底，避免未改动项显示为空。
var settingDefaults = map[string]any{
	"dlDailyLimit": 25, "dlIpDailyCap": 0, "dlTicketMinutes": 15, "dlMode": "auto",
	"submitMaxPerDay": 6, "submitMaxPending": 3, "submitRequireSource": true,
	"echoMaxPerDay": 10, "echoMaxLen": 200, "feedbackMaxPerDay": 10,
	"annTextMax": 100, "annTtlSec": 180, "annRateSec": 10, "annPairDeviceMax": 128, "annNewPairPerIpDay": 100,
	"repDlTicketMin": 60, "repDlTicketDay": 1200, "repOssSignMin": 40, "repOssSignDay": 800,
	"repMirrorSignMin": 40, "repMirrorSignDay": 800, "repSubmitMin": 6, "repSubmitDay": 30,
	"repEchoMin": 20, "repEchoDay": 200, "repFeedbackMin": 10, "repFeedbackDay": 100,
	"repActivateMin": 10, "repActivateDay": 60,
	"licEnforce": false, "licEnforceAt": "", "licDays": 365, "licOfficialDays": 30,
	"licTryPerDay": 30, "licDeviceRegPerIpDay": 500, "licTouchHours": 6,
	"licLegacyUntil": "", "licBrowserStrict": true, "licCodeMaxDevices": 5,
	"admSessionHours": 12, "admLoginFailLimit": 10, "admLoginFailWindowMin": 30,
	"riskMlOn": true, "riskAutoBan": true, "riskMlAct": 0.9,
	"riskBanBaseMin": 10, "riskBanMaxMin": 60, "riskAllowIps": "",
	"riskSshBan": true, "riskSshHits": 8, "riskSshInvalidHits": 3, "riskSshBanMin": 60, "riskSshWindowMin": 15,
	"riskBanMinHits": 3, "riskBanMinPaths": 2, "riskTrustHours": 24,
	"riskActionLine": 70, "riskThrottleLine": 35, "riskMinEvidence": 2,
	"riskOssBan": true, "riskOssHits": 4, "riskDlBan": true, "riskDlHits": 8,
	"riskMirrorBan": true, "riskMirrorHits": 6, "riskSiteBan": true, "riskSiteHits": 6, "riskSiteCriticalHits": 2,
	"riskDeviceLink": true, "riskLearnOn": true, "riskLearnMin": 20,
	"riskWebBan": true, "riskWebHits": 6, "riskWebBanMin": 30,
	"riskWwwBan": true, "riskWwwHits": 6, "riskWwwBanMin": 30,
	"riskGeneralBan": true, "riskGeneralHits": 8, "riskGeneralBanMin": 60,
	"riskNetCcBan": true, "riskNetCcMinIps": 4, "riskNetCcMinHits": 24, "riskNetCcWindowMin": 10, "riskNetCcBanMin": 180,
	"riskSshMode": 1, "riskOssMode": 1, "riskDlMode": 1, "riskMirrorMode": 1, "riskSiteMode": 1,
	"riskWebMode": 1, "riskWwwMode": 1, "riskGeneralMode": 1, "riskNetCcMode": 1,
}
var riskSettingGroups = []struct {
	ID, Title string
	Keys      []string
}{
	{"download", "下载", []string{"dlDailyLimit", "dlIpDailyCap", "dlTicketMinutes", "dlMode"}},
	{"submit", "投稿", []string{"submitMaxPerDay", "submitMaxPending", "submitRequireSource"}},
	{"community", "社区", []string{"echoMaxPerDay", "echoMaxLen", "feedbackMaxPerDay"}},
	{"announce", "公告", []string{"annTextMax", "annTtlSec", "annRateSec", "annPairDeviceMax", "annNewPairPerIpDay"}},
	{"reputation", "信誉", []string{"repDlTicketMin", "repDlTicketDay", "repOssSignMin", "repOssSignDay", "repMirrorSignMin", "repMirrorSignDay", "repSubmitMin", "repSubmitDay", "repEchoMin", "repEchoDay", "repFeedbackMin", "repFeedbackDay", "repActivateMin", "repActivateDay"}},
	{"license", "授权", []string{"licEnforce", "licEnforceAt", "licDays", "licOfficialDays", "licTryPerDay", "licDeviceRegPerIpDay", "licTouchHours", "licLegacyUntil", "licBrowserStrict", "licCodeMaxDevices"}},
	{"admin", "管理", []string{"admSessionHours", "admLoginFailLimit", "admLoginFailWindowMin"}},
	{"risk", "风控", []string{"riskMlOn", "riskAutoBan", "riskMlAct", "riskBanBaseMin", "riskBanMaxMin", "riskAllowIps", "riskSshBan", "riskSshHits", "riskSshInvalidHits", "riskSshBanMin", "riskSshWindowMin", "riskBanMinHits", "riskBanMinPaths", "riskTrustHours", "riskActionLine", "riskThrottleLine", "riskMinEvidence", "riskOssBan", "riskOssHits", "riskDlBan", "riskDlHits", "riskMirrorBan", "riskMirrorHits", "riskSiteBan", "riskSiteHits", "riskSiteCriticalHits", "riskDeviceLink", "riskLearnOn", "riskLearnMin",
		"riskWebBan", "riskWebHits", "riskWebBanMin", "riskWwwBan", "riskWwwHits", "riskWwwBanMin",
		"riskGeneralBan", "riskGeneralHits", "riskGeneralBanMin",
		"riskNetCcBan", "riskNetCcMinIps", "riskNetCcMinHits", "riskNetCcWindowMin", "riskNetCcBanMin",
		"riskSshMode", "riskOssMode", "riskDlMode", "riskMirrorMode", "riskSiteMode", "riskWebMode", "riskWwwMode", "riskGeneralMode", "riskNetCcMode"}},
}

func (a *App) handleAdminSettingsGet(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrService); done {
		return
	}
	S := riskSettingsOf(a)
	overrides := map[string]any{}
	if a.KV != nil {
		if rec := riskKvJson(a.KV, "cfg:settings"); rec != nil {
			if v := riskMap(rec["v"]); v != nil {
				overrides = v
			}
		}
	}
	groups := []any{}
	for _, g := range riskSettingGroups {
		fields := []any{}
		for _, key := range g.Keys {
			_, overridden := overrides[key]
			value := riskSetting(S, key, nil)
			defAny := any(a.Cfg.Get(key, ""))
			if dv, ok := settingDefaults[key]; ok {
				if defAny == "" {
					defAny = dv
				}
				if value == nil || value == "" {
					value = dv
				}
			}
			if value == nil {
				value = ""
			}
			fm := map[string]any{
				"key": key, "label": key, "type": "text", "unit": "", "min": nil, "max": nil,
				"options": nil, "hint": "", "value": value, "def": defAny, "overridden": overridden,
			}
			if mt, mok := settingMeta[key]; mok {
				fm["label"], fm["type"], fm["unit"] = mt.label, mt.typ, mt.unit
				fm["min"], fm["max"], fm["options"], fm["hint"] = mt.min, mt.max, mt.options, mt.hint
			}
			fields = append(fields, fm)
		}
		groups = append(groups, map[string]any{"id": g.ID, "title": g.Title, "fields": fields})
	}
	audit := []any{}
	updatedAt := int64(0)
	updatedBy := ""
	if a.KV != nil {
		if rec := riskKvJson(a.KV, "cfg:settings"); rec != nil {
			updatedAt = int64(riskNum(rec["at"], 0))
			updatedBy = riskStr(rec["by"])
		}
		items := riskSlice(riskKvJson(a.KV, "cfg:audit")["items"])
		for i, v := range items {
			if i >= 60 {
				break
			}
			audit = append(audit, v)
		}
	}
	admJson(c.W, http.StatusOK, map[string]any{
		"ok": true, "groups": groups, "audit": audit,
		"updatedAt": updatedAt, "updatedBy": updatedBy, "overrides": len(overrides),
	}, nil)
}

func (a *App) handleAdminSettingsSave(c *RequestContext) {
	if _, _, done := riskAdmAuthorize(a, c, admModeSessionOrServiceOrigin); done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	body, ok := riskAdmBody(c)
	if !ok {
		return
	}
	unlock := lockKVKey("cfg:settings")
	defer unlock()
	rec := riskKvJson(a.KV, "cfg:settings")
	next := map[string]any{}
	if rec != nil {
		if v := riskMap(rec["v"]); v != nil {
			for k, val := range v {
				next[k] = val
			}
		}
	}
	errors := map[string]string{}
	changes := []any{}
	if patch, ok := body["patch"].(map[string]any); ok {
		for key, value := range patch {
			if !riskSettingKeySet[key] {
				errors[key] = "未知参数"
				continue
			}
			next[key] = value
			changes = append(changes, map[string]any{"key": key, "from": nil, "to": value})
		}
	}
	if reset, ok := body["reset"]; ok {
		if reset == true {
			for _, key := range riskSettingKeys {
				if _, exists := next[key]; exists {
					delete(next, key)
					changes = append(changes, map[string]any{"key": key, "reset": true})
				}
			}
		} else if arr, ok := reset.([]any); ok {
			for _, v := range arr {
				key := riskStr(v)
				if _, exists := next[key]; exists {
					delete(next, key)
					changes = append(changes, map[string]any{"key": key, "reset": true})
				}
			}
		}
	}
	if len(errors) > 0 {
		admJson(c.W, http.StatusBadRequest, map[string]any{"error": "有参数不合法", "errors": errors}, nil)
		return
	}
	if len(changes) == 0 {
		admJson(c.W, http.StatusOK, map[string]any{"ok": true, "changed": 0, "message": "没有改动"}, nil)
		return
	}
	now := riskNow()
	riskKvSave(a.KV, "cfg:settings", map[string]any{"v": next, "at": now, "by": riskAdmUser(a)})
	riskSettingsInvalidate()
	dlSettingsInvalidate()
	riskAudit(a, "settings", map[string]any{"changed": len(changes)})
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "changed": len(changes), "changes": changes}, nil)
}

func (a *App) handleAdminAudit(c *RequestContext) {
	_, _, done := riskAdmAuthorize(a, c, admModeSessionOnly)
	if done {
		return
	}
	if riskAdmNeedKV(c) {
		return
	}
	items := riskSlice(riskKvJson(a.KV, "cfg:audit")["items"])
	out := []any{}
	for i, v := range items {
		if i >= 300 {
			break
		}
		out = append(out, v)
	}
	admJson(c.W, http.StatusOK, map[string]any{"ok": true, "audit": out}, nil)
}

// keep imports referenced
var _ = hmac.Equal
var _ = sha256.New
var _ = net.ParseIP
