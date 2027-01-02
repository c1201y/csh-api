package api

// 教师端配对码（/api/pair/*）与远程控制中继（/api/remote/*）。
// 参照《CSH 后端接口表 v2》实现：8 位配对码 + gate:rmc:* 状态，兼容 6 位旧码。

import (
	crand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var prMu sync.Mutex

const (
	prPairPerHour        = 120
	prLookupFailPerMin   = 10
	prPairApplyTTLMS     = 5 * 60 * 1000
	prPairApplyDedupMS   = 30 * 1000
	prPairApplyMax       = 10
	prPairLegacyRetainMS = 7 * 86400000
	prRmcTTLMS           = 60 * 1000
	prRmcResultTTLMS     = 90 * 1000
	prRmcBindTTLMS       = 12 * 3600 * 1000
	prRmcTouchMS         = 30 * 1000
	prRmcOnlineMS        = 60 * 1000
	prRmcSendPerMin      = 40
	prRmcDeviceMax       = 128
	prRmcQueueMax        = 32
	prRmcTextMax         = 200
	prRmcFromMax         = 20
	prRmcResultMax       = 240
	prRmcImageMax        = 1200 * 1024
	prRmcIDMax           = 64
)

var (
	prPairCodeRE = regexp.MustCompile(`^\d{6,8}$`)
	prDeviceRE   = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
)

func prNow() int64 { return time.Now().UnixMilli() }

func prText(v any) string {
	if v == nil {
		return ""
	}
	return riskStr(v)
}

var prCST = time.FixedZone("CST", 8*3600)

func prClipRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

func prSHA(data string) string {
	h := sha256.Sum256([]byte(data))
	return hex.EncodeToString(h[:])
}

func prIPHash(ip string) string {
	if ip == "" || ip == "unknown" {
		ip = "unknown"
	}
	return prSHA(ip)[:24]
}

func prKvAny(a *App, key string) any {
	if a == nil || a.KV == nil {
		return nil
	}
	s, ok := a.KV.Get(key)
	if !ok || s == "" {
		return nil
	}
	var v any
	if json.Unmarshal([]byte(s), &v) != nil {
		return nil
	}
	return v
}

func prKvSave(a *App, key string, v any) {
	if a == nil || a.KV == nil {
		return
	}
	if b, err := json.Marshal(v); err == nil {
		_ = a.KV.Put(key, string(b))
	}
}

func prKvDelete(a *App, key string) {
	if a != nil && a.KV != nil {
		_ = a.KV.Delete(key)
	}
}

func prRecAlive(m map[string]any, now int64) bool {
	if m == nil {
		return false
	}
	if raw, ok := m["_exp"]; ok {
		if exp := int64(riskNum(raw, 0)); exp > 0 && exp <= now {
			return false
		}
	}
	return true
}

func prRevoked(m map[string]any) bool {
	if m == nil {
		return true
	}
	if b, ok := riskCoerceBool(m["revoked"]); ok && b {
		return true
	}
	return riskInt(m["revoked"], 0) != 0
}

// prRateHit 固定窗口计数；超过 limit 返回 false。
func prRateHit(a *App, key string, windowMs int64, limit int, now int64) bool {
	if a == nil || a.KV == nil {
		return false
	}
	unlock := lockKVKey(key)
	defer unlock()
	rec := riskKvJson(a.KV, key)
	w := now
	n := 0
	if rec != nil {
		if rw := int64(riskNum(rec["w"], 0)); rw > 0 && now-rw < windowMs {
			w = rw
			n = riskInt(rec["n"], 0)
		}
	}
	n++
	prKvSave(a, key, map[string]any{"w": w, "n": n, "_exp": now + windowMs*2})
	return n <= limit
}

// prRateFail 只累计失败次数；返回本次计数。
func prRateFail(a *App, key string, windowMs int64, now int64) int {
	if a == nil || a.KV == nil {
		return 0
	}
	unlock := lockKVKey(key)
	defer unlock()
	rec := riskKvJson(a.KV, key)
	w := now
	n := 0
	if rec != nil {
		if rw := int64(riskNum(rec["w"], 0)); rw > 0 && now-rw < windowMs {
			w = rw
			n = riskInt(rec["n"], 0)
		}
	}
	n++
	prKvSave(a, key, map[string]any{"w": w, "n": n, "_exp": now + windowMs*2})
	return n
}

func prNextBeijingMidnight(now int64) int64 {
	t := time.UnixMilli(now).In(prCST)
	next := time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, prCST)
	return next.UnixMilli()
}

func prNewPairCode(a *App) (string, error) {
	for attempt := 0; attempt < 64; attempt++ {
		b := make([]byte, 8)
		if _, err := crand.Read(b); err != nil {
			return "", err
		}
		var sb strings.Builder
		for _, x := range b {
			sb.WriteByte(byte('0' + int(x%10)))
		}
		code := sb.String()
		if _, ok := a.KV.Get("pair:c:" + code); !ok {
			return code, nil
		}
	}
	return "", errRandFailed
}

var errRandFailed = errString("random code generation failed")

type errString string

func (e errString) Error() string { return string(e) }

func prNewJobID(now int64) string {
	b := make([]byte, 4)
	_, _ = crand.Read(b)
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	var sb strings.Builder
	for _, x := range b {
		sb.WriteByte(alphabet[int(x)%len(alphabet)])
	}
	return strconv.FormatInt(now, 36) + "-" + sb.String()
}

func prPairResponse(rec map[string]any) map[string]any {
	code := prText(rec["code"])
	expiresAt := int64(riskNum(rec["expiresAt"], 0))
	return map[string]any{
		"ok":        true,
		"code":      code,
		"expiresAt": expiresAt,
		"qr":        map[string]any{"content": code, "imageUrl": ""},
	}
}

func prPairActiveCode(a *App, code, deviceID string, now int64) map[string]any {
	if !prPairCodeRE.MatchString(code) {
		return nil
	}
	rec := riskKvJson(a.KV, "pair:c:"+code)
	if rec == nil || prRevoked(rec) {
		return nil
	}
	if prText(rec["deviceId"]) != deviceID {
		return nil
	}
	if int64(riskNum(rec["expiresAt"], 0)) <= now {
		return nil
	}
	return rec
}

func prPairCodeUsable(a *App, code string, now int64) bool {
	if !prPairCodeRE.MatchString(code) {
		return false
	}
	rec := riskKvJson(a.KV, "pair:c:"+code)
	if rec != nil {
		if prRevoked(rec) || int64(riskNum(rec["expiresAt"], 0)) <= now {
			return false
		}
		return true
	}
	// 旧部署/本机 6 位码兼容：仅当该码已有 announce/rmc 注册记录时放行，避免任意 6 位码落盘建键。
	if len(code) != 6 {
		return false
	}
	if _, ok := a.KV.Get("gate:rmc:d:" + code); ok {
		return true
	}
	if _, ok := a.KV.Get("gate:ann:d:" + code); ok {
		return true
	}
	return false
}

func prCleanRmcCode(a *App, code string) {
	if code == "" || a == nil || a.KV == nil {
		return
	}
	prefixes := []string{
		"gate:rmc:d:" + code,
		"gate:rmc:q:" + code,
		"gate:rmc:ap:" + code,
		"gate:rmc:j:" + code + ":",
		"gate:rmc:r:" + code + ":",
		"gate:rmc:res:" + code + ":",
	}
	for _, p := range prefixes {
		if keys, err := a.KV.List(p); err == nil {
			for _, k := range keys {
				prKvDelete(a, k)
			}
		}
	}
}

func prDeviceParam(v any) string {
	return strings.ToLower(strings.TrimSpace(prText(v)))
}

func (a *App) prWriteJSON(c *RequestContext, status int, data any) {
	a.jsonResponse(c, status, data)
}

// ---------------------------------------------------------------------------
// A. 配对码 /api/pair/*
// ---------------------------------------------------------------------------

func (a *App) handlePairCreate(c *RequestContext) {
	body, err := c.parseJSONBody()
	obj, _ := body.(map[string]any)
	if err != nil || obj == nil {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	deviceID := prDeviceParam(obj["deviceId"])
	if !prDeviceRE.MatchString(deviceID) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	name := prClipRunes(strings.TrimSpace(prText(obj["name"])), 32)
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	if !prRateHit(a, "pair:r:"+prIPHash(c.IP), 3600*1000, prPairPerHour, now) {
		a.prWriteJSON(c, http.StatusTooManyRequests, errBody("rate_limited"))
		return
	}
	if d := riskKvJson(a.KV, "pair:d:"+deviceID); d != nil {
		code := strings.TrimSpace(prText(d["code"]))
		if rec := prPairActiveCode(a, code, deviceID, now); rec != nil {
			rec["lastTouch"] = now
			if name != "" {
				rec["name"] = name
			}
			prKvSave(a, "pair:c:"+code, rec)
			prKvSave(a, "pair:d:"+deviceID, map[string]any{"code": code, "ts": now, "_exp": riskNum(rec["expiresAt"], 0) + prPairLegacyRetainMS})
			a.prWriteJSON(c, http.StatusOK, prPairResponse(rec))
			return
		}
	}
	code, err := prNewPairCode(a)
	if err != nil {
		a.prWriteJSON(c, http.StatusInternalServerError, errBody("internal"))
		return
	}
	exp := prNextBeijingMidnight(now)
	rec := map[string]any{
		"code": code, "deviceId": deviceID, "name": name,
		"createdAt": now, "expiresAt": exp, "lastTouch": now,
		"_exp": exp + prPairLegacyRetainMS,
	}
	prKvSave(a, "pair:c:"+code, rec)
	prKvSave(a, "pair:d:"+deviceID, map[string]any{"code": code, "ts": now, "_exp": exp + prPairLegacyRetainMS})
	a.prWriteJSON(c, http.StatusOK, prPairResponse(rec))
}

func (a *App) handlePairRefresh(c *RequestContext) {
	body, err := c.parseJSONBody()
	obj, _ := body.(map[string]any)
	if err != nil || obj == nil {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	deviceID := prDeviceParam(obj["deviceId"])
	if !prDeviceRE.MatchString(deviceID) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	name := prClipRunes(strings.TrimSpace(prText(obj["name"])), 32)
	reqCode := strings.TrimSpace(prText(obj["code"]))
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	if !prRateHit(a, "pair:r:"+prIPHash(c.IP), 3600*1000, prPairPerHour, now) {
		a.prWriteJSON(c, http.StatusTooManyRequests, errBody("rate_limited"))
		return
	}
	exp := prNextBeijingMidnight(now)
	if reqCode != "" {
		if rec := prPairActiveCode(a, reqCode, deviceID, now); rec != nil {
			rec["expiresAt"] = exp
			rec["lastTouch"] = now
			if name != "" {
				rec["name"] = name
			}
			rec["_exp"] = exp + prPairLegacyRetainMS
			prKvSave(a, "pair:c:"+reqCode, rec)
			prKvSave(a, "pair:d:"+deviceID, map[string]any{"code": reqCode, "ts": now, "_exp": exp + prPairLegacyRetainMS})
			a.prWriteJSON(c, http.StatusOK, prPairResponse(rec))
			return
		}
	}
	oldCode := ""
	var oldRec map[string]any
	if d := riskKvJson(a.KV, "pair:d:"+deviceID); d != nil {
		oldCode = strings.TrimSpace(prText(d["code"]))
		if oldCode != "" {
			oldRec = riskKvJson(a.KV, "pair:c:"+oldCode)
		}
	}
	if oldRec != nil && prText(oldRec["deviceId"]) == deviceID {
		oldRec["revoked"] = true
		oldRec["expiresAt"] = 0
		oldRec["lastTouch"] = now
		oldRec["_exp"] = now + prPairLegacyRetainMS
		prKvSave(a, "pair:c:"+oldCode, oldRec)
		prCleanRmcCode(a, oldCode)
	}
	code, err := prNewPairCode(a)
	if err != nil {
		a.prWriteJSON(c, http.StatusInternalServerError, errBody("internal"))
		return
	}
	rec := map[string]any{
		"code": code, "deviceId": deviceID, "name": name,
		"createdAt": now, "expiresAt": exp, "lastTouch": now,
		"_exp": exp + prPairLegacyRetainMS,
	}
	prKvSave(a, "pair:c:"+code, rec)
	prKvSave(a, "pair:d:"+deviceID, map[string]any{"code": code, "ts": now, "_exp": exp + prPairLegacyRetainMS})
	a.prWriteJSON(c, http.StatusOK, prPairResponse(rec))
}

func (a *App) prRmcRegDevices(code string, now int64) map[string]any {
	reg := riskKvJson(a.KV, "gate:rmc:d:"+code)
	if reg == nil {
		reg = map[string]any{}
	}
	return reg
}

func prRegTouch(reg map[string]any, deviceID string) int64 {
	v := reg[deviceID]
	if m := riskMap(v); m != nil {
		return int64(riskNum(m["t"], 0))
	}
	return int64(riskNum(v, 0))
}

func prRegOnlineCount(reg map[string]any, now int64) int {
	n := 0
	for k := range reg {
		if k == "" || strings.HasPrefix(k, "_") {
			continue
		}
		if t := prRegTouch(reg, k); t > 0 && now-t <= prRmcOnlineMS {
			n++
		}
	}
	return n
}

func prRegPrune(reg map[string]any, now int64) bool {
	changed := false
	cutoff := now - prRmcBindTTLMS
	for k := range reg {
		if k == "" || strings.HasPrefix(k, "_") {
			delete(reg, k)
			changed = true
			continue
		}
		t := prRegTouch(reg, k)
		if t <= 0 || t < cutoff {
			delete(reg, k)
			changed = true
		}
	}
	return changed
}

func prRegSave(a *App, code string, reg map[string]any) {
	for k, v := range reg {
		if k == "" || strings.HasPrefix(k, "_") {
			delete(reg, k)
			continue
		}
		t := int64(riskNum(v, 0))
		if m := riskMap(v); m != nil {
			t = int64(riskNum(m["t"], 0))
		}
		reg[k] = map[string]any{"t": t}
	}
	prKvSave(a, "gate:rmc:d:"+code, reg)
}

func (a *App) handlePairLookup(c *RequestContext) {
	code := strings.TrimSpace(c.URL.Query().Get("code"))
	now := prNow()
	failKey := "pair:lf:" + prIPHash(c.IP)
	if !prPairCodeRE.MatchString(code) {
		if prRateFail(a, failKey, 60*1000, now) > prLookupFailPerMin {
			a.prWriteJSON(c, http.StatusTooManyRequests, errBody("rate_limited"))
			return
		}
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	prMu.Lock()
	defer prMu.Unlock()
	rec := riskKvJson(a.KV, "pair:c:"+code)
	if rec == nil || prRevoked(rec) || int64(riskNum(rec["expiresAt"], 0)) <= now {
		if prRateFail(a, failKey, 60*1000, now) > prLookupFailPerMin {
			a.prWriteJSON(c, http.StatusTooManyRequests, errBody("rate_limited"))
			return
		}
		a.prWriteJSON(c, http.StatusOK, map[string]any{
			"ok": true, "exists": false, "online": false, "name": "", "expiresAt": 0,
		})
		return
	}
	reg := a.prRmcRegDevices(code, now)
	online := prRegOnlineCount(reg, now) > 0
	// 记录手机配对申请（同 IP 30 秒去重，5 分钟有效，最多 10 条）
	ip := strings.TrimSpace(c.IP)
	if ip == "" {
		ip = "unknown"
	}
	arr := riskSlice(prKvAny(a, "gate:rmc:ap:"+code))
	kept := []any{}
	dup := false
	changed := false
	for _, v := range arr {
		m := riskMap(v)
		if m == nil {
			changed = true
			continue
		}
		ts := int64(riskNum(m["ts"], 0))
		if ts <= now-prPairApplyTTLMS {
			changed = true
			continue
		}
		if prText(m["ip"]) == ip && now-ts < prPairApplyDedupMS {
			dup = true
		}
		kept = append(kept, m)
	}
	if !dup {
		kept = append(kept, map[string]any{"id": prNewJobID(now), "ip": ip, "ts": now})
		changed = true
	}
	if len(kept) > prPairApplyMax {
		kept = kept[len(kept)-prPairApplyMax:]
		changed = true
	}
	if changed {
		prKvSave(a, "gate:rmc:ap:"+code, kept)
	}
	a.prWriteJSON(c, http.StatusOK, map[string]any{
		"ok": true, "exists": true, "online": online,
		"name": prText(rec["name"]), "expiresAt": int64(riskNum(rec["expiresAt"], 0)),
	})
}

func (a *App) handlePairApplies(c *RequestContext) {
	code := strings.TrimSpace(c.URL.Query().Get("code"))
	deviceID := strings.ToLower(strings.TrimSpace(c.URL.Query().Get("deviceId")))
	if !prPairCodeRE.MatchString(code) || !prDeviceRE.MatchString(deviceID) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	rec := riskKvJson(a.KV, "pair:c:"+code)
	if rec == nil || prRevoked(rec) || int64(riskNum(rec["expiresAt"], 0)) <= now {
		a.prWriteJSON(c, http.StatusForbidden, errBody("code_expired"))
		return
	}
	if prText(rec["deviceId"]) != deviceID {
		a.prWriteJSON(c, http.StatusForbidden, errBody("forbidden"))
		return
	}
	arr := riskSlice(prKvAny(a, "gate:rmc:ap:"+code))
	out := []any{}
	for _, v := range arr {
		m := riskMap(v)
		if m == nil {
			continue
		}
		if int64(riskNum(m["ts"], 0)) <= now-prPairApplyTTLMS {
			continue
		}
		out = append(out, map[string]any{"id": prText(m["id"]), "ip": prText(m["ip"]), "ts": int64(riskNum(m["ts"], 0))})
	}
	sort.SliceStable(out, func(i, j int) bool {
		return riskInt(riskMap(out[i])["ts"], 0) < riskInt(riskMap(out[j])["ts"], 0)
	})
	// 读后清空
	prKvDelete(a, "gate:rmc:ap:"+code)
	a.prWriteJSON(c, http.StatusOK, map[string]any{"ok": true, "applies": out})
}

// ---------------------------------------------------------------------------
// B. 远程控制 /api/remote/*
// ---------------------------------------------------------------------------

func prCleanRelayJob(body map[string]any) map[string]any {
	job := map[string]any{}
	job["action"] = prClipRunes(strings.TrimSpace(prText(body["action"])), 40)
	if v, ok := body["text"]; ok && v != nil {
		job["text"] = prClipRunes(prText(v), prRmcTextMax)
	}
	if v, ok := body["from"]; ok && v != nil {
		job["from"] = prClipRunes(prText(v), prRmcFromMax)
	}
	if v, ok := body["duration"]; ok {
		d := riskNum(v, 0)
		job["duration"] = math.Max(0, math.Min(600, d))
	}
	if v, ok := body["speak"]; ok {
		b, _ := riskCoerceBool(v)
		job["speak"] = b
	}
	if v, ok := body["minutes"]; ok {
		d := riskNum(v, 0)
		job["minutes"] = math.Max(0, math.Min(600, d))
	}
	if v, ok := body["level"]; ok {
		d := riskNum(v, 0)
		job["level"] = math.Max(0, math.Min(100, d))
	}
	if v, ok := body["muted"]; ok {
		b, _ := riskCoerceBool(v)
		job["muted"] = b
	}
	if v, ok := body["stretch"]; ok {
		b, _ := riskCoerceBool(v)
		job["stretch"] = b
	}
	if s, ok := body["image"].(string); ok && len(s) > 0 && len(s) <= prRmcImageMax {
		job["image"] = s
	}
	return job
}

func prQueueLoad(a *App, code string) []any {
	doc := riskKvJson(a.KV, "gate:rmc:q:"+code)
	if doc == nil {
		return nil
	}
	return riskSlice(doc["items"])
}

func prQueueSave(a *App, code string, items []any, now int64) {
	if len(items) == 0 {
		prKvDelete(a, "gate:rmc:q:"+code)
		return
	}
	prKvSave(a, "gate:rmc:q:"+code, map[string]any{"items": items, "_exp": now + prRmcTTLMS})
}

func prQueueRemove(a *App, code, id string, now int64) {
	items := prQueueLoad(a, code)
	if len(items) == 0 {
		return
	}
	kept := []any{}
	for _, v := range items {
		m := riskMap(v)
		if m != nil && prText(m["id"]) == id {
			continue
		}
		kept = append(kept, v)
	}
	prQueueSave(a, code, kept, now)
}

func prRmcExecSource(c *RequestContext) string {
	// Only the trusted client IP is used: device headers are client-supplied and
	// rotating them must not reset the per-source rate limit.
	return prSHA(strings.TrimSpace(c.IP))[:24]
}

func (a *App) handleRemoteExec(c *RequestContext) {
	body, err := c.parseJSONBody()
	obj, _ := body.(map[string]any)
	if err != nil || obj == nil {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	code := strings.TrimSpace(prText(obj["pairCode"]))
	action := strings.TrimSpace(prText(obj["action"]))
	if !prPairCodeRE.MatchString(code) || action == "" {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	if !prPairCodeUsable(a, code, now) {
		a.prWriteJSON(c, http.StatusForbidden, errBody("code_expired"))
		return
	}
	src := prRmcExecSource(c)
	if !prRateHit(a, "gate:rmc:s:"+src, 60*1000, prRmcSendPerMin, now) {
		a.prWriteJSON(c, http.StatusTooManyRequests, errBody("rate_limited"))
		return
	}
	reg := a.prRmcRegDevices(code, now)
	if prRegPrune(reg, now) {
		prRegSave(a, code, reg)
	}
	if prRegOnlineCount(reg, now) == 0 {
		a.prWriteJSON(c, http.StatusForbidden, errBody("no_device"))
		return
	}
	job := prCleanRelayJob(obj)
	id := prNewJobID(now)
	jKey := "gate:rmc:j:" + code + ":" + id
	prKvSave(a, jKey, map[string]any{"_exp": now + prRmcTTLMS, "id": id, "job": job, "ts": now, "takenBy": ""})
	items := prQueueLoad(a, code)
	// 清理过期队列项并追加
	fresh := []any{}
	for _, v := range items {
		m := riskMap(v)
		if m == nil {
			continue
		}
		if int64(riskNum(m["ts"], 0)) >= now-prRmcTTLMS {
			fresh = append(fresh, m)
		}
	}
	fresh = append(fresh, map[string]any{"id": id, "ts": now})
	if len(fresh) > prRmcQueueMax {
		fresh = fresh[len(fresh)-prRmcQueueMax:]
	}
	prQueueSave(a, code, fresh, now)
	a.prWriteJSON(c, http.StatusOK, map[string]any{"ok": true, "id": id})
}

func (a *App) handleRemotePoll(c *RequestContext) {
	code := strings.TrimSpace(c.URL.Query().Get("pairCode"))
	deviceID := strings.ToLower(strings.TrimSpace(c.URL.Query().Get("deviceId")))
	if !prPairCodeRE.MatchString(code) || !prDeviceRE.MatchString(deviceID) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	if !prPairCodeUsable(a, code, now) {
		a.prWriteJSON(c, http.StatusForbidden, errBody("code_expired"))
		return
	}
	reg := a.prRmcRegDevices(code, now)
	regDirty := prRegPrune(reg, now)
	if _, exists := reg[deviceID]; !exists && len(reg) >= prRmcDeviceMax {
		if regDirty {
			prRegSave(a, code, reg)
		}
		a.prWriteJSON(c, http.StatusForbidden, map[string]any{"error": "pair_full", "message": "这个配对码下的设备数已满。"})
		return
	}
	last := prRegTouch(reg, deviceID)
	if last == 0 || now-last > prRmcTouchMS {
		reg[deviceID] = map[string]any{"t": now}
		regDirty = true
	}
	if regDirty {
		prRegSave(a, code, reg)
	}
	items := prQueueLoad(a, code)
	kept := []any{}
	var foundID string
	var foundJob map[string]any
	for idx, v := range items {
		m := riskMap(v)
		if m == nil {
			continue
		}
		id := prText(m["id"])
		ts := int64(riskNum(m["ts"], 0))
		if id == "" || ts < now-prRmcTTLMS {
			continue
		}
		jKey := "gate:rmc:j:" + code + ":" + id
		rec := riskKvJson(a.KV, jKey)
		if rec == nil || !prRecAlive(rec, now) {
			prKvDelete(a, jKey)
			continue
		}
		if rec["takenBy"] != nil && strings.TrimSpace(prText(rec["takenBy"])) != "" {
			continue
		}
		if foundID == "" {
			rec["takenBy"] = deviceID
			prKvSave(a, jKey, rec)
			foundID = id
			foundJob = riskMap(rec["job"])
			if foundJob == nil {
				foundJob = map[string]any{}
			}
		} else {
			kept = append(kept, m)
		}
		_ = idx
	}
	// 保存剩余队列（已取走的、过期的、已被他机取走的都移除）
	if foundID != "" || len(kept) != len(items) {
		prQueueSave(a, code, kept, now)
	}
	if foundID == "" {
		cors := a.corsHeaders(c.R)
		for k, v := range cors {
			c.W.Header().Set(k, v)
		}
		c.W.WriteHeader(http.StatusNoContent)
		return
	}
	a.prWriteJSON(c, http.StatusOK, map[string]any{"ok": true, "id": foundID, "job": foundJob})
}

func (a *App) handleRemoteResult(c *RequestContext) {
	body, err := c.parseJSONBody()
	obj, _ := body.(map[string]any)
	if err != nil || obj == nil {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	code := strings.TrimSpace(prText(obj["pairCode"]))
	id := strings.TrimSpace(prText(obj["id"]))
	deviceID := strings.ToLower(strings.TrimSpace(prText(obj["deviceId"])))
	if !prPairCodeRE.MatchString(code) || id == "" || len(id) > prRmcIDMax || !prDeviceRE.MatchString(deviceID) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	if !prPairCodeUsable(a, code, now) {
		a.prWriteJSON(c, http.StatusForbidden, errBody("code_expired"))
		return
	}
	jKey := "gate:rmc:j:" + code + ":" + id
	rec := riskKvJson(a.KV, jKey)
	if rec == nil || !prRecAlive(rec, now) {
		prKvDelete(a, jKey)
		a.prWriteJSON(c, http.StatusForbidden, errBody("not_found"))
		return
	}
	if by := strings.TrimSpace(prText(rec["takenBy"])); by != "" && by != deviceID {
		a.prWriteJSON(c, http.StatusForbidden, errBody("forbidden"))
		return
	}
	okFlag, _ := riskCoerceBool(obj["ok"])
	result := prClipRunes(prText(obj["result"]), prRmcResultMax)
	storedErr := prClipRunes(prText(obj["error"]), prRmcResultMax)
	res := map[string]any{
		"_exp": now + prRmcResultTTLMS, "id": id, "ok": okFlag, "result": result,
		"error": storedErr, "done": true, "ts": now, "by": deviceID,
	}
	prKvSave(a, "gate:rmc:r:"+code+":"+id, res)
	prKvDelete(a, jKey)
	prQueueRemove(a, code, id, now)
	a.prWriteJSON(c, http.StatusOK, map[string]any{"ok": true})
}

func (a *App) handleRemoteCheck(c *RequestContext) {
	code := strings.TrimSpace(c.URL.Query().Get("pairCode"))
	id := strings.TrimSpace(c.URL.Query().Get("id"))
	if !prPairCodeRE.MatchString(code) || id == "" || len(id) > prRmcIDMax {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	rec := riskKvJson(a.KV, "gate:rmc:r:"+code+":"+id)
	if rec == nil || !prRecAlive(rec, now) {
		a.prWriteJSON(c, http.StatusOK, map[string]any{
			"done": false, "id": "", "ok": false, "result": nil, "error": nil, "ts": 0,
		})
		return
	}
	okFlag, _ := riskCoerceBool(rec["ok"])
	a.prWriteJSON(c, http.StatusOK, map[string]any{
		"done": true, "id": prText(rec["id"]), "ok": okFlag,
		"result": prText(rec["result"]), "error": prText(rec["error"]),
		"ts": int64(riskNum(rec["ts"], 0)),
	})
}

func (a *App) handleRemoteStatus(c *RequestContext) {
	code := strings.TrimSpace(c.URL.Query().Get("pairCode"))
	if !prPairCodeRE.MatchString(code) {
		a.prWriteJSON(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	now := prNow()
	prMu.Lock()
	defer prMu.Unlock()
	reg := a.prRmcRegDevices(code, now)
	a.prWriteJSON(c, http.StatusOK, map[string]any{"ok": true, "online": prRegOnlineCount(reg, now)})
}
