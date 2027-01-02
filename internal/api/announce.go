package api

// Classroom announce handlers and gate (spec-core.md §11). In the original
// Node service these handlers delegate to a DL_GATE stub whose gateAnn()
// performs all KV mutations. In this Go service the KV is embedded in App, so
// the gate logic is implemented directly here against App.KV.

import (
	"encoding/json"
	"math/rand"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// annMu 串行化课堂喊话的 KV 读改写（每个来源限速、配对设备表、消息已读表）。
var annMu sync.Mutex

const (
	annTTLSecDefault   = 180
	annPairDeviceMax   = 128
	annNewPairPerIPDay = 100
	annSendPerMin      = 20
	annBindTTLMS       = 12 * 3600 * 1000
	annTouchMS         = 60 * 1000
	annNameMax         = 32
	annFromMax         = 20
	annQuotaTTLMS      = 2 * 86400 * 1000
)

var (
	annPairCodeRE = regexp.MustCompile(`^\d{6,8}$`)
	annDeviceRE   = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)
)

// ---------------------------------------------------------------------------
// Minimal KV JSON helpers. Prefix ann* avoids collisions with other modules.
// ---------------------------------------------------------------------------

func (a *App) annKvJSON(key string) map[string]any {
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

func (a *App) annKvSave(key string, value map[string]any) {
	if a.KV == nil {
		return
	}
	if b, err := json.Marshal(value); err == nil {
		_ = a.KV.Put(key, string(b))
	}
}

func (a *App) annKvDelete(key string) {
	if a.KV != nil {
		_ = a.KV.Delete(key)
	}
}

func annAlive(v map[string]any, nowMS int64) bool {
	if v == nil {
		return false
	}
	if raw, ok := v["_exp"]; ok {
		if exp := annInt64(raw); exp > 0 && exp <= nowMS {
			return false
		}
	}
	return true
}

func annInt64(v any) int64 {
	switch n := v.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func annInt(v any) int { return int(annInt64(v)) }

func annStr(v any) string {
	if v == nil {
		return ""
	}
	switch s := v.(type) {
	case string:
		return s
	case json.Number:
		return string(s)
	case float64:
		return strconv.FormatFloat(s, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(s)
	}
	return ""
}

func annRuneLen(s string) int { return len([]rune(s)) }

func annToAnySlice(in []string) []any {
	out := make([]any, len(in))
	for i, s := range in {
		out[i] = s
	}
	return out
}

func annRandomSuffix() string {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 6)
	for i := range b {
		b[i] = alphabet[rand.Intn(len(alphabet))]
	}
	return string(b)
}

func annUnixMilliBase36() string {
	return strconv.FormatInt(time.Now().UnixMilli(), 36)
}

// announceCfg mirrors the cfg object assembled in announceOp() (§11.1). It
// checks the settings KV override (cfg:settings.v) for each key, then falls
// back to the ENV_DEFAULT values.
func (a *App) announceCfg() annCfg {
	settings := a.annKvJSON("cfg:settings")
	var overrides map[string]any
	if settings != nil {
		overrides, _ = settings["v"].(map[string]any)
	}
	cfg := annCfg{
		textMax:       annSettingInt(overrides, "annTextMax", 100),
		ttlSec:        annSettingInt(overrides, "annTtlSec", annTTLSecDefault),
		rateMS:        int64(annSettingInt(overrides, "annRateSec", 10)) * 1000,
		pairDeviceMax: annSettingInt(overrides, "annPairDeviceMax", annPairDeviceMax),
		newPairMax:    annSettingInt(overrides, "annNewPairPerIpDay", annNewPairPerIPDay),
	}
	if cfg.textMax < 10 {
		cfg.textMax = 10
	}
	if cfg.ttlSec <= 0 {
		cfg.ttlSec = annTTLSecDefault
	}
	if cfg.pairDeviceMax <= 0 {
		cfg.pairDeviceMax = annPairDeviceMax
	}
	if cfg.newPairMax < 1 {
		cfg.newPairMax = annNewPairPerIPDay
	}
	return cfg
}

type annCfg struct {
	textMax       int
	ttlSec        int
	rateMS        int64
	pairDeviceMax int
	newPairMax    int
}

func annSettingInt(overrides map[string]any, key string, fallback int) int {
	if overrides != nil {
		if raw, ok := overrides[key]; ok {
			if n := annInt(raw); n != 0 {
				return n
			}
		}
	}
	return fallback
}

// ---------------------------------------------------------------------------
// Gate logic (gateAnn) implemented directly against App.KV.
// ---------------------------------------------------------------------------

type annResult struct {
	ok      bool
	error   string
	msg     map[string]any
	devices []map[string]any
	count   int
}

func (a *App) annSend(p map[string]any) annResult {
	annMu.Lock()
	defer annMu.Unlock()
	now := time.Now().UnixMilli()
	cfg := a.announceCfg()
	pairCode := annStr(p["pairCode"])
	src := annStr(p["src"])
	rateOff := p["rate"] == false

	// 1. Per-source 60s window.
	if src != "" && !rateOff {
		srcKey := "gate:ann:s:" + truncateRunes(src, 40)
		rec := a.annKvJSON(srcKey)
		if rec == nil {
			rec = map[string]any{}
		}
		if w := annInt64(rec["w"]); now-w > 60000 {
			rec["w"] = now
			rec["n"] = 0
		}
		if annInt(rec["n"]) >= annSendPerMin {
			return annResult{error: "rate_limited"}
		}
		if annInt64(rec["w"]) == 0 {
			rec["w"] = now
		}
		rec["n"] = annInt(rec["n"]) + 1
		rec["_exp"] = now + 3600000
		a.annKvSave(srcKey, rec)
	}

	// 2. Pair cooldown.
	if !rateOff {
		rateKey := "gate:ann:r:" + pairCode
		prev := a.annKvJSON(rateKey)
		if annAlive(prev, now) && now-annInt64(prev["t"]) < cfg.rateMS {
			return annResult{error: "rate_limited"}
		}
	}

	// 3. Registry cleanup (expired devices older than 12h).
	regKey := "gate:ann:d:" + pairCode
	reg := a.annKvJSON(regKey)
	if reg == nil {
		reg = map[string]any{}
	}
	cleaned := false
	for dev, v := range reg {
		t := annDeviceTS(v)
		if t <= 0 || t < now-annBindTTLMS {
			delete(reg, dev)
			cleaned = true
		}
	}
	if cleaned {
		a.annKvSave(regKey, reg)
	}

	// 4. Resolve targets.
	var targets []string
	if rawTargets, ok := p["targets"].([]any); ok {
		seen := map[string]bool{}
		for _, item := range rawTargets {
			t := annStr(item)
			if _, exists := reg[t]; exists && !seen[t] {
				seen[t] = true
				targets = append(targets, t)
			}
		}
	} else {
		for dev := range reg {
			targets = append(targets, dev)
		}
	}
	if len(targets) == 0 {
		return annResult{error: "no_device"}
	}

	// 5. Save cooldown + message.
	a.annKvSave("gate:ann:r:"+pairCode, map[string]any{"t": now})
	msg := map[string]any{
		"_exp":     now + int64(cfg.ttlSec)*1000,
		"id":       annStr(p["id"]),
		"text":     annStr(p["text"]),
		"from":     annStr(p["from"]),
		"duration": annInt(p["duration"]),
		"ts":       now,
		"targets":  annToAnySlice(targets),
		"consumed": map[string]any{},
	}
	a.annKvSave("gate:ann:m:"+pairCode, msg)
	return annResult{ok: true, count: len(targets)}
}

// annDeviceTS reads the timestamp from either the new object format or the
// tolerated legacy plain-number format.
func annDeviceTS(v any) int64 {
	if m, ok := v.(map[string]any); ok {
		return annInt64(m["t"])
	}
	return annInt64(v)
}

func (a *App) annPoll(p map[string]any) annResult {
	annMu.Lock()
	defer annMu.Unlock()
	now := time.Now().UnixMilli()
	cfg := a.announceCfg()
	pairCode := annStr(p["pairCode"])
	deviceID := annStr(p["deviceId"])
	name := annStr(p["name"])
	regKey := "gate:ann:d:" + pairCode
	msgKey := "gate:ann:m:" + pairCode

	reg := a.annKvJSON(regKey)
	if reg == nil {
		reg = map[string]any{}
	}
	msg := a.annKvJSON(msgKey)

	// 2. New-pair quota: only when device is new AND registry is empty.
	prevRaw, registered := reg[deviceID]
	var prev map[string]any
	if registered {
		prev, _ = prevRaw.(map[string]any)
	}
	if !registered && len(reg) == 0 {
		ipHash := annStr(p["ipHash"])
		if ipHash != "" && cfg.newPairMax > 0 {
			day := time.Now().UTC().Format("2006-01-02")
			quotaKey := "ann:pair:" + ipHash + ":" + day
			quota := a.annKvJSON(quotaKey)
			if quota == nil {
				quota = map[string]any{}
			}
			used := annInt(quota["n"])
			if used >= cfg.newPairMax {
				return annResult{error: "pair_quota"}
			}
			quota["n"] = used + 1
			quota["_exp"] = now + annQuotaTTLMS
			a.annKvSave(quotaKey, quota)
		}
	}

	// 3. Touch / register device.
	stale := prev == nil || now-annInt64(prev["t"]) > annTouchMS
	if stale || annStr(prev["n"]) != name {
		if prev == nil && len(reg) >= cfg.pairDeviceMax {
			return annResult{error: "pair_full"}
		}
		reg[deviceID] = map[string]any{"t": now, "n": truncateRunes(name, annNameMax)}
		a.annKvSave(regKey, reg)
	}

	// 4. No (live) message.
	if !annAlive(msg, now) {
		if msg != nil {
			a.annKvDelete(msgKey)
		}
		return annResult{ok: true}
	}

	// 5. Target / consumed checks.
	targetsRaw, _ := msg["targets"].([]any)
	found := false
	for _, t := range targetsRaw {
		if annStr(t) == deviceID {
			found = true
			break
		}
	}
	if !found {
		return annResult{ok: true}
	}
	consumed, _ := msg["consumed"].(map[string]any)
	if consumed == nil {
		consumed = map[string]any{}
	}
	if consumed[deviceID] == true {
		return annResult{ok: true}
	}
	consumed[deviceID] = true
	msg["consumed"] = consumed
	tgt := len(targetsRaw)
	if tgt == 0 {
		msg["targets"] = []any{deviceID}
		tgt = 1
	}
	if len(consumed) >= tgt {
		a.annKvDelete(msgKey)
	} else {
		a.annKvSave(msgKey, msg)
	}
	return annResult{ok: true, msg: msg}
}

func (a *App) annList(p map[string]any) annResult {
	now := time.Now().UnixMilli()
	pairCode := annStr(p["pairCode"])
	if p["admin"] != true {
		return annResult{error: "forbidden"}
	}
	regKey := "gate:ann:d:" + pairCode
	reg := a.annKvJSON(regKey)
	if reg == nil {
		reg = map[string]any{}
	}
	cleaned := false
	for dev, v := range reg {
		t := annDeviceTS(v)
		if t <= 0 || t < now-annBindTTLMS {
			delete(reg, dev)
			cleaned = true
		}
	}
	if cleaned {
		a.annKvSave(regKey, reg)
	}
	type entry struct {
		id   string
		name string
		ts   int64
	}
	entries := make([]entry, 0, len(reg))
	for dev, v := range reg {
		name := ""
		if m, ok := v.(map[string]any); ok {
			name = truncateRunes(annStr(m["n"]), annNameMax)
		}
		entries = append(entries, entry{id: dev, name: name, ts: annDeviceTS(v)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].ts > entries[j].ts })
	devices := make([]map[string]any, 0, len(entries))
	for _, e := range entries {
		devices = append(devices, map[string]any{"id": e.id, "name": e.name, "ts": e.ts})
	}
	return annResult{ok: true, devices: devices}
}

// ---------------------------------------------------------------------------
// HTTP handlers.
// ---------------------------------------------------------------------------

func (a *App) handleAnnounceSend(c *RequestContext) {
	var data map[string]any
	if err := json.Unmarshal(c.BodyBytes(), &data); err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	pairCode := strings.TrimSpace(annStr(data["pairCode"]))
	text := strings.TrimSpace(annStr(data["text"]))
	from := strings.TrimSpace(annStr(data["from"]))
	duration := annInt(data["duration"])
	if duration < 10 || duration > 120 {
		duration = 30
	}
	textMax := a.announceCfg().textMax
	if !annPairCodeRE.MatchString(pairCode) || text == "" || annRuneLen(text) > textMax || annRuneLen(from) > annFromMax {
		a.jsonResponse(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	var targets []any
	if arr, ok := data["targets"].([]any); ok {
		for _, t := range arr {
			s := strings.TrimSpace(annStr(t))
			if annDeviceRE.MatchString(s) {
				targets = append(targets, s)
			}
		}
	}
	id := annUnixMilliBase36() + "-" + annRandomSuffix()
	src := sha256Hex(c.IP + "|" + c.Device)[:24]
	p := map[string]any{
		"op": "ann-send", "pairCode": pairCode, "text": text, "from": from,
		"duration": duration, "id": id, "src": src,
	}
	if targets != nil {
		p["targets"] = targets
	}
	out := a.annSend(p)
	if !out.ok {
		switch out.error {
		case "rate_limited":
			a.jsonResponse(c, http.StatusTooManyRequests, errBody("rate_limited"))
		case "no_device":
			a.jsonResponse(c, http.StatusForbidden, errBody("no_device"))
		default:
			a.jsonResponse(c, http.StatusInternalServerError, errBody("internal"))
		}
		return
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"ok": true, "id": id, "devices": out.count,
	})
}

func (a *App) handleAnnouncePoll(c *RequestContext) {
	deviceID := strings.TrimSpace(c.URL.Query().Get("deviceId"))
	pairCode := strings.TrimSpace(c.URL.Query().Get("pairCode"))
	if !annDeviceRE.MatchString(deviceID) || !annPairCodeRE.MatchString(pairCode) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	name := truncateRunes(strings.TrimSpace(c.URL.Query().Get("name")), annNameMax)
	ipHash := sha256Hex(c.IP)[:24]
	out := a.annPoll(map[string]any{
		"op": "ann-poll", "deviceId": deviceID, "pairCode": pairCode,
		"name": name, "ipHash": ipHash,
	})
	if !out.ok {
		switch out.error {
		case "pair_full":
			a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
				"error": "pair_full", "message": "这个配对码下的设备数已满。",
			})
		case "pair_quota":
			a.jsonResponse(c, http.StatusTooManyRequests, errBody("pair_quota"))
		case "bad_request":
			a.jsonResponse(c, http.StatusBadRequest, errBody("bad_request"))
		default:
			e := out.error
			if e == "" {
				e = "unknown_pair"
			}
			a.jsonResponse(c, http.StatusForbidden, errBody(e))
		}
		return
	}
	if out.msg == nil {
		// 204 with CORS headers only; no Content-Type.
		for k, v := range a.corsHeaders(c.R) {
			c.W.Header().Set(k, v)
		}
		c.W.WriteHeader(http.StatusNoContent)
		return
	}
	msg := out.msg
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"id": annStr(msg["id"]), "text": annStr(msg["text"]), "from": annStr(msg["from"]),
		"duration": annInt(msg["duration"]), "ts": annInt64(msg["ts"]),
	})
}

func (a *App) handleAnnounceList(c *RequestContext) {
	// Admin auth: X-Purge-Token must match PURGE_TOKEN (constant time).
	expect := a.Cfg.Get("PURGE_TOKEN", "")
	if expect == "" || !ctEqual(c.R.Header.Get("X-Purge-Token"), expect) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	pairCode := strings.TrimSpace(c.URL.Query().Get("pairCode"))
	if !annPairCodeRE.MatchString(pairCode) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("bad_request"))
		return
	}
	out := a.annList(map[string]any{"op": "ann-list", "pairCode": pairCode, "admin": true})
	if !out.ok {
		status := http.StatusForbidden
		e := out.error
		if e == "" {
			e = "forbidden"
		}
		if e == "bad_request" {
			status = http.StatusBadRequest
		}
		a.jsonResponse(c, status, errBody(e))
		return
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{"ok": true, "devices": out.devices})
}
