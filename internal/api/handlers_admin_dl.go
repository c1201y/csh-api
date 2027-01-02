package api

// Admin & maintenance handlers for the download system:
//   POST /api/purge, /api/link, /api/promote, /api/gc, /api/registry-sync
//   GET  /api/files, /api/dl-stats, /api/oss-check
//   GET|POST /api/dl-mode
// Behavioral source: spec-download.md §3 (L3331-4045 of the JS Worker).

import (
	"sync"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ---- purgeOne ------------------------------------------------------------

// dlPurgeOne is the Go port of purgeOne. Kept as a method so submit's
// oversize cleanup and handlePurge share it.
func (a *App) dlPurgeOne(key string, options map[string]any) map[string]any {
	if options != nil && dlBool(options["onlyRegistry"]) {
		out := dlRegistryOp(a, map[string]any{"op": "file-del", "key": key})
		if out == nil || !dlBool(out["ok"]) {
			errMsg := "registry op failed"
			if out != nil {
				errMsg = dlStr(out["error"])
			}
			return map[string]any{"key": key, "ok": false, "error": errMsg}
		}
		return map[string]any{"key": key, "ok": true, "registryOnly": true}
	}
	relay, err := dlRelayOpen(a, key, http.MethodDelete, "", "")
	if err != nil || relay == nil || !relay.hasStream {
		status := 0
		text := ""
		if relay != nil {
			status = relay.status
			text = relay.text
		}
		return map[string]any{"key": key, "ok": false, "status": status, "error": text}
	}
	var text strings.Builder
	if relay.body != nil {
		buf, _ := io.ReadAll(io.LimitReader(relay.body, math.MaxInt64))
		text.Write(buf)
	}
	relay.close()
	ok := relay.status >= 200 && relay.status < 300
	if ok {
		_ = dlRegistryOp(a, map[string]any{"op": "file-del", "key": key})
	}
	body := text.String()
	if len(body) > 120 {
		body = body[:120]
	}
	return map[string]any{"key": key, "ok": ok, "status": relay.status, "body": body}
}

// ---- handlePurge ---------------------------------------------------------

func (a *App) handlePurge(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	keys := []string{}
	if k := strings.TrimSpace(dlStr(d["key"])); k != "" {
		keys = append(keys, k)
	}
	if arr, ok := d["keys"].([]any); ok {
		for _, item := range arr {
			keys = append(keys, strings.TrimSpace(dlStr(item)))
		}
	}
	prefix := strings.TrimSpace(dlStr(d["prefix"]))
	if prefix != "" {
		valid := len(prefix) >= 8 && !strings.Contains(prefix, "..") &&
			(strings.HasPrefix(prefix, "upload/") || strings.HasPrefix(prefix, "soft/") ||
				strings.HasPrefix(prefix, "icon/") || strings.HasPrefix(prefix, "preview/") ||
				strings.HasPrefix(prefix, "releases/"))
		if !valid {
			a.jsonResponse(c, http.StatusBadRequest,
				errBody("prefix 非法：只允许 upload/ soft/ icon/ preview/ releases/ 之下的路径"))
			return
		}
		listed := dlRelayList(a, prefix)
		if listed == nil {
			a.jsonResponse(c, http.StatusBadGateway, errBody("列目录失败（中继不可用或返回异常），未执行任何删除"))
			return
		}
		safe := []string{}
		for _, k := range listed {
			if strings.HasPrefix(k, prefix) && dlObjectKeyOk(k) {
				safe = append(safe, k)
			}
		}
		if len(safe) == 0 {
			a.jsonResponse(c, http.StatusOK, map[string]any{
				"success": true, "count": 0, "results": []any{}, "note": "桶里这个前缀下没有对象",
			})
			return
		}
		if len(safe) > 200 {
			a.jsonResponse(c, http.StatusBadRequest, map[string]any{
				"error": "这个前缀下有 " + strconv.Itoa(len(safe)) + " 个对象，超过一次 200 个的上限；请缩小 prefix 或分批传 keys",
				"count": len(safe), "deleted": 0,
			})
			return
		}
		keys = append(keys, safe...)
	}

	unique := dlUnique(keys)
	if len(unique) == 0 {
		a.jsonResponse(c, http.StatusBadRequest, errBody("缺少 key / keys / prefix"))
		return
	}
	invalid := []string{}
	for _, k := range unique {
		if !dlObjectKeyOk(k) {
			invalid = append(invalid, k)
		}
	}
	if len(invalid) > 0 {
		a.jsonResponse(c, http.StatusBadRequest, map[string]any{
			"error": "key 非法", "invalid": limitStrings(invalid, 5),
		})
		return
	}
	if dlBool(d["requireRegistry"]) {
		foreign := []string{}
		for _, k := range unique {
			if dlRegistryHas(a, k) != true {
				foreign = append(foreign, k)
			}
		}
		if len(foreign) > 0 {
			a.jsonResponse(c, http.StatusBadRequest, map[string]any{
				"error": "key 不在登记表里（不是本站签出的对象），已拒绝删除",
				"invalid": limitStrings(foreign, 5),
			})
			return
		}
	}
	results := []any{}
	for _, key := range unique {
		results = append(results, a.dlPurgeOne(key, nil))
	}
	allOK := true
	for _, r := range results {
		if !dlBool(dlMap(r)["ok"]) {
			allOK = false
			break
		}
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": allOK, "count": len(results), "results": results,
	})
}

func limitStrings(in []string, n int) []string {
	if len(in) > n {
		return in[:n]
	}
	return in
}

// ---- handleFiles ---------------------------------------------------------

func (a *App) handleFiles(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	q := c.URL.Query()
	prefix := q.Get("prefix")
	if q.Get("source") == "bucket" {
		objs := dlRelayListObjects(a, prefix)
		if objs == nil {
			a.jsonResponse(c, http.StatusBadGateway, errBody("列目录失败（中继不可用或返回异常）"))
			return
		}
		keys := make([]string, 0, len(objs))
		for _, o := range objs {
			keys = append(keys, o.Key)
		}
		a.jsonResponse(c, http.StatusOK, map[string]any{
			"ok": true, "source": "bucket", "prefix": prefix,
			"count": len(keys), "keys": keys, "objects": objs,
		})
		return
	}
	out := dlRegistryOp(a, map[string]any{
		"op": "file-list", "prefix": prefix,
		"limit": dlNum(q.Get("limit")), "all": q.Get("all") == "1",
	})
	if out == nil {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("登记表不可用"))
		return
	}
	out["source"] = "registry"
	a.jsonResponse(c, http.StatusOK, out)
}

// ---- handleDlStats -------------------------------------------------------

func (a *App) handleDlStats(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	out := dlRegistryOp(a, map[string]any{"op": "stats"})
	if out == nil {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("统计不可用"))
		return
	}
	cfg := dlRegistryCfgGet(a)
	modeSource := "env"
	if cfg != nil && dlStr(cfg["mode"]) != "" {
		modeSource = "runtime"
	}
	lastGc := any(nil)
	if cfg != nil && cfg["lastGc"] != nil {
		lastGc = cfg["lastGc"]
	}
	out["mode"] = dlModeWanted(a)
	out["modeSource"] = modeSource
	out["envMode"] = a.Cfg.Get("DL_MODE", "auto")
	out["orphanMinutes"] = dlGcOrphanMinutes(a)
	out["staleRecordHours"] = dlGcStaleRecordHours(a)
	out["relayMonthlyGB"] = dlNum(a.Cfg.Get("DL_RELAY_MONTHLY_GB", ""))
	out["directMonthlyGB"] = dlNum(a.Cfg.Get("DL_DIRECT_MONTHLY_GB", ""))
	out["lastGc"] = lastGc
	out["submitGate"] = dlSubmitLimits(a)
	a.jsonResponse(c, http.StatusOK, out)
}

// ---- handleOssCheck ------------------------------------------------------

func (a *App) handleOssCheck(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	base := strings.TrimRight(a.Cfg.Get("OSS_PUBLIC_BASE", ""), "/")
	if base == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("未配置 OSS_PUBLIC_BASE，无法探测"))
		return
	}
	key := strings.TrimSpace(c.URL.Query().Get("k"))
	if key == "" {
		for _, prefix := range []string{"icon/", "preview/", "upload/", "releases/", ""} {
			objs := dlRelayListObjects(a, prefix)
			if len(objs) > 0 {
				key = objs[0].Key
				break
			}
		}
	}
	if key == "" {
		a.jsonResponse(c, http.StatusConflict, map[string]any{
			"ok": false, "error": "桶里没有可用对象做探测",
		})
		return
	}
	target := base + "/" + dlEncodePath(key)
	req, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, map[string]any{
			"ok": false, "error": "探测请求失败：" + err.Error(),
		})
		return
	}
	req.Header.Set("Range", "bytes=0-0")
	res, err := a.HTTPClient.Do(req)
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, map[string]any{
			"ok": false, "error": "探测请求失败：" + err.Error(),
		})
		return
	}
	_ = res.Body.Close()
	status := res.StatusCode
	isPrivate := status == 403 || status == 401 || status == 404
	hint := "⚠️ 桶当前可被匿名直读：请把 Bucket ACL 改回 private，并检查有没有给对象设 public-read"
	if isPrivate {
		hint = "桶是私有的，匿名直读被拒（预期）"
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"ok": true, "key": key, "status": status,
		"private": isPrivate, "hint": hint,
	})
}

// ---- handleDlMode --------------------------------------------------------

func (a *App) handleDlMode(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	cfg := dlRegistryCfgGet(a)
	if c.Method == http.MethodGet {
		limits := dlSubmitLimits(a)
		lastGc, updatedAt := any(nil), any(nil)
		if cfg != nil {
			lastGc = cfg["lastGc"]
			updatedAt = cfg["updatedAt"]
		}
		a.jsonResponse(c, http.StatusOK, map[string]any{
			"success": true,
			"mode": dlModeWanted(a),
			"modeSource": func() string {
				if cfg != nil && dlStr(cfg["mode"]) != "" {
					return "runtime"
				}
				return "env"
			}(),
			"envMode":          a.Cfg.Get("DL_MODE", "auto"),
			"orphanMinutes":    dlGcOrphanMinutes(a),
			"staleRecordHours": dlGcStaleRecordHours(a),
			"requireSource":    limits["requireSource"],
			"maxPending":       limits["maxPending"],
			"maxPerDay":        limits["maxPerDay"],
			"lastGc":           lastGc,
			"updatedAt":        updatedAt,
			"options":          []string{"auto", "relay", "backend", "direct"},
		})
		return
	}

	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	patch := map[string]any{}
	if raw, ok := d["mode"]; ok {
		mode := strings.ToLower(strings.TrimSpace(dlStr(raw)))
		switch mode {
		case "auto", "relay", "backend", "direct":
			patch["mode"] = mode
		default:
			a.jsonResponse(c, http.StatusBadRequest, errBody("mode 只接受 auto / relay / backend / direct"))
			return
		}
	}
	type field struct {
		name string
		min  float64
		max  float64
		err  string
	}
	for _, f := range []field{
		{"orphanMinutes", 1, 10080, "orphanMinutes 必须是 1 ~ 10080 之间的分钟数"},
		{"staleRecordHours", 1, 8760, "staleRecordHours 必须是 1 ~ 8760 之间的小时数"},
		{"maxPending", 0, 100, "maxPending 必须是 0 ~ 100 之间的整数（0 = 关闭这道闸门）"},
		{"maxPerDay", 0, 1000, "maxPerDay 必须是 0 ~ 1000 之间的整数（0 = 关闭这道闸门）"},
	} {
		if raw, ok := d[f.name]; ok {
			n, finite := dlFinite(raw)
			if !finite || n < f.min || n > f.max {
				a.jsonResponse(c, http.StatusBadRequest, errBody(f.err))
				return
			}
			patch[f.name] = math.Round(n)
		}
	}
	if raw, ok := d["requireSource"]; ok {
		patch["requireSource"] = dlPickBool(raw, nil, true)
	}
	if len(patch) == 0 {
		a.jsonResponse(c, http.StatusBadRequest,
			errBody("没有要改的项。可传 mode / orphanMinutes / staleRecordHours / maxPending / maxPerDay / requireSource"))
		return
	}
	saved := dlRegistryCfgSet(a, patch)
	if saved == nil || !dlBool(saved["ok"]) {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("配置保存失败（DO 不可用）"))
		return
	}
	out := map[string]any{
		"success": true, "changed": dlKeys(patch),
	}
	for k, v := range patch {
		out[k] = v
	}
	out["updatedAt"] = saved["updatedAt"]
	a.jsonResponse(c, http.StatusOK, out)
}

// ---- handleLink ----------------------------------------------------------

func (a *App) handleLink(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	key := strings.TrimSpace(dlStr(d["key"]))
	if !dlObjectKeyOk(key) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("key 非法"))
		return
	}
	ttl := int64(dlClamp(dlNum(d["ttl"]), 60, 3600))
	if ttl == 0 {
		ttl = dlDefaultTtl
	}
	u := dlBuildDirectUrl(a, key, dlFileName(key, ""), int(ttl))
	if u == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("OSS 未配置或签名失败"))
		return
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": true, "mode": "direct", "url": u,
		"key": key, "expiresIn": ttl,
	})
}

// ---- ossPresignCopy + handlePromote -------------------------------------

// dlOssPresignCopy implements OSS V4 signed COPY (PUT with x-oss-copy-source).
func dlOssPresignCopy(app *App, fromKey, toKey string) (map[string]any, error) {
	bucket := strings.TrimSpace(app.Cfg.Get("OSS_BUCKET", ""))
	region := strings.TrimSpace(app.Cfg.Get("OSS_REGION", "cn-shanghai"))
	endpoint := strings.TrimSpace(app.Cfg.Get("OSS_ENDPOINT", "oss-"+region+".aliyuncs.com"))
	if bucket == "" {
		return nil, fmt.Errorf("oss bucket missing")
	}
	host := bucket + "." + endpoint
	now := time.Now().UTC()
	dateStr := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	scope := dateStr + "/" + region + "/oss/aliyun_v4_request"
	copySource := "/" + bucket + "/" + dlEncodeSegment(fromKey)
	contentType := "application/octet-stream"
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         app.Cfg.Get("OSS_ACCESS_KEY_ID", "") + "/" + scope,
		"x-oss-date":               amzDate,
		"x-oss-expires":            "3600",
		"x-oss-signature-version":  "OSS4-HMAC-SHA256",
	}
	canonicalQuery := dlCanonicalQuery(query)
	canonicalURI := "/" + bucket + "/" + dlEncodeSegment(toKey)
	canonicalHeaders := "content-type:" + contentType + "\nhost:" + host + "\nx-oss-copy-source:" + copySource + "\n"
	canonicalRequest := strings.Join([]string{
		http.MethodPut, canonicalURI, canonicalQuery, canonicalHeaders, "host", "UNSIGNED-PAYLOAD",
	}, "\n")
	stringToSign := strings.Join([]string{
		"OSS4-HMAC-SHA256", amzDate, scope, dlSHA256Hex(canonicalRequest),
	}, "\n")
	kSigning := dlOssSigningKey(app.Cfg.Get("OSS_ACCESS_KEY_SECRET", ""), dateStr, region)
	signature := dlHex(dlHMACSHA256(kSigning, []byte(stringToSign)))
	return map[string]any{
		"url": "https://" + host + "/" + dlEncodeSegment(toKey) + "?" + canonicalQuery + "&x-oss-signature=" + signature,
		"headers": map[string]string{
			"content-type":       contentType,
			"x-oss-copy-source":  copySource,
		},
	}, nil
}

func (a *App) handlePromote(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	if a.Cfg.Get("OSS_BUCKET", "") == "" || a.Cfg.Get("OSS_ACCESS_KEY_ID", "") == "" ||
		a.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("OSS 未配置"))
		return
	}
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	fromKey := strings.TrimSpace(dlStr(d["key"]))
	if !strings.HasPrefix(fromKey, "upload/") || !dlKeyOk(fromKey) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("key 非法：只能迁移 upload/ 之下的对象"))
		return
	}
	// 晋升归属校验（F13）：源对象必须已登记、未被删除、且已被投稿认领。
	// 工作流是混淆代理，不能仅凭对象键就复制进发布目录。
	recPre := dlRegistryGet(a, fromKey)
	if recPre == nil || dlNum(recPre["deleted"]) != 0 {
		a.jsonResponse(c, http.StatusNotFound, errBody("源对象未登记或已删除，拒绝晋升"))
		return
	}
	if dlNum(recPre["claimed"]) == 0 {
		a.jsonResponse(c, http.StatusConflict, errBody("源对象尚未被投稿认领（归属未确认），拒绝晋升"))
		return
	}
	if sub := strings.TrimSpace(dlStr(d["sub"])); sub != "" && dlStr(recPre["sub"]) != "" && dlStr(recPre["sub"]) != sub {
		a.jsonResponse(c, http.StatusConflict, errBody("源对象属于其它投稿，拒绝晋升"))
		return
	}
	parts := strings.Split(fromKey, "/")
	base := parts[len(parts)-1]
	if base == "" {
		base = "file"
	}
	now := time.Now().UTC()
	defaultTo := "releases/" + strconv.Itoa(now.Year()) + "/" + now.Format("01") + "/" + base
	toKey := strings.TrimSpace(dlStr(d["to"]))
	if toKey == "" {
		toKey = defaultTo
	}
	if !dlKeyOk(toKey) || !strings.HasPrefix(toKey, "releases/") {
		a.jsonResponse(c, http.StatusBadRequest, errBody("to 非法：目标必须落在 releases/ 之下"))
		return
	}
	if toKey == fromKey {
		a.jsonResponse(c, http.StatusBadRequest, errBody("源和目标相同"))
		return
	}
	signed, err := dlOssPresignCopy(a, fromKey, toKey)
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("OSS 复制异常："+err.Error()))
		return
	}
	req, err := http.NewRequest(http.MethodPut, dlStr(signed["url"]), nil)
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("OSS 复制异常："+err.Error()))
		return
	}
	for k, v := range dlMap(signed["headers"]) {
		req.Header.Set(k, dlStr(v))
	}
	res, err := a.HTTPClient.Do(req)
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("OSS 复制异常："+err.Error()))
		return
	}
	body, _ := io.ReadAll(io.LimitReader(res.Body, 300))
	_ = res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		a.jsonResponse(c, http.StatusBadGateway, map[string]any{
			"error": "OSS 复制失败（HTTP " + strconv.Itoa(res.StatusCode) + "）",
			"detail": string(body),
		})
		return
	}
	rec := dlRegistryGet(a, fromKey)
	if rec == nil {
		rec = map[string]any{}
	}
	name := dlStr(rec["name"])
	if name == "" {
		name = base
	}
	ctype := dlStr(rec["ctype"])
	if ctype == "" {
		ctype = "application/octet-stream"
	}
	ts := float64(time.Now().UnixMilli())
	_ = dlRegistryOp(a, map[string]any{
		"op": "file-put", "record": map[string]any{
			"key": toKey,
			"size": dlNum(rec["size"]),
			"name": name,
			"ctype": ctype,
			"origin": "releases",
			"fph": dlStr(rec["fph"]),
			"ts": ts,
			"promotedFrom": fromKey,
			"claimed": ts,
			"synced": float64(1),
			"deleted": float64(0),
		},
	})
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": true, "from": fromKey, "to": toKey,
	})
}

// ---- GC ------------------------------------------------------------------

type dlGcReport struct {
	OK              bool   `json:"ok"`
	Dry             bool   `json:"dry"`
	Minutes         float64 `json:"minutes"`
	PreviewMinutes  float64 `json:"previewMinutes"`
	Scanned         int    `json:"scanned"`
	Pending         int    `json:"pending"`
	Orphan          []any  `json:"orphan"`
	Deleted         []string `json:"deleted"`
	Failed          []any  `json:"failed"`
	Skipped         bool   `json:"skipped"`
	SkippedCount    int
	Error           string `json:"error,omitempty"`
	StaleRecords    []any  `json:"staleRecords"`
	DroppedRecords  []string `json:"droppedRecords"`
	ListingComplete bool   `json:"listingComplete"`
	StaleRecordHours float64 `json:"staleRecordHours"`
}

var dlGcMu sync.Mutex

func runGc(a *App, options map[string]any) dlGcReport {
	dry := options["dry"] != false
	minutes := dlNum(options["minutes"])
	if !(minutes > 0) {
		minutes = dlGcOrphanMinutes(a)
	}
	pool := dlRegistryUnclaimed(a)
	if pool == nil {
		return dlGcReport{OK: false, Error: "登记表不可用，整轮跳过（未做任何删除）"}
	}
	pending := map[string]map[string]any{}
	for _, item := range pool {
		if m := dlMap(item); m != nil && dlStr(m["key"]) != "" {
			pending[dlStr(m["key"])] = m
		}
	}
	report := dlGcReport{
		OK: true, Dry: dry, Minutes: minutes, PreviewMinutes: 15,
		Pending: len(pending), Orphan: []any{}, Deleted: []string{}, Failed: []any{},
		StaleRecords: []any{}, DroppedRecords: []string{}, ListingComplete: true,
	}

	present := map[string]bool{}
	listingComplete := true
	for _, prefix := range []string{"upload/", "icon/", "preview/"} {
		page := dlRelayListDetailed(a, prefix)
		if page == nil {
			return dlGcReport{OK: false, Error: "列桶失败（" + prefix + "），整轮跳过（未做任何删除）"}
		}
		if page.Truncated {
			listingComplete = false
			report.ListingComplete = false
		}
		report.Scanned += len(page.Objects)
		for _, o := range page.Objects {
			present[o.Key] = true
			if _, ok := pending[o.Key]; !ok {
				continue
			}
			t, ok := dlParseTime(o.LastModified)
			if !ok {
				continue
			}
			keyMinutes := dlGcMinutesForKey(o.Key, minutes)
			if t.After(time.Now().Add(-time.Duration(keyMinutes) * time.Minute)) {
				continue
			}
			report.Orphan = append(report.Orphan, map[string]any{
				"key": o.Key, "size": o.Size, "lastModified": o.LastModified,
				"ageMinutes": math.Floor(time.Since(t).Minutes()),
				"expireMinutes": keyMinutes,
			})
		}
	}

	staleHours := dlGcStaleRecordHours(a)
	report.StaleRecordHours = staleHours
	cutoff := time.Now().Add(-time.Duration(staleHours) * time.Hour)
	if listingComplete {
		for _, item := range pool {
			m := dlMap(item)
			if m == nil || dlStr(m["key"]) == "" || present[dlStr(m["key"])] {
				continue
			}
			ts, ok := dlFinite(m["ts"])
			if !ok || time.UnixMilli(int64(ts)).After(cutoff) {
				continue
			}
			report.StaleRecords = append(report.StaleRecords, map[string]any{
				"key": m["key"], "size": m["size"],
				"signedAgoHours": math.Floor(time.Since(time.UnixMilli(int64(ts))).Hours()),
			})
		}
		if !dry {
			for _, item := range report.StaleRecords {
				m := dlMap(item)
				key := dlStr(m["key"])
				r := a.dlPurgeOne(key, map[string]any{"onlyRegistry": true})
				if dlBool(r["ok"]) {
					report.DroppedRecords = append(report.DroppedRecords, key)
				} else {
					errMsg := dlStr(r["error"])
					if errMsg == "" {
						errMsg = "HTTP " + strconv.Itoa(int(dlNum(r["status"])))
					}
					report.Failed = append(report.Failed, map[string]any{"key": key, "error": errMsg})
				}
			}
		}
	}

	if len(report.Orphan) > 100 {
		report.Skipped = true
		report.Error = "候选 " + strconv.Itoa(len(report.Orphan)) + " 个，超过单轮上限 100，本轮不执行删除"
		return report
	}
	if !dry {
		// 原子认领删除（F10）：在登记表锁内复验「仍未认领」后标记删除，
		// 快照与删除之间被投稿认领的 key 会因审批集合为空而自动豁免。
		candKeys := []string{}
		for _, item := range report.Orphan {
			if k := dlStr(dlMap(item)["key"]); k != "" {
				candKeys = append(candKeys, k)
			}
		}
		gcRes := dlRegistryOp(a, map[string]any{"op": "file-gc-claim", "keys": candKeys})
		approved := map[string]bool{}
		if gc := dlMap(gcRes); gc != nil {
			for _, k := range dlStringSlice(gc["approved"]) {
				approved[k] = true
			}
		} else {
			report.Error = "登记表不可用，删除阶段整体跳过"
			return report
		}
		for _, item := range report.Orphan {
			m := dlMap(item)
			key := dlStr(m["key"])
			if !approved[key] {
				report.SkippedCount++
				continue
			}
			r := a.dlPurgeOne(key, nil)
			if dlBool(r["ok"]) {
				report.Deleted = append(report.Deleted, key)
			} else {
				errMsg := dlStr(r["error"])
				if errMsg == "" {
					errMsg = "HTTP " + strconv.Itoa(int(dlNum(r["status"])))
				}
				report.Failed = append(report.Failed, map[string]any{"key": key, "error": errMsg})
			}
		}
	}
	return report
}

func (a *App) handleGc(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	if !dlGcMu.TryLock() {
		a.jsonResponse(c, http.StatusConflict, errBody("GC 已在运行，请稍后再查"))
		return
	}
	defer dlGcMu.Unlock()
	dlRegistryCfgSet(a, map[string]any{"lastGcStarted": float64(time.Now().UnixMilli())})
	d := map[string]any{}
	if v, err := c.parseJSONBody(); err == nil {
		if m := dlMap(v); m != nil {
			d = m
		}
	}
	minutes := dlNum(d["minutes"])
	if !(minutes > 0) {
		minutes = 0
	}
	persist := d["persist"] == true
	if minutes > 0 && persist {
		if saved := dlRegistryCfgSet(a, map[string]any{"orphanMinutes": minutes}); saved == nil || !dlBool(saved["ok"]) {
			a.jsonResponse(c, http.StatusServiceUnavailable, errBody("配置保存失败（DO 不可用）"))
			return
		}
	}
	out := runGc(a, map[string]any{"dry": d["dry"] != false, "minutes": minutes})
	status := http.StatusServiceUnavailable
	if out.OK {
		status = http.StatusOK
	}
	dlRegistryCfgSet(a, map[string]any{"lastGcFinished": map[string]any{"at": float64(time.Now().UnixMilli()), "ok": out.OK}})
	resp := map[string]any{
		"ok": out.OK, "dry": out.Dry, "minutes": out.Minutes,
		"previewMinutes": out.PreviewMinutes, "scanned": out.Scanned,
		"pending": out.Pending, "orphan": out.Orphan, "deleted": out.Deleted,
		"failed": out.Failed, "skipped": out.Skipped, "skippedCount": out.SkippedCount,
		"staleRecords": out.StaleRecords, "droppedRecords": out.DroppedRecords,
		"listingComplete": out.ListingComplete, "staleRecordHours": out.StaleRecordHours,
		"persisted": minutes > 0 && persist,
	}
	if out.Error != "" {
		resp["error"] = out.Error
	}
	a.jsonResponse(c, status, resp)
}

// ---- handleRegistrySync --------------------------------------------------

func (a *App) handleRegistrySync(c *RequestContext) {
	if !dlAdminOk(a, c.R) {
		a.jsonResponse(c, http.StatusUnauthorized, errBody("未授权"))
		return
	}
	d := map[string]any{}
	if v, err := c.parseJSONBody(); err == nil {
		if m := dlMap(v); m != nil {
			d = m
		}
	}
	dry := d["dry"] != false

	known := dlRegistryOp(a, map[string]any{"op": "file-map"})
	if known == nil {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("登记表不可用"))
		return
	}
	files, _ := known["files"].([]any)
	have := map[string]bool{}
	for _, item := range files {
		if m := dlMap(item); m != nil && dlNum(m["deleted"]) == 0 {
			have[dlStr(m["key"])] = true
		}
	}
	bucket := []dlListObject{}
	for _, prefix := range []string{"upload/", "icon/", "preview/", "releases/", "soft/"} {
		objs := dlRelayListObjects(a, prefix)
		if objs == nil {
			a.jsonResponse(c, http.StatusBadGateway, errBody("列桶失败（"+prefix+"），本轮跳过"))
			return
		}
		bucket = append(bucket, objs...)
	}
	missing := []dlListObject{}
	for _, o := range bucket {
		if !have[o.Key] {
			missing = append(missing, o)
		}
	}
	ghost := []string{}
	for _, item := range files {
		m := dlMap(item)
		if m == nil || dlNum(m["deleted"]) != 0 || have[dlStr(m["key"])] {
			continue
		}
		found := false
		for _, o := range bucket {
			if o.Key == dlStr(m["key"]) {
				found = true
				break
			}
		}
		if !found {
			ghost = append(ghost, dlStr(m["key"]))
		}
	}
	if !dry {
		for _, o := range missing {
			parts := strings.Split(o.Key, "/")
			origin := ""
			if len(parts) > 0 {
				origin = parts[0]
			}
			name := ""
			if len(parts) > 0 {
				name = parts[len(parts)-1]
			}
			ts, ok := dlParseTime(o.LastModified)
			tsMs := float64(time.Now().UnixMilli())
			if ok {
				tsMs = float64(ts.UnixMilli())
			}
			_ = dlRegistryOp(a, map[string]any{
				"op": "file-put", "record": map[string]any{
					"key": o.Key, "size": o.Size, "name": name, "ctype": "",
					"origin": origin, "fph": "", "ts": tsMs,
					"synced": float64(1), "deleted": float64(0),
				},
			})
		}
	}
	missingPreview := []any{}
	for _, o := range missing {
		if len(missingPreview) >= 50 {
			break
		}
		missingPreview = append(missingPreview, map[string]any{
			"key": o.Key, "size": o.Size, "lastModified": o.LastModified,
		})
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"ok": true, "dry": dry, "bucket": len(bucket), "registry": len(have),
		"missingCount": len(missing), "missing": missingPreview,
		"ghostCount": len(ghost), "ghost": limitStrings(ghost, 50),
		"added": func() int {
			if dry {
				return 0
			}
			return len(missing)
		}(),
	})
}
