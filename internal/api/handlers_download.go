package api

// Download handlers and helpers: POST /api/dl-ticket, GET|HEAD /api/dl.
// Behavioral source: spec-download.md §2 (L2717-3330 of the JS Worker).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ---- relay protocol ------------------------------------------------------

type dlRelay struct {
	status    int
	headers   map[string]string
	body      io.ReadCloser
	text      string
	hasStream bool
}

func (r *dlRelay) close() {
	if r != nil && r.body != nil {
		_ = r.body.Close()
	}
}

type dlRelayBase struct {
	base  string
	token string
}

func dlRelayHttpBase(app *App) *dlRelayBase {
	host := strings.TrimSpace(app.Cfg.Get("RELAY_HOST", ""))
	token := app.Cfg.Get("RELAY_TOKEN", "")
	if host == "" || token == "" {
		return nil
	}
	scheme := strings.TrimSpace(app.Cfg.Get("RELAY_SCHEME", "http"))
	if scheme == "" {
		scheme = "http"
	}
	port := app.Cfg.Int("RELAY_PORT", 8091)
	if port == 0 {
		port = 8091
	}
	return &dlRelayBase{
		base:  scheme + "://" + host + ":" + strconv.Itoa(port),
		token: token,
	}
}

func dlWrapUpstream(res *http.Response, method string) *dlRelay {
	headers := map[string]string{}
	for k, v := range res.Header {
		headers[strings.ToLower(k)] = strings.Join(v, ",")
	}
	sockRelay := &dlRelay{status: res.StatusCode, headers: headers}
	if method == http.MethodHead {
		sockRelay.hasStream = true
		return sockRelay
	}
	if method == http.MethodDelete {
		sockRelay.body = res.Body
		sockRelay.hasStream = true
		return sockRelay
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		_ = res.Body.Close()
		sockRelay.text = string(b)
		return sockRelay
	}
	sockRelay.body = res.Body
	sockRelay.hasStream = true
	return sockRelay
}

// dlOssSignedUrl implements the generic OSS V4 signed GET/HEAD URL used by
// download and bucket listing. Deliberately distinct from impl-core's
// ossSignedUrl so the two files don't collide at integration.
func dlOssSignedUrl(app *App, method, key string, extraQuery map[string]string) (string, error) {
	bucket := strings.TrimSpace(app.Cfg.Get("OSS_BUCKET", ""))
	region := strings.TrimSpace(app.Cfg.Get("OSS_REGION", "cn-shanghai"))
	endpoint := strings.TrimSpace(app.Cfg.Get("OSS_ENDPOINT", "oss-"+region+".aliyuncs.com"))
	if bucket == "" {
		return "", fmt.Errorf("oss bucket missing")
	}
	host := bucket + "." + endpoint
	now := time.Now().UTC()
	dateStr := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	scope := dateStr + "/" + region + "/oss/aliyun_v4_request"
	encKey := dlEncodeSegment(key)
	canonicalURI := "/" + bucket + "/" + encKey
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         app.Cfg.Get("OSS_ACCESS_KEY_ID", "") + "/" + scope,
		"x-oss-date":               amzDate,
		"x-oss-expires":            "900",
		"x-oss-signature-version":  "OSS4-HMAC-SHA256",
	}
	for k, v := range extraQuery {
		query[k] = v
	}
	canonicalQuery := dlCanonicalQuery(query)
	canonicalHeaders := "host:" + host + "\n"
	canonicalRequest := strings.Join([]string{
		method, canonicalURI, canonicalQuery, canonicalHeaders, "host", "UNSIGNED-PAYLOAD",
	}, "\n")
	stringToSign := strings.Join([]string{
		"OSS4-HMAC-SHA256", amzDate, scope, dlSHA256Hex(canonicalRequest),
	}, "\n")
	kSigning := dlOssSigningKey(app.Cfg.Get("OSS_ACCESS_KEY_SECRET", ""), dateStr, region)
	signature := dlHex(dlHMACSHA256(kSigning, []byte(stringToSign)))
	return "https://" + host + "/" + encKey + "?" + canonicalQuery + "&x-oss-signature=" + signature, nil
}

func dlEncodeSegment(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = dlURIEncode(p)
	}
	return strings.Join(parts, "/")
}

func dlCanonicalQuery(query map[string]string) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, dlURIEncode(k)+"="+dlURIEncode(query[k]))
	}
	return strings.Join(parts, "&")
}

// dlPresignGet mirrors ossPresignGet: GET URL with optional Content-Disposition.
func dlPresignGet(app *App, key string, expires int, fileName string) (string, error) {
	bucket := strings.TrimSpace(app.Cfg.Get("OSS_BUCKET", ""))
	region := strings.TrimSpace(app.Cfg.Get("OSS_REGION", "cn-shanghai"))
	endpoint := strings.TrimSpace(app.Cfg.Get("OSS_ENDPOINT", "oss-"+region+".aliyuncs.com"))
	if bucket == "" || app.Cfg.Get("OSS_ACCESS_KEY_ID", "") == "" || app.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") == "" {
		return "", fmt.Errorf("oss not configured")
	}
	host := bucket + "." + endpoint
	now := time.Now().UTC()
	dateStr := now.Format("20060102")
	amzDate := now.Format("20060102T150405Z")
	scope := dateStr + "/" + region + "/oss/aliyun_v4_request"
	encKey := dlEncodeSegment(key)
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         app.Cfg.Get("OSS_ACCESS_KEY_ID", "") + "/" + scope,
		"x-oss-date":               amzDate,
		"x-oss-expires":            strconv.Itoa(expires),
		"x-oss-signature-version":  "OSS4-HMAC-SHA256",
	}
	if fileName != "" {
		query["response-content-disposition"] = "attachment; filename*=UTF-8''" + dlJSUriComponent(fileName)
	}
	canonicalQuery := dlCanonicalQuery(query)
	canonicalRequest := strings.Join([]string{
		http.MethodGet, "/" + bucket + "/" + encKey, canonicalQuery, "host:" + host + "\n", "host", "UNSIGNED-PAYLOAD",
	}, "\n")
	stringToSign := strings.Join([]string{
		"OSS4-HMAC-SHA256", amzDate, scope, dlSHA256Hex(canonicalRequest),
	}, "\n")
	kSigning := dlOssSigningKey(app.Cfg.Get("OSS_ACCESS_KEY_SECRET", ""), dateStr, region)
	signature := dlHex(dlHMACSHA256(kSigning, []byte(stringToSign)))
	return "https://" + host + "/" + encKey + "?" + canonicalQuery + "&x-oss-signature=" + signature, nil
}

// dlStreamHTTPClient 用于下载/图标流式响应：不设总时长（大文件/慢速客户端可超过 30s），
// 仅在建连与等待响应头阶段设超时，避免把流式 body 中途掐断。
var dlStreamHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          32,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

func dlRelayOpen(app *App, key, method, rng, prefer string) (*dlRelay, error) {
	return dlRelayOpenCtx(context.Background(), app, key, method, rng, prefer)
}

func dlRelayOpenCtx(ctx context.Context, app *App, key, method, rng, prefer string) (*dlRelay, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	relay := dlRelayHttpBase(app)
	if prefer == "oss" {
		relay = nil
	}
	if relay != nil {
		path := "/" + dlEncodePath(key)
		req, err := http.NewRequestWithContext(ctx, method, relay.base+path, nil)
		if err == nil {
			req.Header.Set("X-Api-Key", relay.token)
			if rng != "" {
				req.Header.Set("Range", rng)
			}
			res, err := dlStreamHTTPClient.Do(req)
			if err == nil {
				if res.StatusCode < 300 || res.StatusCode == http.StatusRequestedRangeNotSatisfiable {
					return dlWrapUpstream(res, method), nil
				}
				_ = res.Body.Close()
			}
		}
	}
	rawURL, err := dlOssSignedUrl(app, method, key, nil)
	if err != nil {
		return &dlRelay{status: http.StatusServiceUnavailable, text: "下载服务未配置"}, nil
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, nil)
	if err != nil {
		return &dlRelay{status: http.StatusBadGateway, text: "存储暂不可用"}, nil
	}
	if rng != "" {
		req.Header.Set("Range", rng)
	}
	res, err := dlStreamHTTPClient.Do(req)
	if err != nil {
		return &dlRelay{status: http.StatusBadGateway, text: "存储暂不可用"}, nil
	}
	return dlWrapUpstream(res, method), nil
}

func dlRelayProbe(app *App, key string) bool {
	relay := dlRelayHttpBase(app)
	if relay == nil {
		return false
	}
	path := "/?list&max-keys=1"
	if key != "" {
		path = "/" + dlEncodePath(key)
	}
	req, err := http.NewRequest(http.MethodHead, relay.base+path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("X-Api-Key", relay.token)
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode < 500 && res.StatusCode != http.StatusUnauthorized && res.StatusCode != http.StatusForbidden
}

func dlRelayProbeStatus(app *App) any {
	relay := dlRelayHttpBase(app)
	if relay == nil {
		return nil
	}
	req, err := http.NewRequest(http.MethodGet, relay.base+"/?list&max-keys=1", nil)
	if err != nil {
		return 0
	}
	req.Header.Set("X-Api-Key", relay.token)
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return 0
	}
	defer res.Body.Close()
	return res.StatusCode
}

func dlRelayRespond(c *RequestContext, relay *dlRelay, method, fileName string) {
	headers := map[string]string{
		"Accept-Ranges":          "bytes",
		"Cache-Control":          "private, no-store",
		"X-Content-Type-Options": "nosniff",
	}
	if ct := relay.headers["content-type"]; ct != "" {
		headers["Content-Type"] = ct
	}
	if cr := relay.headers["content-range"]; cr != "" {
		headers["Content-Range"] = cr
	}
	if cl := relay.headers["content-length"]; cl != "" {
		headers["Content-Length"] = cl
	}
	if method != http.MethodHead && fileName != "" {
		headers["Content-Disposition"] = "attachment; filename*=UTF-8''" + dlJSUriComponent(fileName)
	}
	// relayRespond does not add CORS headers in the original implementation;
	// only json() responses and the icon/preview endpoints do.
	status := relay.status
	if status < 100 || status > 599 {
		status = http.StatusBadGateway
	}
	if method == http.MethodHead || !relay.hasStream {
		relay.close()
		for k, v := range headers {
			c.W.Header().Set(k, v)
		}
		c.W.WriteHeader(status)
		return
	}
	for k, v := range headers {
		c.W.Header().Set(k, v)
	}
	c.W.WriteHeader(status)
	if relay.body != nil {
		defer relay.body.Close()
		_, _ = io.Copy(c.W, relay.body)
	}
}

// ---- XML listing ---------------------------------------------------------

type dlListObject struct {
	Key          string  `json:"key"`
	Size         float64 `json:"size"`
	LastModified string  `json:"lastModified"`
}

var (
	dlXMLReplacer       = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", "\"", "&apos;", "'", "&amp;", "&")
	dlNumericEntityRe   = regexp.MustCompile(`&#(\d+);`)
	dlXMLKeyRe          = regexp.MustCompile(`(?s)<Key>(.*?)</Key>`)
	dlXMLSizeRe         = regexp.MustCompile(`(?s)<Size>(.*?)</Size>`)
	dlXMLLastModifiedRe = regexp.MustCompile(`(?s)<LastModified>(.*?)</LastModified>`)
	dlXMLIsTruncatedRe  = regexp.MustCompile(`(?s)<IsTruncated>(.*?)</IsTruncated>`)
	dlXMLNextTokenRe    = regexp.MustCompile(`(?s)<NextContinuationToken>(.*?)</NextContinuationToken>`)
)

func dlDecodeXML(s string) string {
	s = dlXMLReplacer.Replace(s)
	s = dlNumericEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := dlNumericEntityRe.FindStringSubmatch(m)
		n, _ := strconv.Atoi(sub[1])
		return string(rune(n))
	})
	// &amp; must be decoded last: re-apply after numeric handling.
	return strings.ReplaceAll(s, "&amp;", "&")
}

func dlParseListXML(xmlText string) (objects []dlListObject, nextToken string) {
	parts := strings.Split(xmlText, "<Contents>")
	for _, b := range parts[1:] {
		m := dlXMLKeyRe.FindStringSubmatch(b)
		if m == nil {
			continue
		}
		size := float64(0)
		if sm := dlXMLSizeRe.FindStringSubmatch(b); sm != nil {
			if f, err := strconv.ParseFloat(strings.TrimSpace(sm[1]), 64); err == nil {
				size = f
			}
		}
		lm := ""
		if lmm := dlXMLLastModifiedRe.FindStringSubmatch(b); lmm != nil {
			lm = lmm[1]
		}
		objects = append(objects, dlListObject{
			Key:          dlDecodeXML(m[1]),
			Size:         size,
			LastModified: lm,
		})
	}
	if m := dlXMLIsTruncatedRe.FindStringSubmatch(xmlText); m != nil && strings.TrimSpace(m[1]) == "true" {
		if nm := dlXMLNextTokenRe.FindStringSubmatch(xmlText); nm != nil {
			nextToken = dlDecodeXML(nm[1])
		}
	}
	return objects, nextToken
}

type dlRelayListResult struct {
	Objects   []dlListObject
	Truncated bool
}

func dlParseRelayList(text string) *dlRelayListResult {
	var data any
	if err := jsonUnmarshalUseNumber([]byte(text), &data); err != nil {
		objs, tok := dlParseListXML(text)
		if len(objs) == 0 {
			return nil
		}
		return &dlRelayListResult{Objects: objs, Truncated: tok != ""}
	}
	objects := []dlListObject{}
	var truncated bool
	switch x := data.(type) {
	case []any:
		for _, item := range x {
			if o, ok := dlRelayObject(item); ok {
				objects = append(objects, o)
			}
		}
	case map[string]any:
		truncated = x["isTruncated"] == true || x["truncated"] == true
		arr := x["objects"]
		if items, ok := arr.([]any); ok {
			for _, item := range items {
				if o, ok := dlRelayObject(item); ok {
					objects = append(objects, o)
				}
			}
		}
	}
	return &dlRelayListResult{Objects: objects, Truncated: truncated}
}

func dlRelayObject(v any) (dlListObject, bool) {
	if s, ok := v.(string); ok {
		return dlListObject{Key: s, Size: 0, LastModified: ""}, s != ""
	}
	m := dlMap(v)
	if m == nil {
		return dlListObject{}, false
	}
	key := dlStr(m["key"])
	if key == "" {
		key = dlStr(m["Key"])
	}
	if key == "" {
		return dlListObject{}, false
	}
	size := dlNum(m["size"])
	if dlStr(m["size"]) == "" {
		size = dlNum(m["Size"])
	}
	lm := dlStr(m["lastModified"])
	if lm == "" {
		lm = dlStr(m["LastModified"])
	}
	return dlListObject{Key: key, Size: size, LastModified: lm}, true
}

func dlRelayListDetailed(app *App, prefix string) *dlRelayListResult {
	relay := dlRelayHttpBase(app)
	if relay != nil {
		q := "?list"
		if prefix != "" {
			q += "&prefix=" + dlJSUriComponent(prefix)
		}
		req, err := http.NewRequest(http.MethodGet, relay.base+"/"+q, nil)
		if err == nil {
			req.Header.Set("X-Api-Key", relay.token)
			if res, err := app.HTTPClient.Do(req); err == nil {
				if res.StatusCode >= 200 && res.StatusCode < 300 {
					body, _ := io.ReadAll(res.Body)
					_ = res.Body.Close()
					if parsed := dlParseRelayList(string(body)); parsed != nil {
						return parsed
					}
				} else {
					_ = res.Body.Close()
				}
			}
		}
	}
	// OSS V2 paginated listing fallback.
	token := ""
	objects := []dlListObject{}
	for page := 0; page < 20; page++ {
		extra := map[string]string{
			"list-type": "2", "max-keys": "1000",
		}
		if prefix != "" {
			extra["prefix"] = prefix
		}
		if token != "" {
			extra["continuation-token"] = token
		}
		endpoint, err := dlOssSignedUrl(app, http.MethodGet, "", extra)
		if err != nil {
			return nil
		}
		res, err := app.HTTPClient.Get(endpoint)
		if err != nil {
			return nil
		}
		if res.StatusCode < 200 || res.StatusCode >= 300 {
			_ = res.Body.Close()
			return nil
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		obs, next := dlParseListXML(string(body))
		objects = append(objects, obs...)
		if next == "" {
			return &dlRelayListResult{Objects: objects, Truncated: false}
		}
		token = next
	}
	return &dlRelayListResult{Objects: objects, Truncated: true}
}

func dlRelayListObjects(app *App, prefix string) []dlListObject {
	out := dlRelayListDetailed(app, prefix)
	if out == nil {
		return nil
	}
	return out.Objects
}

func dlRelayList(app *App, prefix string) []string {
	objs := dlRelayListObjects(app, prefix)
	if objs == nil {
		return nil
	}
	keys := make([]string, 0, len(objs))
	for _, o := range objs {
		keys = append(keys, o.Key)
	}
	return keys
}

func jsonUnmarshalUseNumber(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

// ---- mode / direct URL ---------------------------------------------------

func dlGbToBytes(value any) float64 {
	n, ok := dlFinite(value)
	if !ok || n <= 0 {
		return 0
	}
	return math.Round(n * 1024 * 1024 * 1024)
}

func dlBuildDirectUrl(app *App, key, fileName string, ttl int) string {
	if app.Cfg.Get("OSS_BUCKET", "") == "" || app.Cfg.Get("OSS_ACCESS_KEY_ID", "") == "" ||
		app.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") == "" {
		return ""
	}
	if ttl == 0 {
		ttl = dlDefaultTtl
	}
	u, err := dlPresignGet(app, key, ttl, fileName)
	if err != nil {
		return ""
	}
	return u
}

// ---- ticket signature ----------------------------------------------------

func dlTicketSig(app *App, exp int64, fpHash, key, mode string) string {
	secret := []byte(app.Cfg.Get("DL_SIGN_SECRET", ""))
	payload := strconv.FormatInt(exp, 10) + "|" + fpHash + "|" + key
	if mode != "" {
		payload += "|" + mode
	}
	return dlHex(dlHMACSHA256(secret, []byte(payload)))[:32]
}

// ---- daily quota gate (internal DL_GATE emulation) ----------------------

func dlGateQuota(app *App, name string, limit float64) map[string]any {
	day := dlGateDay()
	key := "gate:q:" + name
	if len(key) > 80 {
		key = key[:80]
	}
	unlock := lockKVKey(key)
	defer unlock()
	rec := dlMap(dlKvJson(app, key))
	if rec == nil || !dlAlive(rec) || dlStr(rec["day"]) != day {
		rec = map[string]any{"day": day, "n": float64(0)}
	}
	used := dlNum(rec["n"])
	if limit <= 0 {
		return map[string]any{"allowed": true, "day": day, "used": used, "limit": float64(0), "unlimited": true}
	}
	if used >= limit {
		return map[string]any{"allowed": false, "day": day, "used": used, "limit": limit}
	}
	rec["n"] = used + 1
	_ = dlKvSave(app, key, rec)
	return map[string]any{"allowed": true, "day": day, "used": used + 1, "limit": limit}
}

// ---- license ban ---------------------------------------------------------

func dlLicBanInfo(app *App, device string) map[string]any {
	if device == "" {
		return nil
	}
	rec := dlMap(dlKvJson(app, "lic:ban:"+device))
	if rec == nil {
		return nil
	}
	until := dlNum(rec["until"])
	if until > 0 && until <= float64(time.Now().UnixMilli()) {
		return nil
	}
	return rec
}

func dlLicBanMessage(ban map[string]any) string {
	until := int64(dlNum(ban["until"]))
	reason := strings.TrimSpace(dlStr(ban["reason"]))
	tail := "永久停用"
	if until > 0 {
		tail = "解封时间 " + time.UnixMilli(until).Format("2006-01-02 15:04:05")
	}
	msg := "该设备已被停用"
	if reason != "" {
		msg += "（" + reason + "）"
	}
	return msg + "，" + tail + "。如有疑问请联系开发者。"
}

func dlFiniteString(s string) (float64, bool) {
	if s == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f, err == nil && !math.IsNaN(f) && !math.IsInf(f, 0)
}

// ---- handleDlTicket ------------------------------------------------------

func (a *App) handleDlTicket(c *RequestContext) {
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	relayReady := strings.TrimSpace(a.Cfg.Get("RELAY_HOST", "")) != "" && a.Cfg.Get("RELAY_TOKEN", "") != ""
	ossReady := a.Cfg.Get("OSS_BUCKET", "") != "" && a.Cfg.Get("OSS_ACCESS_KEY_ID", "") != "" &&
		a.Cfg.Get("OSS_ACCESS_KEY_SECRET", "") != ""
	if !relayReady && !ossReady {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("下载服务未配置"))
		return
	}
	if strings.TrimSpace(a.Cfg.Get("DL_SIGN_SECRET", "")) == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("下载服务未配置（签名密钥缺失）"))
		return
	}
	key := strings.TrimSpace(dlStr(d["key"]))
	// 兼容直接粘贴数据文件里的 oss://<key> 地址
	if strings.HasPrefix(key, "oss://") {
		key = strings.TrimLeft(strings.TrimPrefix(key, "oss://"), "/")
	}
	if !dlKeyOk(key) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("下载地址无效"))
		return
	}
	device := c.Device
	if !dlDeviceOk(device) {
		device = ""
	}
	ua := dlHeader(c.R, "User-Agent")
	if len(ua) > 128 {
		ua = ua[:128]
	}
	fp := device
	if fp == "" {
		fp = "ip:" + dlIPOf(c) + "|ua:" + ua
	}
	fpHash := dlSHA256Hex(fp)[:16]

	if device != "" {
		if ban := dlLicBanInfo(a, device); ban != nil {
			a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
				"error": dlLicBanMessage(ban), "code": "csh_device_banned",
			})
			return
		}
	}

	reg := dlRegistryOp(a, map[string]any{"op": "file-get", "key": key})
	if strings.HasPrefix(key, "upload/") {
		// F9：未发布对象不得经公开票据接口下载。
		// upload/ 前缀要求登记可用且已认领（归属已确认）；登记不可用时对该前缀 fail-closed。
		if reg == nil || !dlBool(reg["ok"]) {
			a.jsonResponse(c, http.StatusServiceUnavailable, errBody("下载登记服务暂不可用，请稍后重试"))
			return
		}
		f := dlMap(reg["file"])
		if f == nil || dlNum(f["deleted"]) != 0 {
			a.jsonResponse(c, http.StatusNotFound, errBody("下载地址无效"))
			return
		}
		if dlNum(f["claimed"]) == 0 {
			a.jsonResponse(c, http.StatusForbidden, errBody("文件尚未发布（仍在审核流程中）"))
			return
		}
	} else if reg != nil && dlBool(reg["ok"]) {
		if f := dlMap(reg["file"]); f != nil && dlNum(f["deleted"]) != 0 {
			a.jsonResponse(c, http.StatusNotFound, errBody("文件已被清理"))
			return
		}
	}

	s := dlSettingsOf(a)
	ttlRaw := dlNum(s["dlTicketMinutes"]) * 60
	ticketTTL := int64(math.Round(ttlRaw))
	if ticketTTL == 0 {
		ticketTTL = dlDefaultTtl
	}
	if ticketTTL < 60 {
		ticketTTL = 60
	}
	if ticketTTL > 86400 {
		ticketTTL = 86400
	}

	var gateInfo map[string]any
	if a.Cfg.Get("DL_GATE", "") != "" {
		dayLimit := dlDailyLimit(a, s)
		gateInfo = dlGateQuota(a, fpHash, dayLimit)
		if !dlBool(gateInfo["allowed"]) {
			a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
				"error":     "今天的下载额度已用完（每台设备每天 " + dlFmtNum(dlNum(gateInfo["limit"])) + " 次），明天再来吧",
				"used":      gateInfo["used"],
				"limit":     gateInfo["limit"],
				"remaining": 0,
			})
			return
		}
		if device != "" {
			ipCap := dlIpDailyCapOf(s, dayLimit)
			if ipCap > 0 {
				ipHash := dlSHA256Hex("ip:" + dlIPOf(c))[:16]
				ipGate := dlGateQuota(a, "ip:"+ipHash, ipCap)
				if !dlBool(ipGate["allowed"]) {
					a.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
						"error":     "这个网络的今日下载次数已达上限（" + dlFmtNum(dlNum(ipGate["limit"])) + " 次），明天再来吧。",
						"used":      ipGate["used"],
						"limit":     ipGate["limit"],
						"remaining": 0,
						"scope":     "ip",
					})
					return
				}
			}
		}
	}

	var rec map[string]any
	if reg != nil {
		rec = dlMap(reg["file"])
	}
	size := float64(0)
	if rec != nil {
		if n, ok := dlFinite(rec["size"]); ok {
			size = n
		}
	}
	prefer := strings.ToLower(strings.TrimSpace(dlStr(d["prefer"])))
	want := prefer
	if want != "relay" && want != "backend" && want != "direct" {
		want = dlModeWanted(a)
	}
	stats := dlRegistryOp(a, map[string]any{"op": "stats"})
	if stats == nil {
		stats = map[string]any{}
	}
	relayUsed := dlNum(stats["relay"])
	relayCap := dlGbToBytes(a.Cfg.Get("DL_RELAY_MONTHLY_GB", ""))
	relayFull := relayCap > 0 && relayUsed >= relayCap

	exp := time.Now().Unix() + ticketTTL
	origin := requestOrigin(c)
	backendReady := relayReady || ossReady
	var directPath string
	if rec != nil {
		directPath = dlBuildDirectUrl(a, key, dlFileName(key, ""), dlDirectTtlFor(size))
	}

	mode := want
	if want == "auto" {
		if relayReady && !relayFull {
			mode = "relay"
		} else if ossReady {
			mode = "backend"
		} else {
			mode = "direct"
		}
	}
	if mode == "relay" && !relayReady {
		if ossReady {
			mode = "backend"
		} else {
			mode = "direct"
		}
	}
	if mode == "backend" && !ossReady {
		if relayReady {
			mode = "relay"
		} else {
			mode = "direct"
		}
	}
	if mode == "direct" && directPath == "" {
		if relayReady {
			mode = "relay"
		} else if ossReady {
			mode = "backend"
		} else {
			mode = "direct"
		}
	}
	if !backendReady && directPath == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("下载服务暂时不可用"))
		return
	}
	if want == "auto" && mode == "relay" && backendReady && !dlRelayProbe(a, key) {
		if ossReady {
			mode = "backend"
		} else {
			mode = "direct"
		}
	}

	sigMode := mode
	if mode == "direct" {
		sigMode = ""
	}
	sig := dlTicketSig(a, exp, fpHash, key, sigMode)
	respURL := directPath
	if mode != "direct" {
		respURL = origin + "/api/dl?k=" + dlJSUriComponent(key) +
			"&e=" + strconv.FormatInt(exp, 10) +
			"&h=" + fpHash +
			"&s=" + sig +
			"&f=" + dlJSUriComponent(fp) +
			"&m=" + mode
	}

	expiresIn := int64(ticketTTL)
	if mode == "direct" {
		expiresIn = int64(dlDirectTtlFor(size))
	}
	out := map[string]any{
		"success":   true,
		"mode":      mode,
		"url":       respURL,
		"key":       key,
		"expiresIn": expiresIn,
	}
	if size > 0 {
		out["size"] = size
	}
	if gateInfo != nil && dlNum(gateInfo["limit"]) > 0 {
		out["dailyLimit"] = gateInfo["limit"]
		remaining := math.Max(0, dlNum(gateInfo["limit"])-dlNum(gateInfo["used"]))
		out["remaining"] = remaining
		go func() { _ = dlRegistryOp(a, map[string]any{"op": "bytes-add", "mode": mode, "bytes": size}) }()
	} else if size > 0 {
		go func() { _ = dlRegistryOp(a, map[string]any{"op": "bytes-add", "mode": mode, "bytes": size}) }()
	}
	a.jsonResponse(c, http.StatusOK, out)
}

func requestOrigin(c *RequestContext) string {
	scheme := "http"
	if c.R.TLS != nil {
		scheme = "https"
	}
	if xf := dlHeader(c.R, "X-Forwarded-Proto"); xf != "" {
		scheme = strings.ToLower(xf)
	}
	host := c.R.Host
	if host == "" && c.URL != nil {
		host = c.URL.Host
	}
	return scheme + "://" + host
}

// ---- handleDl ------------------------------------------------------------

func (a *App) handleDl(c *RequestContext) {
	q := c.URL.Query()
	key := q.Get("k")
	exp, _ := strconv.ParseFloat(q.Get("e"), 64)
	fpHash := q.Get("h")
	sig := q.Get("s")
	fp := q.Get("f")
	mode := q.Get("m")

	if !dlKeyOk(key) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("下载地址无效"))
		return
	}
	if strings.TrimSpace(a.Cfg.Get("DL_SIGN_SECRET", "")) == "" {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("下载服务未配置（签名密钥缺失）"))
		return
	}
	if math.IsNaN(exp) || math.IsInf(exp, 0) || exp*1000 < float64(time.Now().UnixMilli()) {
		a.jsonResponse(c, http.StatusGone, errBody("下载链接已过期，请回站点重新点击下载"))
		return
	}
	expInt := int64(math.Floor(exp))
	wantSig := dlTicketSig(a, expInt, fpHash, key, mode)
	if !dlCTEqual(sig, wantSig) {
		a.jsonResponse(c, http.StatusForbidden, errBody("下载地址无效"))
		return
	}
	if fp == "" || !dlCTEqual(dlSHA256Hex(fp)[:16], fpHash) {
		a.jsonResponse(c, http.StatusForbidden, errBody("设备校验失败，请回站点重新点击下载"))
		return
	}
	method := http.MethodGet
	if c.Method == http.MethodHead {
		method = http.MethodHead
	}
	prefer := "relay"
	if mode == "backend" {
		prefer = "oss"
	}
	relay, err := dlRelayOpenCtx(c.R.Context(), a, key, method, dlHeader(c.R, "Range"), prefer)
	if err != nil || relay == nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("下载服务暂时不可用"))
		return
	}
	if !relay.hasStream {
		msg := relay.text
		if msg == "" {
			msg = "下载失败"
		}
		status := relay.status
		if status == 0 {
			status = http.StatusBadGateway
		}
		a.jsonResponse(c, status, errBody(msg))
		return
	}
	dlRelayRespond(c, relay, method, dlFileName(key, q.Get("n")))
}

// indexOfCrlfCrlf scans for the first \r\n\r\n and returns its index or -1.
func indexOfCrlfCrlf(buf []byte) int {
	for i := 3; i < len(buf); i++ {
		if buf[i-3] == 13 && buf[i-2] == 10 && buf[i-1] == 13 && buf[i] == 10 {
			return i - 3
		}
	}
	return -1
}
