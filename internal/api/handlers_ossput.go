package api

// PUT /api/oss-put — 上传中继处理器。
// Go 版 csh-api 迁移时遗漏，本文件从 Node worker（canon server.mjs 的
// handleOssRelay）等价移植：icon/preview 校验图片头后由服务端经 POST-policy
// 写入 OSS（内网 endpoint），upload/ 键流式转发到 oss-relay(127.0.0.1:8091)。

import (
	"bytes"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 共享客户端：避免每次请求新建 Transport 泄漏连接。
// 中继 PUT 的总时长不设上限（大文件），但建连/响应头必须有超时防止挂死。
var ossRelayHTTPClient = &http.Client{
	Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:          16,
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
		ResponseHeaderTimeout: 90 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	},
}

var ossPostHTTPClient = &http.Client{Timeout: 120 * time.Second}

var ossRelayKeyRE = regexp.MustCompile(`(?i)^(icon|preview|upload)/(\d{4})/(\d{2})/([a-z0-9]+)-([a-z0-9]+)-([^/]{1,120})$`)

func (a *App) ossPutLimit(prefix string) int64 {
	if prefix == "icon" {
		return 1024 * 1024
	}
	if prefix == "preview" {
		return 5 * 1024 * 1024
	}
	max := int64(25 * 1024 * 1024 * 1024 / 10) // 2.5GB，与 Node 版 OSS_UPLOAD_MAX_BYTES 一致
	if v := int64(a.Cfg.Int("OSS_MAX_BYTES", 0)); v > 0 && v < max {
		max = v
	}
	return max
}

func (a *App) ossPutRegistryRecord(key, prefix string) (map[string]any, bool) {
	rec := dlRegistryGet(a, key)
	if rec == nil || dlNum(rec["deleted"]) != 0 {
		return nil, false
	}
	origin := dlStr(rec["origin"])
	if prefix == "upload" {
		if origin != "file" && origin != "upload" {
			return nil, false
		}
	} else if origin != prefix {
		return nil, false
	}
	return rec, true
}

func (a *App) handleOssPut(c *RequestContext) {
	env := a.Cfg
	if env.Get("OSS_BUCKET", "") == "" || env.Get("OSS_ACCESS_KEY_ID", "") == "" || env.Get("OSS_ACCESS_KEY_SECRET", "") == "" {
		a.jsonResponse(c, 503, errBody("上传服务未配置"))
		return
	}
	key := c.URL.Query().Get("key")
	m := ossRelayKeyRE.FindStringSubmatch(key)
	if m == nil || strings.Contains(key, "..") {
		a.jsonResponse(c, 400, errBody("key 不合法"))
		return
	}
	ts, err := strconv.ParseInt(strings.ToLower(m[4]), 36, 64)
	if err != nil {
		a.jsonResponse(c, 400, errBody("key 不合法"))
		return
	}
	nowMs := time.Now().UnixMilli()
	if nowMs-ts > 30*60*1000 || ts-nowMs > 5*60*1000 {
		a.jsonResponse(c, 410, errBody("上传 key 已过期，请重新选择文件"))
		return
	}
	prefix := strings.ToLower(m[1])
	rec, ok := a.ossPutRegistryRecord(key, prefix)
	if !ok {
		a.jsonResponse(c, http.StatusForbidden, errBody("上传 key 未签发或已失效"))
		return
	}
	max := a.ossPutLimit(prefix)
	if rs := dlNum(rec["size"]); rs > 0 && int64(rs) < max {
		max = int64(rs)
	}

	ctype := strings.ToLower(strings.TrimSpace(strings.Split(c.R.Header.Get("Content-Type"), ";")[0]))
	if !contentTypeRE.MatchString(ctype) {
		ctype = "application/octet-stream"
	}
	if prefix != "upload" && !strings.HasPrefix(ctype, "image/") {
		a.jsonResponse(c, 415, errBody("只支持图片"))
		return
	}

	if prefix == "upload" {
		a.ossPutRelayUpload(c, key, ctype, max)
		return
	}

	// 声明长度已超限时直接 413，不再读取 body
	if c.R.ContentLength > max {
		a.jsonResponse(c, 413, errBody("文件太大"))
		return
	}
	body, err := io.ReadAll(io.LimitReader(c.R.Body, max+1))
	if err != nil {
		a.jsonResponse(c, 400, errBody("读取上传内容失败"))
		return
	}
	if len(body) == 0 {
		a.jsonResponse(c, 400, errBody("没有收到文件"))
		return
	}
	if int64(len(body)) > max {
		a.jsonResponse(c, 413, errBody("文件太大"))
		return
	}
	sniff := sniffImage(body)
	if !(sniff == ctype || (sniff == "image/jpeg" && ctype == "image/jpg")) {
		a.jsonResponse(c, 415, errBody("图片内容与类型不符"))
		return
	}
	ctype = sniff

	now := time.Now()
	postURL, fields := ossPresignPost(env, key, ctype, int64(len(body)), 600, now)
	if postURL == "" {
		a.jsonResponse(c, 503, errBody("上传签名失败"))
		return
	}
	if err := ossPutViaPostPolicy(postURL, fields, key, body, ctype); err != nil {
		a.jsonResponse(c, 502, errBody("OSS 上传失败（HTTP "+err.Error()+"）。"))
		return
	}
	a.jsonResponse(c, 200, map[string]any{"success": true, "key": key, "size": len(body)})
}

func ossPutViaPostPolicy(postURL string, fields map[string]any, key string, body []byte, ctype string) error {
	buf := &bytes.Buffer{}
	mw := multipart.NewWriter(buf)
	for k, v := range fields {
		_ = mw.WriteField(k, fmt.Sprintf("%v", v))
	}
	fileName := key
	if i := strings.LastIndex(fileName, "/"); i >= 0 {
		fileName = fileName[i+1:]
	}
	if len(fileName) > 80 {
		fileName = fileName[len(fileName)-80:]
	}
	// policy 里是 ["eq","$Content-Type",ctype]，文件分节的 Content-Type 必须精确一致
	// （multipart.CreateFormFile 会写死 application/octet-stream，导致 OSS 403）
	fileName = strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r == '\r' || r == '\n' {
			return '_'
		}
		return r
	}, fileName)
	part, err := mw.CreatePart(map[string][]string{
		"Content-Disposition": {`form-data; name="file"; filename="` + fileName + `"`},
		"Content-Type":        {ctype},
	})
	if err != nil {
		return fmt.Errorf("700")
	}
	if _, err := part.Write(body); err != nil {
		return fmt.Errorf("700")
	}
	if err := mw.Close(); err != nil {
		return fmt.Errorf("700")
	}
	req, err := http.NewRequest(http.MethodPost, postURL, bytes.NewReader(buf.Bytes()))
	if err != nil {
		return fmt.Errorf("700")
	}
	req.ContentLength = int64(buf.Len())
	req.Header.Set("Content-Type", mw.FormDataContentType())
	resp, err := ossPostHTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("700")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("%d", resp.StatusCode)
	}
	return nil
}

func (a *App) ossPutRelayUpload(c *RequestContext, key, ctype string, max int64) {
	declared := c.R.ContentLength
	if declared <= 0 {
		a.jsonResponse(c, 411, errBody("缺少文件大小"))
		return
	}
	if declared > max {
		a.jsonResponse(c, 413, errBody("文件太大"))
		return
	}
	relayURL := strings.TrimRight(a.Cfg.Get("OSS_RELAY_URL", "http://127.0.0.1:8091"), "/")
	relayKey := a.Cfg.Get("OSS_RELAY_API_KEY", "")
	if relayKey == "" {
		a.jsonResponse(c, 503, errBody("上传中继未配置"))
		return
	}
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = jsEncodeURIComponent(p)
	}
	target := relayURL + "/" + strings.Join(parts, "/")

	var src io.Reader
	if c.bodySet {
		src = bytes.NewReader(c.Body)
	} else {
		src = c.R.Body
	}
	req, err := http.NewRequestWithContext(c.R.Context(), http.MethodPut, target, src)
	if err != nil {
		a.jsonResponse(c, 400, errBody("key 不合法"))
		return
	}
	req.ContentLength = declared
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("x-api-key", relayKey)

	resp, err := ossRelayHTTPClient.Do(req)
	if err != nil {
		a.jsonResponse(c, 502, errBody("上传中继不可用"))
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	w := c.W
	for k, v := range a.corsHeaders(c.R) {
		w.Header().Set(k, v)
	}
	ct := resp.Header.Get("Content-Type")
	if ct == "" {
		ct = "application/json; charset=utf-8"
	}
	w.Header().Set("content-type", ct)
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}
