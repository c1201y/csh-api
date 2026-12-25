package api

// Icon and preview handlers: GET|HEAD /api/icon, GET|HEAD /api/preview.
// Behavioral source: spec-download.md §5 (L4569-4831 of the JS Worker).

import (
	"bytes"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

var dlRangeRe = regexp.MustCompile(`^bytes=(?:\d*-\d*)$`)
var dlContentRangeRe = regexp.MustCompile(`^bytes \d+-\d+/(\d+)$`)

// dlSniffImage is a local port of sniffImage; named with a dl prefix so it
// cannot collide with impl-core's sniffImage in oss_signing.go.
func dlSniffImage(b []byte) string {
	at := func(i int, arr []byte) bool {
		if i+len(arr) > len(b) {
			return false
		}
		for k, v := range arr {
			if b[i+k] != v {
				return false
			}
		}
		return true
	}
	switch {
	case at(0, []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}):
		return "image/png"
	case at(0, []byte{0xff, 0xd8, 0xff}):
		return "image/jpeg"
	case at(0, []byte{0x47, 0x49, 0x46, 0x38}):
		return "image/gif"
	case at(0, []byte{0x42, 0x4d}):
		return "image/bmp"
	case at(0, []byte{0x52, 0x49, 0x46, 0x46}) && at(8, []byte{0x57, 0x45, 0x42, 0x50}):
		return "image/webp"
	case at(0, []byte{0x00, 0x00, 0x01, 0x00}):
		return "image/x-icon"
	}
	return ""
}

// ---- handleIcon ----------------------------------------------------------

func (a *App) handleIcon(c *RequestContext) {
	key := c.URL.Query().Get("k")
	if !dlIconKeyOk(key) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("图标地址无效"))
		return
	}
	method := http.MethodGet
	if c.Method == http.MethodHead {
		method = http.MethodHead
	}
	relay, err := dlRelayOpenCtx(c.R.Context(), a, key, method, dlHeader(c.R, "Range"), "relay")
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("图标服务暂时不可用"))
		return
	}
	if relay == nil || !relay.hasStream {
		msg := "图标不存在"
		status := http.StatusBadGateway
		if relay != nil {
			if relay.text != "" {
				msg = relay.text
			}
			if relay.status != 0 {
				status = relay.status
			}
		}
		a.jsonResponse(c, status, errBody(msg))
		return
	}
	size, haveSize := dlFiniteString(relay.headers["content-length"])
	if !haveSize {
		size, _ = dlFiniteString(relay.headers["Content-Length"])
	}
	if size > dlIconMaxBytes {
		relay.close()
		a.jsonResponse(c, http.StatusRequestEntityTooLarge, errBody("图标文件过大"))
		return
	}

	headers := map[string]string{
		"Cache-Control":             "public, max-age=604800, immutable",
		"Access-Control-Allow-Origin": "*",
		"X-Content-Type-Options":    "nosniff",
		"Content-Security-Policy":   "default-src 'none'; sandbox",
		"Content-Type":              "application/octet-stream",
	}
	if ct := relay.headers["content-type"]; ct != "" {
		// relayRespond sets upstream Content-Type first; handleIcon overrides it.
		_ = ct
	}
	if cr := relay.headers["content-range"]; cr != "" {
		headers["Content-Range"] = cr
	}
	if cl := relay.headers["content-length"]; cl != "" {
		headers["Content-Length"] = cl
	}
	for k, v := range a.corsHeaders(c.R) {
		if k == "Access-Control-Allow-Origin" {
			continue
		}
		headers[k] = v
	}

	if method == http.MethodHead {
		relay.close()
		for k, v := range headers {
			c.W.Header().Set(k, v)
		}
		c.W.WriteHeader(relay.status)
		return
	}

	// 未声明 Content-Length（或声明值不可信）时也限制读取上限，避免把超大对象读进内存
	var body []byte
	if relay.body != nil {
		body, err = io.ReadAll(io.LimitReader(relay.body, int64(dlIconMaxBytes)+1))
		_ = relay.body.Close()
	}
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("图标服务暂时不可用"))
		return
	}
	if float64(len(body)) > dlIconMaxBytes {
		a.jsonResponse(c, http.StatusRequestEntityTooLarge, errBody("图标文件过大"))
		return
	}
	sniffed := dlSniffImage(body)
	if sniffed == "" {
		a.jsonResponse(c, http.StatusUnsupportedMediaType,
			errBody("不是受支持的图片格式（只收 PNG / JPEG / GIF / WebP / BMP / ICO）"))
		return
	}
	headers["Content-Type"] = sniffed
	headers["X-Icon-Cache"] = "MISS"
	for k, v := range headers {
		c.W.Header().Set(k, v)
	}
	c.W.WriteHeader(relay.status)
	_, _ = c.W.Write(body)
}

// ---- preview helpers -----------------------------------------------------

type dlPreviewInitial struct {
	prefix     []byte
	rest       []byte
	body       io.Reader
	emitPrefix bool
	closer     func()
}

func dlReadPreviewPrefix(relay *dlRelay) (*dlPreviewInitial, bool) {
	if relay == nil || !relay.hasStream {
		return nil, false
	}
	var reader io.Reader
	if relay.body != nil {
		reader = relay.body
	} else {
		return nil, false
	}
	prefix := make([]byte, 12)
	offset := 0
	buf := make([]byte, 4096)
	var rest bytes.Buffer
	for offset < 12 {
		n, err := reader.Read(buf)
		if n > 0 {
			needed := 12 - offset
			take := n
			if take > needed {
				take = needed
			}
			copy(prefix[offset:], buf[:take])
			offset += take
			if take < n {
				rest.Write(buf[take:n])
				break
			}
		}
		if err != nil {
			return nil, false
		}
	}
	return &dlPreviewInitial{
		prefix: prefix, rest: rest.Bytes(), body: reader, emitPrefix: true,
		closer: relay.close,
	}, true
}

func dlPreviewHeaders(relay *dlRelay, contentType, method string) map[string]string {
	h := map[string]string{
		"Content-Type":               contentType,
		"Accept-Ranges":              "bytes",
		"Cache-Control":              "public, max-age=31536000, immutable",
		"Access-Control-Allow-Origin": "*",
		"X-Content-Type-Options":     "nosniff",
		"Content-Security-Policy":    "default-src 'none'; sandbox",
	}
	if length, ok := dlFiniteString(relay.headers["content-length"]); ok && length >= 0 {
		h["Content-Length"] = strconv.FormatFloat(length, 'f', -1, 64)
	}
	if cr := relay.headers["content-range"]; cr != "" && method != http.MethodHead {
		h["Content-Range"] = cr
	}
	return h
}

var dlPreviewReadTypes = map[string]bool{
	"image/png": true, "image/jpeg": true, "image/webp": true,
	"image/gif": true, "image/bmp": true,
}

// ---- handlePreview -------------------------------------------------------

func (a *App) handlePreview(c *RequestContext) {
	q := c.URL.Query()
	key := q.Get("k")
	if len(q) != 1 || !dlPreviewKeyOk(key) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("预览图地址无效"))
		return
	}
	method := http.MethodGet
	if c.Method == http.MethodHead {
		method = http.MethodHead
	}
	rangeHeader := dlHeader(c.R, "Range")
	if rangeHeader != "" && !dlRangeRe.MatchString(strings.TrimSpace(rangeHeader)) {
		c.W.Header().Set("Accept-Ranges", "bytes")
		c.W.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}

	relay, err := dlRelayOpenCtx(c.R.Context(), a, key, method, rangeHeader, "relay")
	if err != nil {
		a.jsonResponse(c, http.StatusBadGateway, errBody("预览图服务暂时不可用"))
		return
	}
	if relay == nil || !relay.hasStream {
		if relay != nil && relay.status == http.StatusRequestedRangeNotSatisfiable {
			c.W.Header().Set("Accept-Ranges", "bytes")
			c.W.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			return
		}
		status := http.StatusBadGateway
		if relay != nil && relay.status == http.StatusNotFound {
			status = http.StatusNotFound
		}
		a.jsonResponse(c, status, errBody("预览图不存在或暂不可用"))
		return
	}
	if relay.status != http.StatusOK && relay.status != http.StatusPartialContent {
		relay.close()
		status := http.StatusBadGateway
		if relay.status == http.StatusNotFound {
			status = http.StatusNotFound
		}
		a.jsonResponse(c, status, errBody("预览图不存在或暂不可用"))
		return
	}

	declared, haveDeclared := dlFiniteString(relay.headers["content-length"])
	if (haveDeclared && declared > dlPreviewMax) ||
		(method == http.MethodHead && (!haveDeclared || declared <= 0)) {
		relay.close()
		status := http.StatusRequestEntityTooLarge
		if method == http.MethodHead {
			status = http.StatusBadGateway
		}
		a.jsonResponse(c, status, errBody("预览图文件过大或长度无效"))
		return
	}
	if m := dlContentRangeRe.FindStringSubmatch(relay.headers["content-range"]); m != nil {
		total, _ := strconv.ParseFloat(m[1], 64)
		if total > dlPreviewMax {
			relay.close()
			a.jsonResponse(c, http.StatusRequestEntityTooLarge, errBody("预览图文件过大"))
			return
		}
	}

	var initial *dlPreviewInitial
	if method == http.MethodGet && relay.status == http.StatusOK {
		initial, _ = dlReadPreviewPrefix(relay)
	} else {
		prefixRelay, perr := dlRelayOpenCtx(c.R.Context(), a, key, http.MethodGet, "bytes=0-11", "relay")
		if perr == nil && prefixRelay != nil && prefixRelay.hasStream &&
			(prefixRelay.status == http.StatusOK || prefixRelay.status == http.StatusPartialContent) {
			if probed, ok := dlReadPreviewPrefix(prefixRelay); ok {
				if dlPreviewReadTypes[dlSniffImage(probed.prefix)] {
					initial = &dlPreviewInitial{
						prefix: probed.prefix, rest: []byte{},
						body: relayBody(relay), emitPrefix: false, closer: relay.close,
					}
				}
			}
			prefixRelay.close()
		}
	}
	if initial == nil {
		relay.close()
		a.jsonResponse(c, http.StatusBadRequest, errBody("预览图校验失败"))
		return
	}
	typeName := dlSniffImage(initial.prefix)
	if !dlPreviewReadTypes[typeName] {
		initial.closer()
		a.jsonResponse(c, http.StatusUnsupportedMediaType,
			errBody("不是受支持的预览图格式（只收 PNG / JPEG / WebP / GIF / BMP）"))
		return
	}
	if float64(len(initial.prefix)+len(initial.rest)) > dlPreviewMax {
		initial.closer()
		a.jsonResponse(c, http.StatusRequestEntityTooLarge, errBody("预览图文件过大"))
		return
	}
	headers := dlPreviewHeaders(relay, typeName, method)
	for k, v := range a.corsHeaders(c.R) {
		if k == "Access-Control-Allow-Origin" {
			continue
		}
		headers[k] = v
	}
	if method == http.MethodHead {
		initial.closer()
		for k, v := range headers {
			c.W.Header().Set(k, v)
		}
		c.W.WriteHeader(relay.status)
		return
	}

	// GET: stream prefix+rest+remaining with a 5 MiB cap.
	var out bytes.Buffer
	if initial.emitPrefix {
		out.Write(initial.prefix)
	}
	out.Write(initial.rest)
	total := int64(out.Len())
	buf := make([]byte, 32*1024)
	exceeded := false
	for {
		n, readErr := initial.body.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > int64(dlPreviewMax) {
				exceeded = true
				break
			}
			out.Write(buf[:n])
		}
		if readErr != nil {
			break
		}
	}
	initial.closer()
	if exceeded {
		a.jsonResponse(c, http.StatusRequestEntityTooLarge, errBody("预览图文件过大"))
		return
	}
	for k, v := range headers {
		c.W.Header().Set(k, v)
	}
	c.W.WriteHeader(relay.status)
	_, _ = c.W.Write(out.Bytes())
}

func relayBody(relay *dlRelay) io.Reader {
	if relay.body != nil {
		return relay.body
	}
	return bytes.NewReader(nil)
}
