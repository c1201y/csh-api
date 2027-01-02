package api

import (
	"net/http"
	"net/url"
	"sync"

	"classsoftwarehub-backend/internal/config"
	"classsoftwarehub-backend/internal/httpkit"
	"classsoftwarehub-backend/internal/store"
)

// App holds all shared state for the API service.
type App struct {
	Cfg        *config.Config
	KV         store.KVStore
	HTTPClient *http.Client
	startedAt  int64

	mu        sync.RWMutex
	statusProbe *statusProbeCache

	softwareMu    sync.Mutex
	softwareCache *softwareCatalogCache
}

// statusProbeCache caches the expensive /api/status probes.
type statusProbeCache struct {
	at   int64
	data map[string]any
}

// RequestContext is passed to every handler.
type RequestContext struct {
	W       http.ResponseWriter
	R       *http.Request
	URL     *url.URL
	App     *App
	IP      string
	Device  string
	Method  string
	Path    string
	Body    []byte
	bodySet bool
	// bodyTooLarge：分块（无 Content-Length）且超过 16MiB 上限时置位。
	bodyTooLarge bool
}

// LargeBodyGate：>1MiB 请求体（oss-put 流式通道除外）的并发上限。
// 极端并发下 16MiB×N 的读缓冲会把内存放大到 GiB 级，这里整体限流到 8。
var LargeBodyGate = make(chan struct{}, 8)

// BodyBytes lazily reads and caches the request body.
func (c *RequestContext) BodyBytes() []byte {
	if c.bodySet {
		return c.Body
	}
	c.bodySet = true
	buf := make([]byte, 0)
	if c.R.Body != nil {
		const max = 16 << 20
		b := make([]byte, 4096)
		for {
			n, err := c.R.Body.Read(b)
			if n > 0 {
				buf = append(buf, b[:n]...)
				if len(buf) > max {
					c.bodyTooLarge = true
					break
				}
			}
			if err != nil {
				break
			}
		}
	}
	c.Body = buf
	return buf
}

// parseJSONBody 与 dlParseJSON 同形：分块请求体超限时回哨兵错误（入口统一 413 语义）。
func (c *RequestContext) parseJSONBody() (any, error) {
	if c.bodyTooLarge {
		return nil, errBodyTooLarge
	}
	return dlParseJSON(c.BodyBytes())
}

// NewRequestContext builds a context, resolving the client IP and overriding
// the proxy headers exactly like the original Node adapter.
func NewRequestContext(w http.ResponseWriter, r *http.Request, app *App) *RequestContext {
	ip := httpkit.ClientIP(r)
	httpkit.OverrideProxyHeaders(r, ip)
	return &RequestContext{
		W: w, R: r, URL: r.URL, App: app, IP: ip,
		Device: httpkit.DeviceID(r), Method: r.Method, Path: r.URL.Path,
	}
}
