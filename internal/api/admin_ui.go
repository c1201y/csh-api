package api

// Static site pages: / (root), /status*, /admin*, /favicon.ico.
// HTML assets are copied verbatim from the original Cloudflare Worker project.

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed assets/admin.html assets/status.html assets/favicon.ico assets/vendor/vue.global.prod.js
var riskSiteAssets embed.FS

// ServeSite handles the static site routes. It returns true when the request
// was handled. It matches the original server.mjs selectHandler + onRequest
// headers: HTML uses text/html; charset=utf-8 with cache-control no-store,
// and favicon uses image/x-icon with a 24h public cache.
func (a *App) ServeSite(w http.ResponseWriter, r *http.Request) bool {
	path := r.URL.Path
	switch {
	case path == "/admin" || strings.HasPrefix(path, "/admin/"):
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(http.StatusOK)
		if b, err := riskSiteAssets.ReadFile("assets/admin.html"); err == nil {
			_, _ = w.Write(b)
		}
		return true
	case path == "/" || path == "/status" || strings.HasPrefix(path, "/status/"):
		w.Header().Set("content-type", "text/html; charset=utf-8")
		w.Header().Set("cache-control", "no-store")
		w.WriteHeader(http.StatusOK)
		if b, err := riskSiteAssets.ReadFile("assets/status.html"); err == nil {
			_, _ = w.Write(b)
		}
		return true
	case path == "/favicon.ico":
		w.Header().Set("content-type", "image/x-icon")
		w.Header().Set("cache-control", "public, max-age=86400")
		w.WriteHeader(http.StatusOK)
		if b, err := riskSiteAssets.ReadFile("assets/favicon.ico"); err == nil {
			_, _ = w.Write(b)
		}
		return true
	case path == "/assets/vendor/vue.global.prod.js":
		w.Header().Set("content-type", "application/javascript; charset=utf-8")
		w.Header().Set("cache-control", "public, max-age=31536000, immutable")
		w.WriteHeader(http.StatusOK)
		if b, err := riskSiteAssets.ReadFile("assets/vendor/vue.global.prod.js"); err == nil {
			_, _ = w.Write(b)
		}
		return true
	}
	return false
}
