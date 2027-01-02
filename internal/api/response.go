package api

import (
	"encoding/json"
	"net/http"
	"strings"
)

// corsHeaders mirrors corsHeaders(request, env) from the original code.
func (a *App) corsHeaders(r *http.Request) map[string]string {
	raw := strings.TrimSpace(a.Cfg.Get("ALLOWED_ORIGIN", ""))
	var allowOrigin string
	if raw == "" {
		allowOrigin = "*"
	} else {
		origin := r.Header.Get("Origin")
		for _, item := range strings.Split(raw, ",") {
			item = strings.TrimSpace(item)
			if item == "*" {
				allowOrigin = "*"
				break
			}
			if item == origin {
				allowOrigin = origin
				break
			}
		}
	}
	h := map[string]string{
		"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
		"Access-Control-Allow-Headers": "Content-Type, X-CSH-Device, X-CSH-Did, X-CSH-Build, X-CSH-Sig, X-CSH-Lic, X-Purge-Token",
		"Access-Control-Max-Age":       "86400",
		"Vary":                         "Origin",
	}
	if allowOrigin != "" {
		h["Access-Control-Allow-Origin"] = allowOrigin
	}
	return h
}

// jsonResponse mirrors json(data, status, request, env).
func (a *App) jsonResponse(c *RequestContext, status int, data any) {
	h := a.corsHeaders(c.R)
	w := c.W
	w.Header().Set("content-type", "application/json")
	for k, v := range h {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}

// admJson mirrors admJson() — admin responses have stricter headers.
func admJson(w http.ResponseWriter, status int, data any, extra map[string]string) {
	w.Header().Set("content-type", "application/json; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	w.Header().Set("x-content-type-options", "nosniff")
	for k, v := range extra {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}

// errBody is the standard error response shape.
func errBody(msg string) map[string]any {
	return map[string]any{"error": msg}
}
