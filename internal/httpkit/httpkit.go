// Package httpkit provides the Web Request/Response-like helpers and the
// adapter that mirrors the original Node server.mjs behavior.
package httpkit

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Ctx carries request-scoped context shared by all handlers.
type Ctx struct {
	Request  *http.Request
	URL      *url.URL
	Env      *Env
	IP       string // client IP (from trusted proxy headers)
	DeviceID string
	Method   string
	Path     string
}

// Env is the minimal interface handlers need from configuration.
type Env interface {
	Get(key, fallback string) string
	Bool(key string, fallback bool) bool
	Int(key string, fallback int) int
	Float(key string, fallback float64) float64
	CSV(key string, fallback string) []string
}

// WriteJSON writes a JSON response with the standard headers used by the API.
func WriteJSON(w http.ResponseWriter, status int, data any, headers map[string]string) {
	w.Header().Set("content-type", "application/json")
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}

// WriteJSONUTF8 writes JSON with an explicit charset (used by admin endpoints).
func WriteJSONUTF8(w http.ResponseWriter, status int, data any, headers map[string]string) {
	w.Header().Set("content-type", "application/json; charset=utf-8")
	for k, v := range headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}

// ClientIP returns the client IP. Only X-Real-IP from a loopback peer is trusted,
// matching the original server.mjs behavior.
func ClientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	peer = strings.TrimPrefix(peer, "::ffff:")
	if peer == "127.0.0.1" || peer == "::1" {
		if real := strings.TrimSpace(r.Header.Get("X-Real-IP")); real != "" {
			return real
		}
	}
	return peer
}

// OverrideProxyHeaders sets the canonical IP headers to the resolved client IP,
// so business handlers see the same values as the original adapter.
func OverrideProxyHeaders(r *http.Request, ip string) {
	r.Header.Set("eo-connecting-ip", ip)
	r.Header.Set("cf-connecting-ip", ip)
	r.Header.Set("true-client-ip", ip)
	r.Header.Set("x-real-ip", ip)
}

// Origin returns the request origin, preferring the Origin header.
func Origin(r *http.Request) string {
	if o := r.Header.Get("origin"); o != "" {
		return o
	}
	return ""
}

// Header is a case-insensitive header lookup.
func Header(r *http.Request, name string) string {
	return r.Header.Get(name)
}

// Query returns a query parameter.
func Query(r *http.Request, name string) string {
	return r.URL.Query().Get(name)
}

// DeviceID extracts the device ID from the canonical headers, mirroring
// deviceIdOf(request) in the original Worker: only x-csh-did / x-csh-device,
// and the value must be 16-64 hex characters.
func DeviceID(r *http.Request) string {
	raw := strings.TrimSpace(r.Header.Get("x-csh-did"))
	if raw == "" {
		raw = strings.TrimSpace(r.Header.Get("x-csh-device"))
	}
	if !deviceIDRe.MatchString(raw) {
		return ""
	}
	return raw
}

var deviceIDRe = regexp.MustCompile(`(?i)^[0-9a-f]{16,64}$`)

// BearerToken extracts a Bearer token or the X-CSH-Token header.
func BearerToken(r *http.Request) string {
	if v := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(v), "bearer ") {
		return strings.TrimSpace(v[7:])
	}
	return r.Header.Get("X-CSH-Token")
}
