package api

import (
	"net/http"
	"time"
)

// handlePing matches handlePing(): {"ok":true,"ts":<ms>,"identified":0}
func (a *App) handlePing(c *RequestContext) {
	identified := 0
	if c.Device != "" {
		identified = 1
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"ok": true, "ts": time.Now().UnixMilli(), "identified": identified,
	})
}
