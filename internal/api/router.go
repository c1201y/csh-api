package api

import (
	"net/http"
	"strings"
)

// ServeHTTP is the main API router. Route ordering matches routeRequest() in
// the original [[default]].js: admin routes first, then client API routes.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Public GitHub contribution routes have their own session and exact-origin CORS.
	if r.URL.Path == contributionPrefix || strings.HasPrefix(r.URL.Path, contributionPrefix+"/") {
		configuredContributor().serve(w, r, a.claimContributionKeys)
		return
	}

	// OPTIONS preflight (workerFetch handles this before any routing).
	if r.Method == http.MethodOptions {
		for k, v := range a.corsHeaders(r) {
			w.Header().Set(k, v)
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Static site pages: /, /status*, /admin*, /favicon.ico.
	// The original adapter routes these before the API handler.
	if a.ServeSite(w, r) {
		return
	}

	c := NewRequestContext(w, r, a)

	// License activation bypasses the full business middleware, but must still
	// respect IP/subnet bans so banned sources cannot probe/brute-force codes.
	if c.Path == "/api/license/activate" {
		if a.KV != nil {
			S := riskSettingsOf(a)
			if riskIpGuard(c, map[string]any{}, nil, riskAutoBanCfg(a, S)) {
				return
			}
		}
		a.handleLicenseActivate(c)
		return
	}

	// Admin API routes (cookie session based).
	if strings.HasPrefix(c.Path, "/api/admin/") {
		a.routeAdmin(c)
		return
	}

	// Client API risk/license/device middleware (workerFetch).
	// The original applies these gates to every /api/* request except admin.
	if strings.HasPrefix(c.Path, "/api/") && a.runGuards(c) {
		return
	}

	// Client API routes.
	switch {
	case c.Path == "/api/status" && c.Method == http.MethodGet:
		a.handleStatus(c)
	case c.Path == "/api/software" && (c.Method == http.MethodGet || c.Method == http.MethodHead):
		a.handleSoftware(c)
	case c.Path == "/api/ping" && (c.Method == http.MethodGet || c.Method == http.MethodPost):
		a.handlePing(c)
	case c.Path == "/api/submit" && c.Method == http.MethodPost:
		a.handleSubmit(c)
	case c.Path == "/api/echocave" && c.Method == http.MethodPost:
		a.handleEchoCave(c)
	case c.Path == "/api/feedback" && c.Method == http.MethodPost:
		a.handleFeedback(c)
	case c.Path == "/api/oss-sign" && c.Method == http.MethodPost:
		a.handleOssSign(c)
	case c.Path == "/api/oss-put" && c.Method == http.MethodPut:
		a.handleOssPut(c)
	case c.Path == "/api/mirror-sign" && c.Method == http.MethodGet:
		a.handleMirrorSign(c)
	case c.Path == "/api/embed-sign" && c.Method == http.MethodGet:
		a.handleEmbedSign(c)
	case c.Path == "/api/icon" && (c.Method == http.MethodGet || c.Method == http.MethodHead):
		a.handleIcon(c)
	case c.Path == "/api/preview" && (c.Method == http.MethodGet || c.Method == http.MethodHead):
		a.handlePreview(c)
	case c.Path == "/api/dl-ticket" && c.Method == http.MethodPost:
		a.handleDlTicket(c)
	case c.Path == "/api/dl" && (c.Method == http.MethodGet || c.Method == http.MethodHead):
		a.handleDl(c)
	case c.Path == "/api/purge" && c.Method == http.MethodPost:
		a.handlePurge(c)
	case c.Path == "/api/files" && c.Method == http.MethodGet:
		a.handleFiles(c)
	case c.Path == "/api/dl-stats" && c.Method == http.MethodGet:
		a.handleDlStats(c)
	case c.Path == "/api/link" && c.Method == http.MethodPost:
		a.handleLink(c)
	case c.Path == "/api/promote" && c.Method == http.MethodPost:
		a.handlePromote(c)
	case c.Path == "/api/gc" && c.Method == http.MethodPost:
		a.handleGc(c)
	case c.Path == "/api/registry-sync" && c.Method == http.MethodPost:
		a.handleRegistrySync(c)
	case c.Path == "/api/dl-mode" && (c.Method == http.MethodGet || c.Method == http.MethodPost):
		a.handleDlMode(c)
	case c.Path == "/api/oss-check" && c.Method == http.MethodGet:
		a.handleOssCheck(c)
	case c.Path == "/api/announce/send" && c.Method == http.MethodPost:
		a.handleAnnounceSend(c)
	case c.Path == "/api/announce/poll" && c.Method == http.MethodGet:
		a.handleAnnouncePoll(c)
	case c.Path == "/api/announce/list" && c.Method == http.MethodGet:
		a.handleAnnounceList(c)
	case c.Path == "/api/pair/create" && c.Method == http.MethodPost:
		a.handlePairCreate(c)
	case c.Path == "/api/pair/refresh" && c.Method == http.MethodPost:
		a.handlePairRefresh(c)
	case c.Path == "/api/pair/lookup" && c.Method == http.MethodGet:
		a.handlePairLookup(c)
	case c.Path == "/api/pair/applies" && c.Method == http.MethodGet:
		a.handlePairApplies(c)
	case c.Path == "/api/remote/exec" && c.Method == http.MethodPost:
		a.handleRemoteExec(c)
	case c.Path == "/api/remote/poll" && c.Method == http.MethodGet:
		a.handleRemotePoll(c)
	case c.Path == "/api/remote/result" && c.Method == http.MethodPost:
		a.handleRemoteResult(c)
	case c.Path == "/api/remote/check" && c.Method == http.MethodGet:
		a.handleRemoteCheck(c)
	case c.Path == "/api/remote/status" && c.Method == http.MethodGet:
		a.handleRemoteStatus(c)
	default:
		a.jsonResponse(c, http.StatusNotFound, errBody("Not Found"))
	}
}

// routeAdmin dispatches admin API endpoints.
func (a *App) routeAdmin(c *RequestContext) {
	p, m := c.Path, c.Method
	switch {
	case p == "/api/admin/login" && m == http.MethodPost:
		a.handleAdminLogin(c)
	case p == "/api/admin/logout" && m == http.MethodPost:
		a.handleAdminLogout(c)
	case p == "/api/admin/session" && m == http.MethodGet:
		a.handleAdminSession(c)
	case p == "/api/admin/codes" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminCodes(c)
	case p == "/api/admin/code-revoke" && m == http.MethodPost:
		a.handleAdminCodeRevoke(c)
	case p == "/api/admin/devices" && m == http.MethodGet:
		a.handleAdminDevices(c)
	case p == "/api/admin/device-events" && m == http.MethodGet:
		a.handleAdminDeviceEvents(c)
	case p == "/api/admin/ban" && m == http.MethodPost:
		a.handleAdminBan(c)
	case p == "/api/admin/unban" && m == http.MethodPost:
		a.handleAdminUnban(c)
	case p == "/api/admin/ip-bans" && m == http.MethodGet:
		a.handleAdminIpBans(c)
	case p == "/api/admin/ip-ban" && m == http.MethodPost:
		a.handleAdminIpBan(c)
	case p == "/api/admin/ip-unban" && m == http.MethodPost:
		a.handleAdminIpUnban(c)
	case p == "/api/admin/online" && m == http.MethodGet:
		a.handleAdminOnline(c)
	case p == "/api/admin/risk" && m == http.MethodGet:
		a.handleAdminRisk(c)
	case p == "/api/admin/risk/report" && m == http.MethodPost:
		a.handleAdminRiskReport(c)
	case p == "/api/admin/honeypot-hit" && m == http.MethodPost:
		a.handleAdminHoneypotHit(c)
	case p == "/api/admin/honeypot-intake" && m == http.MethodPost:
		a.handleAdminHoneypotIntake(c)
	case p == "/api/admin/risk/feedback/honeypot" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminHoneypotFeedback(c)
	case p == "/api/admin/risk/feedback/honeypot/merge" && m == http.MethodPost:
		a.handleAdminHoneypotMerge(c)
	case p == "/api/admin/risk/reputation" && m == http.MethodGet:
		a.handleAdminReputation(c)
	case p == "/api/admin/risk/subnets" && m == http.MethodGet:
		a.handleAdminSubnets(c)
	case p == "/api/admin/crawler/verify" && m == http.MethodPost:
		a.handleAdminCrawlerVerify(c)
	case p == "/api/admin/crawler/ranges" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminCrawlerRanges(c)
	case p == "/api/admin/risk/backfill" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminRiskBackfill(c)
	case p == "/api/admin/risk/model" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminRiskModel(c)
	case p == "/api/admin/risk/model/learn" && m == http.MethodPost:
		a.handleAdminRiskLearn(c)
	case p == "/api/admin/risk/model/rollback" && m == http.MethodPost:
		a.handleAdminRiskRollback(c)
	case p == "/api/admin/risk/feedback" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminRiskFeedback(c)
	case p == "/api/admin/ip-trust" && (m == http.MethodGet || m == http.MethodPost):
		a.handleAdminIpTrust(c)
	case p == "/api/admin/risk/explain" && m == http.MethodPost:
		a.handleAdminRiskExplain(c)
	case p == "/api/admin/shout" && m == http.MethodPost:
		a.handleAdminShout(c)
	case p == "/api/admin/fleet" && m == http.MethodGet:
		a.handleAdminFleet(c)
	case p == "/api/admin/server" && m == http.MethodGet:
		a.handleAdminServer(c)
	case p == "/api/admin/env" && m == http.MethodGet:
		a.handleAdminEnvGet(c)
	case p == "/api/admin/env" && m == http.MethodPost:
		a.handleAdminEnvSave(c)
	case p == "/api/admin/restart" && m == http.MethodPost:
		a.handleAdminRestart(c)
	case p == "/api/admin/settings" && m == http.MethodGet:
		a.handleAdminSettingsGet(c)
	case p == "/api/admin/settings" && m == http.MethodPost:
		a.handleAdminSettingsSave(c)
	case p == "/api/admin/runtime" && m == http.MethodGet:
		a.handleAdminRuntime(c)
	case p == "/api/admin/audit" && m == http.MethodGet:
		a.handleAdminAudit(c)
	default:
		admJson(w(c), http.StatusNotFound, errBody("Not Found"), nil)
	}
}

func w(c *RequestContext) http.ResponseWriter { return c.W }
