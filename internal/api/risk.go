package api

// Risk engine: middleware guards, signals, scoring, IP bans, honeypot,
// reputation, crawler verification and ML model. All helpers use "risk"/"adm"
// prefixes to stay collision-free with other agents' files.

import (
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	cshcrypto "classsoftwarehub-backend/internal/crypto"
)

// ============================================================================
// Settings (KV overrides + env defaults)
// ============================================================================

var (
	riskSettingsMu   sync.Mutex
	riskSettingsAt   int64
	riskSettingsData map[string]any
)

func riskSettingsOf(a *App) map[string]any {
	now := riskNow()
	riskSettingsMu.Lock()
	defer riskSettingsMu.Unlock()
	if riskSettingsData != nil && now-riskSettingsAt < 10000 {
		// Return a copy so callers cannot mutate the shared cache.
		out := make(map[string]any, len(riskSettingsData))
		for k, v := range riskSettingsData {
			out[k] = v
		}
		return out
	}
	S := map[string]any{}
	if a.KV != nil {
		if rec := riskKvGet(a.KV, "cfg:settings"); rec != nil {
			if v, ok := rec["v"].(map[string]any); ok {
				for k, val := range v {
					if _, known := settingMeta[k]; !known {
						continue
					}
					if cv, msg := riskSettingCoerce(k, val); msg == "" {
						S[k] = cv
					}
				}
			}
		}
	}
	riskSettingsAt = now
	// Env defaults for keys the settings UI knows about.
	envKeys := []string{
		"licEnforce", "licEnforceAt", "licDays", "licOfficialDays", "licTryPerDay",
		"licDeviceRegPerIpDay", "licTouchHours", "licLegacyUntil", "licBrowserStrict", "licCodeMaxDevices",
		"admSessionHours", "admLoginFailLimit", "admLoginFailWindowMin",
		"riskMlOn", "riskAutoBan", "riskMlAct", "riskBanBaseMin", "riskBanMaxMin", "riskAllowIps",
		"riskSshBan", "riskSshHits", "riskSshInvalidHits", "riskSshBanMin", "riskSshWindowMin",
		"riskBanMinHits", "riskBanMinPaths", "riskTrustHours", "riskActionLine", "riskThrottleLine",
		"riskMinEvidence", "riskOssBan", "riskOssHits", "riskDlBan", "riskDlHits",
		"riskMirrorBan", "riskMirrorHits", "riskSiteBan", "riskSiteHits", "riskSiteCriticalHits",
		"riskWebBan", "riskWebHits", "riskWebBanMin", "riskWwwBan", "riskWwwHits", "riskWwwBanMin",
		"riskGeneralBan", "riskGeneralHits", "riskGeneralBanMin",
		"riskNetCcBan", "riskNetCcMinIps", "riskNetCcMinHits", "riskNetCcWindowMin", "riskNetCcBanMin",
		"riskSshMode", "riskOssMode", "riskDlMode", "riskMirrorMode", "riskSiteMode",
		"riskWebMode", "riskWwwMode", "riskGeneralMode", "riskNetCcMode",
		"riskDeviceLink", "riskLearnOn", "riskLearnMin",
		"repDlTicketMin", "repDlTicketDay", "repOssSignMin", "repOssSignDay", "repMirrorSignMin", "repMirrorSignDay",
		"repSubmitMin", "repSubmitDay", "repEchoMin", "repEchoDay", "repFeedbackMin", "repFeedbackDay",
		"repActivateMin", "repActivateDay", "repPingMin", "repPingDay",
	}
	for _, key := range envKeys {
		if _, ok := S[key]; ok {
			continue
		}
		if v := a.Cfg.Get(key, ""); v != "" {
			S[key] = v
		}
	}
	for k, val := range S {
		if _, known := settingMeta[k]; !known {
			continue
		}
		if cv, msg := riskSettingCoerce(k, val); msg == "" {
			S[k] = cv
		}
	}
	for _, key := range riskSettingKeys {
		if _, ok := S[key]; ok {
			continue
		}
		if dv, ok := settingDefaults[key]; ok {
			S[key] = dv
		}
	}
	riskSettingsData = S
	return S
}

func riskSettingsInvalidate() {
	riskSettingsMu.Lock()
	riskSettingsData = nil
	riskSettingsAt = 0
	riskSettingsMu.Unlock()
}

func riskSetting(S map[string]any, key string, def any) any {
	if S == nil {
		return def
	}
	if v, ok := S[key]; ok && v != nil {
		return v
	}
	return def
}

// ============================================================================
// Risk config
// ============================================================================

type riskCfg struct {
	On, MlOn, SshOn, LearnOn, NetOn                          bool
	OssOn, DlOn, MirrorOn, SiteOn, DeviceLink                bool
	MlAct                                                    float64
	BaseMin, MaxMin, SshHits, SshInvalidHits, SshMin         int
	SshWindowMs                                              int64
	Allow                                                    []string
	MinHits, MinPaths, TrustHours, MarkLine, ThrottleLine    int
	ActionLine, MinEvidence                                  int
	OssHits, DlHits, MirrorHits, SiteHits, SiteCriticalHits  int
	OssBanMin, DlBanMin, MirrorBanMin, SiteBanMin            int
	LearnMin, NetMinIps, NetMinHits, NetWindowMin, NetBanMin int
	// ECS newer risk surfaces & modes
	WebOn, WwwOn, GeneralOn, NetCcOn                       bool
	WebHits, WwwHits, GeneralHits                          int
	WebBanMin, WwwBanMin, GeneralBanMin                    int
	NetCcMinIps, NetCcMinHits, NetCcWindowMin, NetCcBanMin int
	Modes                                                  map[string]string
}

func riskPickNum(S map[string]any, key string, def, min, max float64) float64 {
	v := riskSetting(S, key, def)
	n := riskNum(v, def)
	if n < min {
		return min
	}
	if n > max {
		return max
	}
	return n
}

func riskAutoBanCfg(a *App, S map[string]any) *riskCfg {
	c := &riskCfg{}
	cfg := a.Cfg
	c.On = riskEnvFlag(cfg.Get("CSH_RISK_AUTOBAN", "true"), true)
	if v, ok := S["riskAutoBan"]; ok && v != nil {
		c.On = riskEnvFlag(riskStr(v), c.On)
	}
	c.MlOn = riskEnvFlag(cfg.Get("CSH_RISK_ML", "true"), true)
	if v, ok := S["riskMlOn"]; ok && v != nil {
		c.MlOn = riskEnvFlag(riskStr(v), c.MlOn)
	}
	c.MlAct = riskPickNum(S, "riskMlAct", riskEnvNum(cfg, "CSH_RISK_ML_ACT", 0.9, 0.5, 0.999), 0.5, 0.999)
	c.BaseMin = int(riskPickNum(S, "riskBanBaseMin", riskEnvNum(cfg, "CSH_RISK_AUTOBAN_MIN", 10, 1, 1440), 1, 1440))
	c.MaxMin = int(riskPickNum(S, "riskBanMaxMin", riskEnvNum(cfg, "CSH_RISK_AUTOBAN_MAX_MIN", 60, 1, 1440), 1, 1440))
	c.SshOn = riskEnvFlag(cfg.Get("CSH_RISK_SSH_BAN", "true"), true)
	if v, ok := S["riskSshBan"]; ok && v != nil {
		c.SshOn = riskEnvFlag(riskStr(v), c.SshOn)
	}
	c.SshHits = int(riskPickNum(S, "riskSshHits", riskEnvNum(cfg, "CSH_RISK_SSH_BAN_HITS", 8, 2, 500), 2, 500))
	c.SshInvalidHits = int(riskPickNum(S, "riskSshInvalidHits", riskEnvNum(cfg, "CSH_RISK_SSH_INVALID_HITS", 3, 1, 100), 1, float64(max(1, c.SshHits))))
	c.SshMin = int(riskPickNum(S, "riskSshBanMin", riskEnvNum(cfg, "CSH_RISK_SSH_BAN_MIN", 60, 1, 1440), 1, 1440))
	win := int(riskPickNum(S, "riskSshWindowMin", 0, 0, 1440))
	if win > 0 {
		c.SshWindowMs = int64(riskPickNum(nil, "", float64(win)*60000, 60000, 86400000))
	} else {
		c.SshWindowMs = int64(riskEnvNum(cfg, "CSH_RISK_SSH_WINDOW_MS", 900000, 60000, 86400000))
	}
	allowRaw := riskStr(riskSetting(S, "riskAllowIps", cfg.Get("CSH_RISK_ALLOW_IPS", "")))
	for _, s := range strings.Split(allowRaw, ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.Allow = append(c.Allow, s)
		}
	}
	c.MinHits = int(riskPickNum(S, "riskBanMinHits", riskEnvNum(cfg, "CSH_RISK_BAN_HITS", 3, 1, 20), 1, 20))
	c.MinPaths = int(riskPickNum(S, "riskBanMinPaths", riskEnvNum(cfg, "CSH_RISK_BAN_PATHS", 2, 2, 10), 2, 10))
	c.TrustHours = int(riskPickNum(S, "riskTrustHours", riskEnvNum(cfg, "CSH_RISK_TRUST_HOURS", 24, 0, 168), 0, 168))
	c.MarkLine = int(riskPickNum(S, "riskMarkLine", 15, 1, 100))
	c.ThrottleLine = int(riskPickNum(S, "riskThrottleLine", 35, 1, 100))
	c.ActionLine = int(riskPickNum(S, "riskActionLine", riskEnvNum(cfg, "CSH_RISK_ACTION_LINE", 70, 1, 100), 1, 100))
	c.MinEvidence = int(riskPickNum(S, "riskMinEvidence", riskEnvNum(cfg, "CSH_RISK_MIN_EVIDENCE", 2, 1, 6), 1, 6))
	surfaceBool := func(skey, ekey string, def bool) bool {
		v := riskSetting(S, skey, "")
		if v != nil && riskStr(v) != "" {
			return riskStr(v) != "false"
		}
		return riskEnvFlag(cfg.Get(ekey, ""), def)
	}
	c.OssOn = surfaceBool("riskOssBan", "CSH_RISK_OSS_BAN", true)
	c.DlOn = surfaceBool("riskDlBan", "CSH_RISK_DL_BAN", true)
	c.MirrorOn = surfaceBool("riskMirrorBan", "CSH_RISK_MIRROR_BAN", true)
	c.SiteOn = surfaceBool("riskSiteBan", "CSH_RISK_SITE_BAN", true)
	c.DeviceLink = surfaceBool("riskDeviceLink", "CSH_RISK_DEVICE_LINK", true)
	c.OssHits = int(riskPickNum(S, "riskOssHits", riskEnvNum(cfg, "CSH_RISK_OSS_HITS", 4, 2, 500), 2, 500))
	c.DlHits = int(riskPickNum(S, "riskDlHits", riskEnvNum(cfg, "CSH_RISK_DL_HITS", 8, 2, 500), 2, 500))
	c.MirrorHits = int(riskPickNum(S, "riskMirrorHits", riskEnvNum(cfg, "CSH_RISK_MIRROR_HITS", 6, 2, 500), 2, 500))
	c.SiteHits = int(riskPickNum(S, "riskSiteHits", riskEnvNum(cfg, "CSH_RISK_SITE_HITS", 6, 2, 500), 2, 500))
	c.SiteCriticalHits = int(riskPickNum(S, "riskSiteCriticalHits", riskEnvNum(cfg, "CSH_RISK_SITE_CRITICAL_HITS", 2, 1, 20), 1, 20))
	c.OssBanMin = int(riskEnvNum(cfg, "CSH_RISK_OSS_BAN_MIN", 60, 1, 1440))
	c.DlBanMin = int(riskEnvNum(cfg, "CSH_RISK_DL_BAN_MIN", 30, 1, 1440))
	c.MirrorBanMin = int(riskEnvNum(cfg, "CSH_RISK_MIRROR_BAN_MIN", 30, 1, 1440))
	c.SiteBanMin = int(riskEnvNum(cfg, "CSH_RISK_SITE_BAN_MIN", 30, 1, 1440))
	c.LearnOn = surfaceBool("riskLearnOn", "CSH_RISK_LEARN", true)
	c.LearnMin = int(riskPickNum(S, "riskLearnMin", riskEnvNum(cfg, "CSH_RISK_LEARN_MIN", 20, 5, 500), 5, 500))
	c.NetOn = surfaceBool("riskNetBan", "CSH_RISK_NETBAN", true)
	c.NetMinIps = int(riskPickNum(S, "riskNetMinIps", riskEnvNum(cfg, "CSH_RISK_NET_MIN_IPS", 3, 2, 10), 2, 10))
	c.NetMinHits = int(riskPickNum(S, "riskNetMinHits", riskEnvNum(cfg, "CSH_RISK_NET_MIN_HITS", 12, 3, 200), 3, 200))
	c.NetWindowMin = int(riskPickNum(S, "riskNetWindowMin", riskEnvNum(cfg, "CSH_RISK_NET_WINDOW_MIN", 10, 1, 60), 1, 60))
	c.NetBanMin = int(riskPickNum(S, "riskNetBanMin", riskEnvNum(cfg, "CSH_RISK_NET_BAN_MIN", 360, 30, 1440), 30, 1440))
	// ECS newer risk surfaces & modes (mode: 0=record, 1=normal, 2=high)
	c.WebOn = surfaceBool("riskWebBan", "CSH_RISK_WEB_BAN", true)
	c.WwwOn = surfaceBool("riskWwwBan", "CSH_RISK_WWW_BAN", true)
	c.GeneralOn = surfaceBool("riskGeneralBan", "CSH_RISK_GENERAL_BAN", true)
	c.NetCcOn = surfaceBool("riskNetCcBan", "CSH_RISK_NET_CC_BAN", true)
	c.WebHits = int(riskPickNum(S, "riskWebHits", riskEnvNum(cfg, "CSH_RISK_WEB_HITS", 6, 2, 500), 2, 500))
	c.WwwHits = int(riskPickNum(S, "riskWwwHits", riskEnvNum(cfg, "CSH_RISK_WWW_HITS", 6, 2, 500), 2, 500))
	c.GeneralHits = int(riskPickNum(S, "riskGeneralHits", riskEnvNum(cfg, "CSH_RISK_GENERAL_HITS", 8, 2, 500), 2, 500))
	c.WebBanMin = int(riskPickNum(S, "riskWebBanMin", riskEnvNum(cfg, "CSH_RISK_WEB_BAN_MIN", 30, 1, 1440), 1, 1440))
	c.WwwBanMin = int(riskPickNum(S, "riskWwwBanMin", riskEnvNum(cfg, "CSH_RISK_WWW_BAN_MIN", 30, 1, 1440), 1, 1440))
	c.GeneralBanMin = int(riskPickNum(S, "riskGeneralBanMin", riskEnvNum(cfg, "CSH_RISK_GENERAL_BAN_MIN", 60, 1, 1440), 1, 1440))
	c.NetCcMinIps = int(riskPickNum(S, "riskNetCcMinIps", riskEnvNum(cfg, "CSH_RISK_NET_CC_MIN_IPS", 4, 2, 10), 2, 10))
	c.NetCcMinHits = int(riskPickNum(S, "riskNetCcMinHits", riskEnvNum(cfg, "CSH_RISK_NET_CC_MIN_HITS", 24, 3, 200), 3, 200))
	c.NetCcWindowMin = int(riskPickNum(S, "riskNetCcWindowMin", riskEnvNum(cfg, "CSH_RISK_NET_CC_WINDOW_MIN", 10, 1, 60), 1, 60))
	c.NetCcBanMin = int(riskPickNum(S, "riskNetCcBanMin", riskEnvNum(cfg, "CSH_RISK_NET_CC_BAN_MIN", 180, 30, 1440), 30, 1440))
	modeName := func(v any) string {
		n := int(riskNum(v, 1))
		if n == 2 {
			return "high"
		}
		if n == 0 {
			return "record"
		}
		return "normal"
	}
	c.Modes = map[string]string{
		"ssh":      modeName(riskSetting(S, "riskSshMode", 1)),
		"oss":      modeName(riskSetting(S, "riskOssMode", 1)),
		"download": modeName(riskSetting(S, "riskDlMode", 1)),
		"mirror":   modeName(riskSetting(S, "riskMirrorMode", 1)),
		"site":     modeName(riskSetting(S, "riskSiteMode", 1)),
		"web":      modeName(riskSetting(S, "riskWebMode", 1)),
		"www":      modeName(riskSetting(S, "riskWwwMode", 1)),
		"general":  modeName(riskSetting(S, "riskGeneralMode", 1)),
		"netCc":    modeName(riskSetting(S, "riskNetCcMode", 1)),
	}
	return c
}

// ============================================================================
// Allowlist / IP helpers
// ============================================================================

var ipv4CidrRe = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$`)

func riskIpv4Int(ip string) int64 {
	parts := strings.Split(ip, ".")
	if len(parts) != 4 {
		return -1
	}
	var n int64
	for _, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 || v > 255 {
			return -1
		}
		n = ((n << 8) | int64(v)) & 0xffffffff
	}
	return n
}

func riskIpAllowlisted(ip string, allow []string) bool {
	if ip == "" || ip == "unknown" {
		return false
	}
	for _, item := range allow {
		if item == ip {
			return true
		}
		m := ipv4CidrRe.FindStringSubmatch(item)
		if m == nil {
			continue
		}
		bits, _ := strconv.Atoi(m[2])
		if bits < 0 || bits > 32 {
			continue
		}
		if bits == 0 {
			return true
		}
		a, b := riskIpv4Int(ip), riskIpv4Int(m[1])
		if a < 0 || b < 0 {
			continue
		}
		var mask int64
		if bits == 32 {
			mask = 0xffffffff
		} else {
			mask = (^((int64(1) << uint(32-bits)) - 1)) & 0xffffffff
		}
		if (a & mask) == (b & mask) {
			return true
		}
	}
	return false
}

func riskValidIp(s string) bool {
	if s == "" || s == "unknown" || len(s) > 64 {
		return false
	}
	if net.ParseIP(s) != nil {
		return true
	}
	return false
}

func riskValidCidr(s string) bool {
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

func riskInPrivateNet(ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return true
	}
	return p.IsLoopback() || p.IsPrivate() || p.IsLinkLocalUnicast() || p.IsLinkLocalMulticast() || p.IsUnspecified()
}

func riskSubnetOf(ip string) string {
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if v4 := p.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0/24", v4[0], v4[1], v4[2])
	}
	v6 := p.To16()
	return fmt.Sprintf("%x:%x:%x:%x::/64",
		(int(v6[0])<<8)|int(v6[1]), (int(v6[2])<<8)|int(v6[3]),
		(int(v6[4])<<8)|int(v6[5]), (int(v6[6])<<8)|int(v6[7]))
}

var ipHashMu sync.Mutex
var ipHashCache = map[string]string{}

func riskIpHash(ip string) string {
	ipHashMu.Lock()
	if h, ok := ipHashCache[ip]; ok {
		ipHashMu.Unlock()
		return h
	}
	ipHashMu.Unlock()
	h := cshcrypto.SHA256Hex([]byte(ip))[:24]
	ipHashMu.Lock()
	if len(ipHashCache) > 2000 {
		ipHashCache = map[string]string{}
	}
	ipHashCache[ip] = h
	ipHashMu.Unlock()
	return h
}

// ============================================================================
// Risk signal extraction
// ============================================================================

var (
	riskProbeRe          = regexp.MustCompile(`(?i)(?:^|/)(?:\.env|\.git|\.svn|\.hg|\.aws|\.ssh|wp-admin|wp-login|wp-content|phpmyadmin|xmlrpc\.php|cgi-bin|actuator|solr|console|boaform|hnap1|vendor/phpunit|server-status|docker\.sock)(?:/|$|\.)|(?:^|/)\.\.(?:/|$)|%2e%2e|etc/passwd|proc/self/environ`)
	riskCriticalRe       = regexp.MustCompile(`(?i)(?:^|/)(?:\.aws/(?:credentials|config)|\.git/(?:config|credentials)|\.git-credentials|\.docker/config\.json|\.npmrc|\.netrc|\.pypirc|\.cargo/credentials(?:\.toml)?|\.env(?:\.[a-z0-9]+)?|id_rsa|\.ssh/(?:id_rsa|id_ed25519|config)|\.azure/accessTokens\.json|\.config/containers/auth\.json|\.codex/auth\.json|\.claude/\.credentials\.json|\.continue/config\.json|\.vscode/mcp\.json|\.cursor/mcp\.json|\.mcp\.json|credentials\.json|firebaseServiceAccountKey\.json|terraform\.tfstate|secret\.ya?ml|\.htpasswd)(?:/|$|\.)`)
	riskInjectRe         = regexp.MustCompile(`(?i)(?:union(?:\s|\+|%20)+(?:all(?:\s|\+|%20)+)?select\b|information_schema|sleep\s*\(|benchmark\s*\(|<script|onerror\s*=|javascript:|\bselect\b.+\bfrom\b|\bdrop\s+table\b|\bor\s+1\s*=\s*1\b)`)
	riskScannerUaRe      = regexp.MustCompile(`(?i)sqlmap|nikto|nmap|masscan|zgrab|acunetix|nessus|openvas|dirbuster|dirsearch|gobuster|ffuf|wpscan|hydra|medusa|ncrack`)
	riskHeadlessUaRe     = regexp.MustCompile(`(?i)headlesschrome|phantomjs|puppeteer|playwright|selenium|scrapy`)
	riskScriptUaRe       = regexp.MustCompile(`(?i)curl/|wget/|python-requests|python-urllib|go-http-client|java/|okhttp|libwww|httpclient|axios/|node-fetch`)
	riskBotUaRe          = regexp.MustCompile(`(?i)semrushbot|ahrefsbot|mj12bot|petalbot|bytespider|dotbot|blexbot|serpstatbot`)
	riskInternalTargetRe = regexp.MustCompile(`(?i)(?:^|[/@:])(?:127\.0\.0\.1|localhost|0\.0\.0\.0|169\.254\.169\.254|10\.\d|192\.168\.\d|172\.(?:1[6-9]|2\d|3[01])\.|\[::1\])|(?:^|/)\.\.(?:/|$)`)
)

var riskWeights = map[string]int{
	"probe_path": 35, "ssh_brute": 32, "banned_hit": 30, "scanner_ua": 25,
	"rate_limited": 25, "auth_brute": 25, "dl_probe": 25, "mirror_path": 25,
	"sensitive_query": 22, "oss_auth_fail": 22, "bad_device_id": 20, "bad_method": 20,
	"path_sweep": 20, "oss_list_abuse": 20, "dl_sign_fail": 18, "crawl_sweep": 15,
	"header_abuse": 15, "burst": 12, "multi_probe": 12, "headless_ua": 12,
	"oss_burst": 15, "dl_range_abuse": 15, "ssh_invalid_user": 14, "ssh_root_attempt": 14,
	"ssh_sudo_fail": 14, "oss_delete": 14, "mirror_repo_probe": 12, "combo": 10,
	"repeat_offender": 10, "script_ua": 10, "dl_hotlink": 8, "ssh_accepted": 8,
	"missing_device": 8, "bot_ua": 8, "err4xx": 8, "oss_list": 4,
	"site_drop": 20, "site_critical": 60, "ml_anomaly": 10, "ml_high": 18,
	"ml_repeat": 12,
}

var riskSignalCaps = map[string]int{
	"script_ua": 20, "bot_ua": 16, "err4xx": 20, "burst": 20, "rate_limited": 25,
	"oss_list": 12, "ml_anomaly": 20, "ml_repeat": 24, "missing_device": 16,
	"header_abuse": 30, "headless_ua": 30, "dl_hotlink": 32, "crawl_sweep": 30,
	"multi_probe": 30, "combo": 20, "repeat_offender": 20, "oss_burst": 30,
	"oss_list_abuse": 40, "dl_range_abuse": 40, "dl_probe": 40, "mirror_path": 40,
	"mirror_repo_probe": 40, "probe_path": 45, "sensitive_query": 40, "scanner_ua": 40,
	"bad_device_id": 40, "bad_method": 24, "banned_hit": 40, "ssh_brute": 45,
	"auth_brute": 45, "oss_auth_fail": 40, "oss_delete": 40, "dl_sign_fail": 40,
	"ssh_invalid_user": 40, "ssh_root_attempt": 40, "ssh_sudo_fail": 40,
	"ssh_accepted": 40, "site_drop": 40, "path_sweep": 40, "site_critical": 80,
}

var riskLabels = map[string]string{
	"probe_path": "探测敏感路径", "banned_hit": "封禁后继续请求",
	"scanner_ua": "扫描器特征 UA", "rate_limited": "触发设备限流",
	"sensitive_query": "注入/越权参数", "bad_device_id": "伪造/非法设备码",
	"bad_method": "异常请求方法", "path_sweep": "多路径扫描",
	"crawl_sweep": "多路径爬取", "header_abuse": "请求头异常",
	"burst": "短时高频突发", "multi_probe": "多路径探测",
	"headless_ua": "无头浏览器 UA", "combo": "多类信号组合",
	"repeat_offender": "历史风险重现", "script_ua": "脚本/命令行 UA",
	"missing_device": "敏感接口缺少设备码", "bot_ua": "爬虫/采集 UA",
	"err4xx": "连续 4xx 错误", "auth_brute": "后台登录爆破",
	"ssh_brute": "SSH 密码爆破", "ssh_invalid_user": "SSH 探测非法用户",
	"ssh_root_attempt": "SSH 尝试 root 登录", "ssh_sudo_fail": "SSH 提权失败",
	"ssh_accepted": "SSH 登录成功", "oss_auth_fail": "OSS 鉴权失败",
	"oss_list_abuse": "OSS 高频列举", "oss_burst": "OSS 请求洪峰",
	"oss_delete": "OSS 删除操作", "oss_list": "OSS 列举操作",
	"dl_probe": "下载接口探测", "dl_sign_fail": "下载签名校验失败",
	"dl_range_abuse": "异常 Range 请求", "dl_hotlink": "下载外链盗用",
	"mirror_path": "镜像路径穿越", "mirror_repo_probe": "镜像仓库探测",
	"site_drop": "站点异常断连", "site_critical": "凭据/密钥文件探测",
	"ml_anomaly": "模型判定异常请求", "ml_high": "模型高置信异常",
	"ml_repeat": "模型高置信重复",
}

var riskAutobanStrong = []string{
	"probe_path", "sensitive_query", "scanner_ua", "headless_ua", "bad_method",
	"bad_device_id", "dl_probe", "mirror_path", "mirror_repo_probe", "header_abuse", "missing_device",
}

var riskStrongSignals = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range riskAutobanStrong {
		m[k] = true
	}
	for _, k := range []string{"oss_auth_fail", "oss_list_abuse", "oss_delete", "ssh_invalid_user", "ssh_root_attempt", "ssh_sudo_fail", "ssh_accepted", "mirror_repo_probe", "dl_sign_fail", "dl_hotlink", "site_drop", "site_critical"} {
		m[k] = true
	}
	return m
}()

var riskDeviceRequired = map[string]bool{
	"/api/dl-ticket": true, "/api/oss-sign": true, "/api/mirror-sign": true, "/api/license/activate": true,
}

func riskSignalCap(name string) int {
	if c, ok := riskSignalCaps[name]; ok {
		return c
	}
	return 40
}

// riskSignalCount 取单个 reason 的命中次数：存储结构为 entry map（含 n），也兼容纯数字。
func riskSignalCount(v any) float64 {
	if m := riskMap(v); m != nil {
		return riskNum(m["n"], 0)
	}
	return riskNum(v, 0)
}

func riskScoreCap(reasons map[string]any) int {
	total := 0
	for k, v := range reasons {
		if _, ok := riskWeights[k]; ok && riskSignalCount(v) > 0 {
			total += riskSignalCap(k)
		}
	}
	if total > 100 {
		return 100
	}
	return total
}

func riskLevelOf(score int) string {
	if score >= 60 {
		return "high"
	}
	if score >= 35 {
		return "medium"
	}
	if score >= 15 {
		return "low"
	}
	return ""
}

func riskSurfaceOf(path string) string {
	switch path {
	case "/api/dl", "/api/dl-ticket", "/api/icon", "/api/preview", "/api/link":
		return "download"
	case "/api/oss-sign", "/api/oss-check", "/api/files", "/api/purge", "/api/promote", "/api/gc", "/api/dl-mode":
		return "oss"
	case "/api/mirror-sign", "/api/registry-sync":
		return "mirror"
	case "/api/submit", "/api/feedback", "/api/echocave", "/api/status", "/api/software":
		return "site"
	}
	if strings.HasPrefix(path, "/api/admin/") {
		return "admin"
	}
	if strings.HasPrefix(path, "/api/") {
		return "other"
	}
	return ""
}

func riskUaSignal(ua string) map[string]string {
	if ua == "" {
		return map[string]string{}
	}
	switch {
	case riskScannerUaRe.MatchString(ua):
		return map[string]string{"scanner_ua": ua[:min(60, len(ua))]}
	case riskHeadlessUaRe.MatchString(ua):
		return map[string]string{"headless_ua": ua[:min(60, len(ua))]}
	case riskScriptUaRe.MatchString(ua):
		return map[string]string{"script_ua": ua[:min(60, len(ua))]}
	case riskBotUaRe.MatchString(ua):
		return map[string]string{"bot_ua": ua[:min(60, len(ua))]}
	}
	return map[string]string{}
}

func riskMethodSignal(method string) map[string]string {
	m := strings.ToUpper(method)
	switch m {
	case "GET", "HEAD", "POST", "PUT", "OPTIONS":
		return map[string]string{}
	}
	return map[string]string{"bad_method": m[:min(40, len(m))]}
}

func riskPathSignals(path, rawQuery string) map[string]string {
	out := map[string]string{}
	decoded := path
	if d, err := url.QueryUnescape(path); err == nil {
		decoded = d
	}
	if len(decoded) > 200 {
		decoded = decoded[:200]
	}
	if riskProbeRe.MatchString(decoded) {
		out["probe_path"] = decoded[:min(80, len(decoded))]
	}
	query, _ := url.QueryUnescape(rawQuery)
	if len(query) > 300 {
		query = query[:300]
	}
	if riskInjectRe.MatchString(decoded + "?" + query) {
		v := decoded + "?" + query
		out["sensitive_query"] = v[:min(80, len(v))]
	}
	return out
}

func riskTargetSignals(surface, rawQuery string) map[string]string {
	out := map[string]string{}
	q, _ := url.ParseQuery(rawQuery)
	vals := []string{}
	for _, key := range []string{"url", "target", "key", "path"} {
		for _, v := range q[key] {
			d, err := url.QueryUnescape(v)
			if err == nil {
				v = d
			}
			vals = append(vals, v)
		}
	}
	for _, v := range vals {
		if !riskInternalTargetRe.MatchString(v) {
			continue
		}
		if surface == "download" {
			out["dl_probe"] = v[:min(80, len(v))]
		} else if surface == "mirror" {
			out["mirror_path"] = v[:min(80, len(v))]
		}
	}
	if surface == "mirror" {
		for _, v := range q["url"] {
			u, err := url.Parse(v)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
				out["mirror_repo_probe"] = v[:min(80, len(v))]
				continue
			}
			h := strings.ToLower(u.Hostname())
			if !(h == "github.com" || strings.HasSuffix(h, ".github.com") || h == "githubusercontent.com" || strings.HasSuffix(h, ".githubusercontent.com") || h == "codeload.github.com") {
				out["mirror_repo_probe"] = v[:min(80, len(v))]
			}
		}
	}
	return out
}

func riskSurfaceSignals(surface string, r *http.Request, u *url.URL) map[string]string {
	out := map[string]string{}
	q := u.Query()
	switch surface {
	case "download":
		if rg := r.Header.Get("range"); rg != "" {
			if len(strings.Split(rg, ",")) > 8 {
				out["dl_range_abuse"] = fmt.Sprintf("%d 段", len(strings.Split(rg, ",")))
			}
		}
		ref := r.Header.Get("referer")
		if ref != "" {
			ru, err := url.Parse(ref)
			if err != nil || (ru.Scheme != "http" && ru.Scheme != "https") {
				out["dl_hotlink"] = "bad-referer"
			} else {
				host := strings.ToLower(u.Hostname())
				parts := strings.Split(host, ".")
				root := host
				if len(parts) >= 2 {
					root = strings.Join(parts[len(parts)-2:], ".")
				}
				rh := strings.ToLower(ru.Hostname())
				rparts := strings.Split(rh, ".")
				rroot := rh
				if len(rparts) >= 2 {
					rroot = strings.Join(rparts[len(rparts)-2:], ".")
				}
				if rroot != root {
					h := rh
					if len(h) > 60 {
						h = h[:60]
					}
					out["dl_hotlink"] = h
				}
			}
		}
		if u.Path == "/api/dl" {
			for _, key := range []string{"s", "e", "h", "f"} {
				if q.Get(key) == "" {
					out["dl_probe"] = "缺少签名参数"
					break
				}
			}
		}
		for k, v := range riskTargetSignals(surface, u.RawQuery) {
			out[k] = v
		}
	case "oss":
		prefix := q.Get("prefix")
		if strings.Contains(prefix, "..") || strings.HasPrefix(prefix, "/") {
			out["oss_list"] = prefix[:min(80, len(prefix))]
		}
		key := q.Get("k")
		if key == "" {
			key = q.Get("key")
		}
		if riskInternalTargetRe.MatchString(key) {
			out["dl_probe"] = key[:min(80, len(key))]
		}
	case "mirror":
		for k, v := range riskTargetSignals(surface, u.RawQuery) {
			out[k] = v
		}
	}
	return out
}

func riskSignalsOf(r *http.Request, u *url.URL) map[string]string {
	out := map[string]string{}
	path := u.Path
	rawQuery := u.RawQuery
	for k, v := range riskPathSignals(path, rawQuery) {
		out[k] = v
	}
	for k, v := range riskUaSignal(r.Header.Get("user-agent")) {
		out[k] = v
	}
	surface := riskSurfaceOf(path)
	for k, v := range riskSurfaceSignals(surface, r, u) {
		out[k] = v
	}
	for k, v := range riskMethodSignal(r.Method) {
		out[k] = v
	}
	count := len(r.Header)
	huge := 0
	for _, vals := range r.Header {
		for _, v := range vals {
			if len(v) > 4096 {
				huge++
			}
		}
	}
	if count > 64 || huge > 0 {
		out["header_abuse"] = fmt.Sprintf("h%d/v%d", count, huge)
	}
	rawDid := strings.TrimSpace(r.Header.Get("x-csh-did"))
	if rawDid == "" {
		rawDid = strings.TrimSpace(r.Header.Get("x-csh-device"))
	}
	if rawDid != "" && !riskDeviceIdOk(rawDid) {
		out["bad_device_id"] = rawDid[:min(40, len(rawDid))]
	}
	if !riskDeviceIdOk(rawDid) && riskDeviceRequired[path] {
		out["missing_device"] = "1"
	}
	return out
}

// ============================================================================
// Risk scoring / history
// ============================================================================

const (
	riskHalfMs     = 30 * 60 * 1000
	riskHistHalfMs = 3 * 24 * 3600 * 1000
	riskTtlMs      = 7 * 24 * 3600 * 1000
	riskWriteGapMs = 30000
)

func riskFreshScore(rec map[string]any, now int64) int {
	s := int(riskNum(rec["s"], 0))
	at := int64(riskNum(rec["at"], float64(now)))
	if at > now {
		at = now
	}
	decayed := int(math.Max(0, math.Round(float64(s)*math.Pow(0.5, float64(now-at)/float64(riskHalfMs)))))
	return int(math.Min(float64(decayed), float64(riskScoreCap(riskMap(rec["r"])))))
}

func riskHistScore(hb map[string]any) int {
	total := 0.0
	for _, v := range hb {
		m := riskMap(v)
		if m == nil {
			continue
		}
		n := riskNum(m["n"], 0)
		total += math.Round(1 + 0.05*math.Log2(1+math.Max(1, n)))
		if total > 1.5 {
			total = 1.5
			break
		}
	}
	return int(math.Min(100, math.Round(total)))
}

func riskHistFresh(rec map[string]any, now int64) int {
	hs := int(riskNum(rec["hs"], 0))
	hat := int64(riskNum(rec["hat"], float64(now)))
	if hat > now {
		hat = now
	}
	decayed := int(math.Max(0, math.Round(float64(hs)*math.Pow(0.5, float64(now-hat)/float64(riskHistHalfMs)))))
	return int(math.Min(float64(decayed), float64(riskScoreCap(riskMap(rec["hb"])))))
}

func riskCombinedFresh(rec map[string]any, now int64) int {
	return max(riskFreshScore(rec, now), riskHistFresh(rec, now))
}

type riskDecision struct {
	Conf, Strong, Paths int
	Tier                string
}

func riskDecisionOf(score, evidence, paths int, cfg *riskCfg) riskDecision {
	conf := int(math.Min(100, math.Max(0, math.Round(float64(score)))))
	enough := evidence >= max(1, cfg.MinEvidence) || paths >= max(2, cfg.MinPaths)
	tier := "none"
	if conf >= cfg.ActionLine && enough {
		tier = "ban"
	} else if conf >= cfg.ThrottleLine {
		tier = "throttle"
	} else if conf >= cfg.MarkLine {
		tier = "mark"
	}
	return riskDecision{Conf: conf, Strong: evidence, Paths: paths, Tier: tier}
}

// Write throttle.
var (
	riskSeenMu sync.Mutex
	riskSeen   = map[string]*riskSeenEntry{}
)

type riskSeenEntry struct {
	At    int64
	Names string
	Paths map[string]bool
}

func riskAllowWrite(key string, signals map[string]string, now int64, path string) (bool, bool) {
	riskSeenMu.Lock()
	defer riskSeenMu.Unlock()
	e := riskSeen[key]
	if e == nil || now-e.At > 600000 {
		e = &riskSeenEntry{Paths: map[string]bool{}}
		riskSeen[key] = e
	}
	names := make([]string, 0, len(signals))
	for k := range signals {
		names = append(names, k)
	}
	sort.Strings(names)
	nameStr := strings.Join(names, ",")
	sweep := false
	if path != "" && (signals["probe_path"] != "" || signals["sensitive_query"] != "" || signals["err4xx"] != "") {
		e.Paths[riskFnv(path)] = true
		if len(e.Paths) >= 8 {
			sweep = true
		} else if len(e.Paths) >= 3 {
			sweep = true
		}
	}
	allow := sweep || e.At == 0 || now-e.At >= riskWriteGapMs || e.Names != nameStr
	if allow {
		e.At = now
		e.Names = nameStr
	}
	if len(riskSeen) > 2000 {
		for k, v := range riskSeen {
			if now-v.At > 600000 {
				delete(riskSeen, k)
			}
		}
	}
	return allow, sweep
}

// FNV-1a 32-bit, base36 string (used for dedup keys and path windows).
func riskFnv(text string) string {
	h := uint32(0x811c9dc5)
	for i := 0; i < len(text); i++ {
		h ^= uint32(text[i])
		h *= 0x01000193
	}
	return strconv.FormatUint(uint64(h), 36)
}

func riskDerive(rec map[string]any, signals map[string]string, meta map[string]any) map[string]string {
	out := map[string]string{}
	now := int64(riskNum(meta["now"], float64(riskNow())))
	paths := riskMap(rec["p"])
	n := 0
	cutoff := now - 15*60000
	for _, v := range paths {
		if int64(riskNum(v, 0)) >= cutoff {
			n++
		}
	}
	if n >= 3 {
		out["multi_probe"] = fmt.Sprintf("%d 个不同路径", n)
	}
	if n >= 8 {
		out["path_sweep"] = fmt.Sprintf("%d 个不同路径", n)
	}
	types := map[string]bool{}
	for k := range signals {
		if !riskDerivedSignal(k) {
			types[k] = true
		}
	}
	for k, v := range riskMap(rec["r"]) {
		m := riskMap(v)
		if m != nil && int64(riskNum(m["last"], 0)) >= cutoff && !riskDerivedSignal(k) {
			types[k] = true
		}
	}
	if len(types) >= 4 && now-int64(riskNum(rec["cbt"], 0)) > 15*60000 {
		out["combo"] = fmt.Sprintf("%d 类信号", len(types))
		rec["cbt"] = now
	}
	if riskHistFresh(rec, now) >= 15 && now-int64(riskNum(rec["rpt"], 0)) > 15*60000 {
		out["repeat_offender"] = fmt.Sprintf("历史 %d 分", riskHistFresh(rec, now))
		rec["rpt"] = now
	}
	return out
}

func riskDerivedSignal(k string) bool {
	switch k {
	case "multi_probe", "path_sweep", "combo", "repeat_offender":
		return true
	}
	return false
}

func riskIndexItem(kind, id string, rec map[string]any, now int64) map[string]any {
	item := map[string]any{
		"k": kind, "id": id, "s": riskFreshScore(rec, now), "at": int64(riskNum(rec["at"], float64(now))),
		"h": riskInt(rec["hits"], 0), "hs": riskHistFresh(rec, now), "hat": int64(riskNum(rec["hat"], 0)),
	}
	r := map[string]any{}
	for k, v := range riskMap(rec["r"]) {
		r[k] = riskInt(riskMap(v)["n"], 0)
	}
	item["r"] = r
	hb := map[string]any{}
	for k, v := range riskMap(rec["hb"]) {
		hb[k] = riskInt(riskMap(v)["n"], 0)
	}
	item["hr"] = hb
	if ip := riskStr(rec["ip"]); ip != "" {
		item["ip"] = ip
	}
	return item
}

func riskIndexMerge(a *App, item map[string]any, now int64) {
	if a.KV == nil {
		return
	}
	key := "lic:risk:index"
	unlock := lockKVKey(key)
	defer unlock()
	doc := riskKvJson(a.KV, key)
	if doc == nil {
		doc = map[string]any{}
	}
	items := riskSlice(doc["items"])
	out := []any{}
	found := false
	for _, v := range items {
		m := riskMap(v)
		if m == nil {
			continue
		}
		if riskStr(m["k"]) == riskStr(item["k"]) && riskStr(m["id"]) == riskStr(item["id"]) {
			mCopy := item
			if riskCombinedFresh(m, now) > riskCombinedFresh(item, now) {
				mCopy = m
			}
			out = append(out, mCopy)
			found = true
		} else {
			out = append(out, m)
		}
	}
	if !found && riskCombinedFresh(item, now) >= 15 {
		out = append(out, item)
	}
	sort.SliceStable(out, func(i, j int) bool {
		mi, mj := riskMap(out[i]), riskMap(out[j])
		ci, cj := riskCombinedFresh(mi, now), riskCombinedFresh(mj, now)
		if ci != cj {
			return ci > cj
		}
		return riskInt(mi["at"], 0) > riskInt(mj["at"], 0)
	})
	if len(out) > 300 {
		out = out[:300]
	}
	doc["items"] = out
	doc["at"] = now
	riskKvSave(a.KV, key, doc)
}

func riskApply(a *App, kind, key, id string, signals map[string]string, meta map[string]any) map[string]any {
	if a.KV == nil {
		return nil
	}
	now := int64(riskNum(meta["now"], float64(riskNow())))
	path := riskStr(meta["path"])
	allow, sweep := riskAllowWrite(kind+":"+key, signals, now, path)
	if !allow {
		return nil
	}
	if sweep {
		meta["sweep"] = true
	}
	prefix := "lic:risk:d:"
	if kind != "d" {
		prefix = "lic:risk:i:"
	}
	storageKey := prefix + key
	unlock := lockKVKey(storageKey)
	defer unlock()
	rec := riskKvJson(a.KV, storageKey)
	if rec == nil {
		rec = map[string]any{"s": 0, "at": now, "r": map[string]any{}, "hits": 0}
	}
	rec["s"] = riskFreshScore(rec, now)
	derived := riskDerive(rec, signals, meta)
	all := map[string]string{}
	for k, v := range signals {
		all[k] = v
	}
	for k, v := range derived {
		all[k] = v
	}
	add := 0
	r := riskMap(rec["r"])
	if r == nil {
		r = map[string]any{}
	}
	for name, val := range all {
		w := riskWeights[name]
		if w == 0 {
			continue
		}
		add += w
		entry := riskMap(r[name])
		if entry == nil {
			entry = map[string]any{}
		}
		entry["n"] = min(999, riskInt(entry["n"], 0)+1)
		entry["w"] = w
		entry["last"] = now
		if s := riskStr(val); s != "" {
			if len(s) > 80 {
				s = s[:80]
			}
			entry["ex"] = s
		}
		r[name] = entry
	}
	rec["r"] = r
	if add == 0 && int(riskNum(rec["s"], 0)) == 0 {
		return rec
	}
	rec["s"] = int(math.Min(float64(riskScoreCap(r)), float64(math.Min(100, float64(int(riskNum(rec["s"], 0))+add)))))
	rec["at"] = now
	rec["hits"] = min(99999, riskInt(rec["hits"], 0)+1)
	if ip := riskStr(meta["ip"]); ip != "" {
		rec["ip"] = ip
	} else {
		delete(rec, "ip")
	}
	rec["_exp"] = now + riskTtlMs
	riskKvSave(a.KV, storageKey, rec)
	riskIndexMerge(a, riskIndexItem(kind, id, rec, now), now)
	return rec
}

func riskSummary(rec map[string]any, a *App) map[string]any {
	if rec == nil {
		return nil
	}
	now := riskNow()
	live := riskFreshScore(rec, now)
	hist := riskHistFresh(rec, now)
	s := max(live, hist)
	return map[string]any{
		"s": s, "level": riskLevelOf(s), "ls": live, "at": int64(riskNum(rec["at"], 0)),
		"hits": riskInt(rec["hits"], 0), "ip": riskStr(rec["ip"]), "hs": hist,
		"hat":     int64(riskNum(rec["hat"], 0)),
		"reasons": riskReasons(rec, false), "histReasons": riskHistReasons(rec, false),
	}
}

func riskReasonRows(rec map[string]any, field string) []map[string]any {
	rows := []map[string]any{}
	for k, v := range riskMap(rec[field]) {
		w, ok := riskWeights[k]
		if !ok || w == 0 {
			continue
		}
		var n int
		var last int64
		var ex string
		if m := riskMap(v); m != nil {
			n = riskInt(m["n"], 1)
			last = int64(riskNum(m["last"], 0))
			ex = riskStr(m["ex"])
		} else {
			n = riskInt(v, 1)
		}
		if n < 1 {
			n = 1
		}
		if len(ex) > 80 {
			ex = ex[:80]
		}
		label := riskLabels[k]
		if label == "" {
			label = k
		}
		rows = append(rows, map[string]any{"key": k, "label": label, "n": n, "w": w, "last": last, "ex": ex})
	}
	sort.Slice(rows, func(i, j int) bool {
		wi, wj := riskInt(rows[i]["w"], 0), riskInt(rows[j]["w"], 0)
		if wi != wj {
			return wi > wj
		}
		ni, nj := riskInt(rows[i]["n"], 0), riskInt(rows[j]["n"], 0)
		if ni != nj {
			return ni > nj
		}
		return riskStr(rows[i]["key"]) < riskStr(rows[j]["key"])
	})
	return rows
}

func riskReasons(rec map[string]any, compact bool) []any {
	out := []any{}
	for _, r := range riskReasonRows(rec, "r") {
		if compact {
			out = append(out, []any{r["key"], r["n"]})
			continue
		}
		m := map[string]any{"key": r["key"], "label": r["label"], "n": r["n"], "w": r["w"]}
		if last := int64(riskNum(r["last"], 0)); last > 0 {
			m["last"] = last
		}
		if ex := riskStr(r["ex"]); ex != "" {
			m["ex"] = ex
		}
		out = append(out, m)
	}
	return out
}

func riskHistReasons(rec map[string]any, compact bool) []any {
	src := rec
	if riskMap(rec["hb"]) == nil && riskMap(rec["hr"]) != nil {
		src = map[string]any{"hb": rec["hr"]}
	}
	out := []any{}
	for _, r := range riskReasonRows(src, "hb") {
		if compact {
			out = append(out, []any{r["key"], r["n"]})
			continue
		}
		m := map[string]any{"key": r["key"], "label": r["label"], "n": r["n"], "w": r["w"]}
		if last := int64(riskNum(r["last"], 0)); last > 0 {
			m["last"] = last
		}
		if ex := riskStr(r["ex"]); ex != "" {
			m["ex"] = ex
		}
		out = append(out, m)
	}
	return out
}

// riskObserve writes device/IP risk records from request signals.
func riskObserve(a *App, c *RequestContext, signals map[string]string, extra map[string]string, force bool) {
	if a.KV == nil {
		return
	}
	if strings.HasPrefix(c.Path, "/api/admin/") && !force {
		return
	}
	if signals == nil {
		signals = riskSignalsOf(c.R, c.URL)
	}
	all := map[string]string{}
	for k, v := range signals {
		all[k] = v
	}
	for k, v := range extra {
		all[k] = v
	}
	if len(all) == 0 {
		return
	}
	defer func() { _ = recover() }()
	now := riskNow()
	meta := map[string]any{"now": now, "ip": c.IP, "path": c.Path[:min(200, len(c.Path))]}
	device := riskDeviceIdOf(c.R)
	if device != "" {
		if rec := riskKvJson(a.KV, "lic:d:"+device); riskAlive(rec, now) {
			riskApply(a, "d", device, device, all, meta)
		}
	}
	if c.IP != "" && c.IP != "unknown" {
		key := riskIpHash(c.IP)
		riskApply(a, "i", key, c.IP, all, meta)
	}
}

func riskDeviceIdOf(r *http.Request) string {
	d := strings.TrimSpace(r.Header.Get("x-csh-did"))
	if d == "" {
		d = strings.TrimSpace(r.Header.Get("x-csh-device"))
	}
	if len(d) > 64 {
		d = d[:64]
	}
	if !riskDeviceIdOk(d) {
		return ""
	}
	return d
}

// ============================================================================
// ML model
// ============================================================================

const (
	riskModelKey  = "lic:risk:model"
	riskModelPrev = "lic:risk:model:prev"
	riskLearnKey  = "lic:risk:model:train"
	riskLearnLock = "lic:risk:learn:lock"
	riskMlFeature = "risk-request-v3"
	riskMlDimMax  = 4096
	riskMlCacheMs = 60000
	riskMlRetryMs = 300000
)

type riskMlModel struct {
	V         int
	MV        int
	Feature   string
	Dim       int
	Weights   []float64
	Bias      float64
	Threshold float64
	High      float64
	CreatedAt string
	Samples   any
	Metrics   any
	Nonzero   int
}

var (
	riskMlMu        sync.Mutex
	riskMlCached    *riskMlModel
	riskMlCachedAt  int64
	riskMlFailedAt  int64
	riskMlRuntimeOn = true
)

func riskMlHash(s string) uint32 {
	h := uint32(0x811c9dc5)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 0x01000193
	}
	return h
}

func riskMlIndex(tok string, dim int) int {
	if dim <= 0 {
		return 0
	}
	return int(riskMlHash(tok) % uint32(dim))
}

func riskMlCompile(raw map[string]any) *riskMlModel {
	if raw == nil {
		return nil
	}
	if riskInt(raw["v"], -1) != 1 || riskStr(raw["feature"]) != riskMlFeature {
		return nil
	}
	dim := int(math.Floor(riskNum(raw["dim"], 0)))
	if dim < 64 || dim > riskMlDimMax {
		return nil
	}
	weightsArr, ok := raw["weights"].([]any)
	if !ok || len(weightsArr) < 1 || len(weightsArr) > dim {
		return nil
	}
	bias, ok := raw["bias"].(float64)
	if !ok || math.IsNaN(bias) || math.IsInf(bias, 0) {
		return nil
	}
	threshold := riskNum(raw["threshold"], 0.5)
	if math.IsNaN(threshold) {
		threshold = 0.5
	}
	threshold = math.Min(0.99, math.Max(0.01, threshold))
	high := threshold + 0.15
	if v, ok := raw["high"]; ok && v != nil {
		if f, ok := v.(float64); ok && !math.IsNaN(f) && f > 0 {
			high = f
		}
	}
	high = math.Min(0.99, math.Max(threshold, high))
	weights := make([]float64, dim)
	for _, item := range weightsArr {
		pair, ok := item.([]any)
		if !ok || len(pair) != 2 {
			return nil
		}
		idx := int(math.Floor(riskNum(pair[0], -1)))
		w, ok := pair[1].(float64)
		if !ok || math.IsNaN(w) || math.IsInf(w, 0) || idx < 0 || idx >= dim {
			return nil
		}
		weights[idx] = w
	}
	nonzero := 0
	for _, w := range weights {
		if w != 0 {
			nonzero++
		}
	}
	if nonzero == 0 {
		return nil
	}
	mv := int(math.Max(1, math.Floor(riskNum(raw["mv"], 1))))
	return &riskMlModel{
		V: 1, MV: mv, Feature: riskMlFeature, Dim: dim, Weights: weights, Bias: bias,
		Threshold: threshold, High: high, CreatedAt: riskStr(raw["createdAt"]),
		Samples: raw["samples"], Metrics: raw["metrics"], Nonzero: nonzero,
	}
}

func riskMlModelLoad(a *App) *riskMlModel {
	now := riskNow()
	riskMlMu.Lock()
	defer riskMlMu.Unlock()
	if riskMlCached != nil && now-riskMlCachedAt < riskMlCacheMs {
		return riskMlCached
	}
	if riskMlCached == nil && riskMlFailedAt > 0 && now-riskMlFailedAt < riskMlRetryMs {
		return nil
	}
	if a.KV == nil {
		riskMlFailedAt = now
		return riskMlCached
	}
	s, ok := a.KV.Get(riskModelKey)
	if !ok || len(s) > 8<<20 {
		riskMlFailedAt = now
		return riskMlCached
	}
	var raw map[string]any
	if json.Unmarshal([]byte(s), &raw) != nil {
		riskMlFailedAt = now
		return riskMlCached
	}
	m := riskMlCompile(raw)
	if m == nil {
		riskMlFailedAt = now
		return riskMlCached
	}
	riskMlCached = m
	riskMlCachedAt = now
	riskMlFailedAt = 0
	return m
}

func riskMlSetCache(m *riskMlModel) {
	riskMlMu.Lock()
	riskMlCached = m
	riskMlCachedAt = riskNow()
	if m != nil {
		riskMlFailedAt = 0
	}
	riskMlMu.Unlock()
}

func riskMlModelMeta(m *riskMlModel, cachedAt int64) any {
	if m == nil {
		return map[string]any{"loaded": false, "cachedAt": cachedAt, "failedAt": riskMlFailedAt}
	}
	return map[string]any{
		"loaded": true, "mv": m.MV, "feature": m.Feature, "dim": m.Dim,
		"weights": m.Nonzero, "bias": m.Bias, "threshold": m.Threshold, "high": m.High,
		"createdAt": m.CreatedAt, "samples": m.Samples, "metrics": m.Metrics, "cachedAt": cachedAt,
	}
}

func riskMlCounts(tokens []string, dim int) map[int]float64 {
	counts := map[int]float64{}
	for _, t := range tokens {
		i := riskMlIndex(t, dim)
		if counts[i] < 3 {
			counts[i]++
		}
	}
	return counts
}

func riskMlSparseScore(m *riskMlModel, tokens []string) (map[int]float64, float64, float64) {
	counts := riskMlCounts(tokens, m.Dim)
	norm2 := 0.0
	for _, c := range counts {
		norm2 += c * c
	}
	norm := math.Sqrt(norm2)
	if norm == 0 {
		norm = 1
	}
	z := m.Bias
	for idx, w := range m.Weights {
		if w == 0 {
			continue
		}
		if c, ok := counts[idx]; ok {
			z += w * (c / norm)
		}
	}
	return counts, norm, z
}

func riskSigmoid(z float64) float64 {
	if z >= 0 {
		return 1 / (1 + math.Exp(-z))
	}
	e := math.Exp(z)
	return e / (1 + e)
}

func riskMlUaClass(ua string) string {
	u := strings.ToLower(ua)
	switch {
	case u == "":
		return "nil"
	case riskScannerUaRe.MatchString(u):
		return "scanner"
	case strings.Contains(u, "python"):
		return "python"
	case strings.Contains(u, "curl"):
		return "curl"
	case strings.Contains(u, "wget"):
		return "wget"
	case strings.Contains(u, "git"):
		return "git"
	case strings.Contains(u, "docker"):
		return "container"
	case strings.Contains(u, "npm") || strings.Contains(u, "pip"):
		return "pkg"
	case strings.Contains(u, "go-http-client"):
		return "go"
	case strings.Contains(u, "java"):
		return "java"
	case strings.Contains(u, "node"):
		return "node"
	case riskBotUaRe.MatchString(u):
		return "bot"
	case strings.Contains(u, "mobile") || strings.Contains(u, "android") || strings.Contains(u, "iphone"):
		return "browser-mobile"
	case strings.Contains(u, "mozilla"):
		return "browser-desktop"
	}
	return "other"
}

var riskMlLenEdges = []int{0, 4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768, 1024, 1536, 2048, 3072, 4096}

func riskMlLenBucket(n int, edges []int) string {
	for i := 1; i < len(edges); i++ {
		if n <= edges[i] {
			return fmt.Sprintf("%d-%d", edges[i-1], edges[i])
		}
	}
	return fmt.Sprintf(">=%d", edges[len(edges)-1])
}

func riskMlCountBucket(n int) string {
	switch {
	case n <= 0:
		return "0"
	case n == 1:
		return "1"
	case n == 2:
		return "2"
	case n <= 4:
		return "3-4"
	case n <= 8:
		return "5-8"
	case n <= 16:
		return "9-16"
	case n <= 32:
		return "17-32"
	default:
		return ">32"
	}
}

func riskMlNormSeg(seg string) string {
	s := strings.ToLower(seg)
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	v := b.String()
	if len(v) > 24 {
		return v[:24]
	}
	return v
}

func riskMlSafeExt(p string) string {
	i := strings.LastIndex(p, ".")
	if i < 0 || i == len(p)-1 {
		return "none"
	}
	e := p[i+1:]
	if len(e) > 8 {
		return "none"
	}
	for _, ch := range e {
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')) {
			return "none"
		}
	}
	return strings.ToLower(e)
}

func riskMlTokens(ev map[string]any) []string {
	service := riskStr(ev["service"])
	switch service {
	case "download", "oss", "mirror", "site":
	default:
		service = "site"
	}
	method := strings.ToUpper(riskStr(ev["method"]))
	path := riskStr(ev["path"])
	if len(path) > 512 {
		path = path[:512]
	}
	query := riskStr(ev["query"])
	if len(query) > 512 {
		query = query[:512]
	}
	tok := []string{"svc:" + service, "m:" + method, "ms:" + method + ":" + service}
	segs := strings.Split(path, "/")
	pathOnly := strings.Split(path, "?")[0]
	tok = append(tok, "plen:"+riskMlLenBucket(len(pathOnly), riskMlLenEdges), "pdepth:"+strconv.Itoa(min(12, len(segs))), "pext:"+riskMlSafeExt(pathOnly))
	if pathOnly == "/" || pathOnly == "" {
		tok = append(tok, "proot")
	}
	for _, ext := range []string{"js", "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "map", "webp", "avif"} {
		if riskMlSafeExt(pathOnly) == ext {
			tok = append(tok, "passet")
			break
		}
	}
	nonEmpty := []string{}
	for _, s := range segs {
		if s != "" {
			nonEmpty = append(nonEmpty, s)
		}
	}
	if len(nonEmpty) > 0 {
		tok = append(tok, "pfirst:"+riskMlNormSeg(nonEmpty[0]), "plast:"+riskMlNormSeg(nonEmpty[len(nonEmpty)-1]))
	}
	for _, s := range nonEmpty {
		ns := riskMlNormSeg(s)
		if ns == "api" {
			tok = append(tok, "papi")
		}
		if ns == "auth" || ns == "login" || ns == "signin" || ns == "signup" {
			tok = append(tok, "pauth")
		}
		if ns == "github" || ns == "gh" {
			tok = append(tok, "pgh")
		}
		if strings.HasPrefix(pathOnly, "/gh/") {
			tok = append(tok, "pgh2")
		}
	}
	last := ""
	if len(nonEmpty) > 0 {
		last = nonEmpty[len(nonEmpty)-1]
	}
	switch {
	case len(last) == 36 && strings.Count(last, "-") == 4:
		tok = append(tok, "puuid")
	case len(last) >= 32 && len(last) <= 128 && isHex(last):
		tok = append(tok, "phex")
	case len(last) >= 1 && len(last) <= 12 && allDigits(last):
		tok = append(tok, "pnum")
	case strings.HasPrefix(last, "."):
		tok = append(tok, "pdotfile")
	case len(last) >= 24 && hasLetterAndDigit(last):
		tok = append(tok, "prand")
	}
	if len(nonEmpty) > 0 && strings.HasPrefix(nonEmpty[0], ".") && nonEmpty[0] != ".well-known" {
		tok = append(tok, "pdotdir")
	}
	if service == "download" {
		dlType := "other"
		if strings.Contains(pathOnly, "release") {
			dlType = "release"
		} else if strings.Contains(pathOnly, "archive") || strings.Contains(pathOnly, ".zip") {
			dlType = "archive"
		} else if strings.Contains(pathOnly, "raw") {
			dlType = "raw"
		}
		tok = append(tok, "dl:"+dlType)
	}
	if service == "oss" {
		root := "other"
		for _, r := range []string{"gh-mirror", "icon", "preview", "upload", "release", "releases", "assets", "cache"} {
			if len(nonEmpty) > 0 && nonEmpty[0] == r {
				root = r
				break
			}
		}
		tok = append(tok, "okey:"+root)
	}
	q, _ := url.ParseQuery(query)
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	tok = append(tok, "qkeys:"+riskMlCountBucket(len(keys)), "qlen:"+riskMlLenBucket(len(query), riskMlLenEdges))
	for i, k := range keys {
		if i >= 8 {
			break
		}
		tok = append(tok, "qk:"+k)
	}
	for _, k := range keys {
		for _, v := range q[k] {
			l := strings.ToLower(v)
			if strings.Contains(l, "http://") || strings.Contains(l, "https://") {
				tok = append(tok, "qhttp")
			}
			if strings.Contains(l, "..") {
				tok = append(tok, "qtraversal")
			}
			if strings.Contains(l, "<script") || strings.Contains(l, "onerror=") {
				tok = append(tok, "qxss")
			}
			if len(v) > 200 {
				tok = append(tok, "qverylong")
			}
			if riskInjectRe.MatchString(query) {
				tok = append(tok, "qsens:"+k)
			}
		}
	}
	headers, _ := ev["headers"].(map[string]string)
	ua := ""
	if headers != nil {
		ua = headers["user-agent"]
	}
	tok = append(tok, "ua:"+riskMlUaClass(ua), "ualen:"+riskMlLenBucket(len(ua), riskMlLenEdges))
	host := riskStr(ev["host"])
	hostClass := "other"
	if strings.Contains(host, "classsoftwarehub") {
		hostClass = "known"
	}
	tok = append(tok, "host:"+hostClass)
	httpVer := riskStr(ev["http"])
	if httpVer != "" {
		tok = append(tok, "http:"+httpVer)
	}
	return tok
}

func isHex(s string) bool {
	for _, ch := range s {
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
			return false
		}
	}
	return len(s) > 0
}

func allDigits(s string) bool {
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return false
		}
	}
	return len(s) > 0
}

func hasLetterAndDigit(s string) bool {
	letter, digit := false, false
	for _, ch := range s {
		if (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') {
			letter = true
		}
		if ch >= '0' && ch <= '9' {
			digit = true
		}
	}
	return letter && digit
}

type riskMlAssessResult struct {
	P       float64
	Signals map[string]string
	Tokens  []string
}

func riskMlAssess(m *riskMlModel, ev map[string]any) riskMlAssessResult {
	if m == nil {
		return riskMlAssessResult{Signals: map[string]string{}}
	}
	tokens := riskMlTokens(ev)
	counts, norm, z := riskMlSparseScore(m, tokens)
	p := riskSigmoid(z)
	out := riskMlAssessResult{P: p, Signals: map[string]string{}, Tokens: tokens}
	if p < m.Threshold {
		return out
	}
	// Map feature index -> first token name, exactly like the original
	// byIndex map (riskMlAssess in [[default]].js).
	byIndex := map[int]string{}
	for _, t := range tokens {
		i := riskMlIndex(t, m.Dim)
		if _, ok := byIndex[i]; !ok {
			byIndex[i] = t
		}
	}
	type contrib struct {
		name string
		v    float64
	}
	cs := []contrib{}
	for i, c := range counts {
		if i >= 0 && i < len(m.Weights) && m.Weights[i] > 0 {
			name := byIndex[i]
			if name == "" {
				name = "#" + strconv.Itoa(i)
			}
			cs = append(cs, contrib{name, m.Weights[i] * (c / norm)})
		}
	}
	sort.Slice(cs, func(i, j int) bool { return cs[i].v > cs[j].v })
	parts := []string{}
	for i := 0; i < len(cs) && i < 3; i++ {
		parts = append(parts, cs[i].name)
	}
	ex := fmt.Sprintf("%.3f %s", p, strings.Join(parts, ","))
	if len(ex) > 80 {
		ex = ex[:80]
	}
	out.Signals["ml_anomaly"] = ex
	if p >= m.High {
		out.Signals["ml_high"] = ex
	}
	return out
}

func riskMlExplain(m *riskMlModel, ev map[string]any) map[string]any {
	tokens := riskMlTokens(ev)
	counts, norm, z := riskMlSparseScore(m, tokens)
	p := riskSigmoid(z)
	assess := riskMlAssess(m, ev)
	type contrib struct {
		Token string  `json:"token"`
		Value float64 `json:"value"`
	}
	byIndex := map[int]string{}
	for _, t := range tokens {
		i := riskMlIndex(t, m.Dim)
		if _, ok := byIndex[i]; !ok {
			byIndex[i] = t
		}
	}
	cs := []contrib{}
	for i, c := range counts {
		if i < 0 || i >= len(m.Weights) || c == 0 {
			continue
		}
		w := m.Weights[i]
		if w == 0 {
			continue
		}
		name := byIndex[i]
		if name == "" {
			name = "#" + strconv.Itoa(i)
		}
		cs = append(cs, contrib{Token: name, Value: math.Round(w*(c/norm)*1e6) / 1e6})
	}
	sort.Slice(cs, func(i, j int) bool {
		a, b := math.Abs(cs[i].Value), math.Abs(cs[j].Value)
		return a > b
	})
	if len(cs) > 12 {
		cs = cs[:12]
	}
	return map[string]any{
		"score": math.Round(p*1e6) / 1e6, "threshold": m.Threshold, "high": m.High,
		"signals": assess.Signals, "tokens": tokens, "top": cs,
	}
}

func riskMlRequestEvent(c *RequestContext) map[string]any {
	headers := map[string]string{}
	for k, vals := range c.R.Header {
		v := strings.Join(vals, ",")
		if len(v) > 1024 {
			v = v[:1024]
		}
		headers[strings.ToLower(k)] = v
	}
	path := c.URL.Path
	query := c.URL.RawQuery
	if len(path) > 512 {
		path = path[:512]
	}
	if len(query) > 512 {
		query = query[:512]
	}
	svc := riskSurfaceOf(path)
	if svc == "" {
		svc = "site"
	}
	return map[string]any{
		"service": svc, "method": c.Method, "path": path, "query": query,
		"headers": headers, "host": c.R.Host, "http": c.R.Proto,
	}
}

// ============================================================================
// Crawler verification
// ============================================================================

// UA 模式与 Node 版 crawler-guard.js 的 CRAWLER_UA_PATTERNS 保持一致（有序，首个命中生效）。
var crawlerUAPatterns = []struct {
	engine string
	re     *regexp.Regexp
}{
	{"googlebot", regexp.MustCompile(`(?i)Googlebot|Google-InspectionTool|Storebot-Google|GoogleOther`)},
	{"bingbot", regexp.MustCompile(`(?i)bingbot|BingPreview|adidxbot`)},
	{"applebot", regexp.MustCompile(`(?i)Applebot`)},
	{"baiduspider", regexp.MustCompile(`(?i)Baiduspider`)},
	{"yandexbot", regexp.MustCompile(`(?i)YandexBot|YandexImages|YandexVideo|YandexAccessibilityBot`)},
	{"sogou", regexp.MustCompile(`(?i)Sogou (web|inst|news) spider|SogouSpider`)},
	{"360spider", regexp.MustCompile(`(?i)360Spider|HaosouSpider`)},
	{"bytespider", regexp.MustCompile(`(?i)Bytespider`)},
	{"duckduckbot", regexp.MustCompile(`(?i)DuckDuckBot`)},
}

func riskCrawlerEngineOfUa(ua string) string {
	for _, rule := range crawlerUAPatterns {
		if rule.re.MatchString(ua) {
			return rule.engine
		}
	}
	return ""
}

var riskCrawlerRangesCache struct {
	sync.Mutex
	at   int64
	sets map[string][]*net.IPNet
}

func riskCrawlerRangesInvalidate() {
	riskCrawlerRangesCache.Lock()
	riskCrawlerRangesCache.sets = nil
	riskCrawlerRangesCache.at = 0
	riskCrawlerRangesCache.Unlock()
}

func riskCrawlerBuildSets(raw map[string]any) map[string][]*net.IPNet {
	sets := map[string][]*net.IPNet{}
	for eng, v := range raw {
		m := riskMap(v)
		if m == nil {
			continue
		}
		list := sets[eng]
		for _, fam := range []string{"v4", "v6"} {
			for _, item := range riskSlice(m[fam]) {
				cidr := strings.TrimSpace(riskStr(item))
				if cidr == "" {
					continue
				}
				if _, ipnet, err := net.ParseCIDR(cidr); err == nil && ipnet != nil {
					list = append(list, ipnet)
				}
			}
		}
		sets[eng] = list
	}
	return sets
}

// riskCrawlerRangesSets：内置段 + KV lic:crawler:ranges（kv 覆盖同名引擎），10 分钟缓存。
func riskCrawlerRangesSets(a *App) map[string][]*net.IPNet {
	now := riskNow()
	riskCrawlerRangesCache.Lock()
	if riskCrawlerRangesCache.sets != nil && now-riskCrawlerRangesCache.at < 10*60*1000 {
		sets := riskCrawlerRangesCache.sets
		riskCrawlerRangesCache.Unlock()
		return sets
	}
	riskCrawlerRangesCache.Unlock()

	bundled := riskBundledCrawlerRangesDoc()
	if a != nil && a.KV != nil {
		if doc := riskKvJson(a.KV, "lic:crawler:ranges"); doc != nil {
			if extra := riskMap(doc["ranges"]); extra != nil {
				for eng, v := range extra {
					bundled[eng] = v
				}
			}
		}
	}
	sets := riskCrawlerBuildSets(bundled)
	riskCrawlerRangesCache.Lock()
	riskCrawlerRangesCache.sets = sets
	riskCrawlerRangesCache.at = now
	riskCrawlerRangesCache.Unlock()
	return sets
}

// riskCrawlerStaticEngine 与 Node 版 crawlerStaticEngine 对齐：UA 对应引擎且来源 IP 命中官方段。
func riskCrawlerStaticEngine(a *App, ip, ua string) string {
	engine := riskCrawlerEngineOfUa(ua)
	if engine == "" {
		return ""
	}
	list := riskCrawlerRangesSets(a)[engine]
	if len(list) == 0 {
		return ""
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ""
	}
	for _, ipnet := range list {
		if ipnet.Contains(parsed) {
			return engine
		}
	}
	return ""
}

func riskCrawlerVerified(a *App, ip, ua string) string {
	engine := riskCrawlerEngineOfUa(ua)
	if engine == "" || ip == "" || ip == "unknown" {
		return ""
	}
	if riskCrawlerStaticEngine(a, ip, ua) != "" {
		return engine
	}
	if a.KV == nil {
		return ""
	}
	rec := riskKvJson(a.KV, "crawl:verified:"+riskIpHash(ip))
	if rec != nil && riskStr(rec["engine"]) == engine && riskAlive(rec, riskNow()) {
		return engine
	}
	return ""
}

func riskCrawlerVerifiedPut(a *App, ip, engine string, verified bool, by string) {
	if a.KV == nil || ip == "" || ip == "unknown" {
		return
	}
	key := "crawl:verified:" + riskIpHash(ip)
	if !verified {
		riskKvDelete(a.KV, key)
		return
	}
	now := riskNow()
	riskKvSave(a.KV, key, map[string]any{
		"engine": engine[:min(24, len(engine))], "at": now, "by": by[:min(32, len(by))], "_exp": now + 7*86400000,
	})
}

func riskAuditItems(kv riskKvStore, limit int) []any {
	out := []any{}
	if kv == nil || limit <= 0 {
		return out
	}
	if arr, ok := riskKvAny(kv, "cfg:audit").([]any); ok {
		for i, v := range arr {
			if i >= limit {
				break
			}
			out = append(out, v)
		}
		return out
	}
	if doc := riskKvJson(kv, "cfg:audit"); doc != nil {
		items := riskSlice(doc["items"])
		for i, v := range items {
			if i >= limit {
				break
			}
			out = append(out, v)
		}
	}
	return out
}

func riskAudit(a *App, action string, detail any) {
	if a.KV == nil {
		return
	}
	now := riskNow()
	item := map[string]any{"at": now, "by": riskAdmUser(a), "act": action[:min(40, len(action))]}
	if d, ok := detail.(map[string]any); ok {
		item["detail"] = d
	} else {
		item["detail"] = map[string]any{"text": riskStr(detail)[:min(240, len(riskStr(detail)))]}
	}
	unlock := lockKVKey("cfg:audit")
	defer unlock()
	items := riskAuditItems(a.KV, 300)
	items = append([]any{item}, items...)
	if len(items) > 300 {
		items = items[:300]
	}
	riskKvSave(a.KV, "cfg:audit", items)
}

// ============================================================================
// IP trust
// ============================================================================

func riskIpTrustSet(a *App, ip string, hours int, by, reason string) int64 {
	if a.KV == nil || ip == "" || ip == "unknown" || !riskValidIp(ip) {
		return 0
	}
	if hours < 0 {
		hours = 0
	}
	if hours > 168 {
		hours = 168
	}
	now := riskNow()
	hash := riskIpHash(ip)
	until := now + int64(hours)*3600000
	if hours == 0 {
		until = now + 365*86400000
	}
	rec := map[string]any{
		"ip": ip, "at": now, "until": until, "hours": hours,
		"by": by[:min(32, len(by))], "reason": reason[:min(80, len(reason))], "_exp": until + 86400000,
	}
	riskKvSave(a.KV, "lic:risk:trust:"+hash, rec)
	// index
	unlockIdx := lockKVKey("lic:risk:trust:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:risk:trust:idx")
	items := []any{}
	if idx != nil {
		items = riskSlice(idx["items"])
	}
	items = append([]any{map[string]any{"ip": ip, "at": now, "until": until, "by": by, "reason": reason, "h": hash}}, items...)
	// prune dead, cap 300
	live := []any{}
	for _, v := range items {
		m := riskMap(v)
		if m != nil && int64(riskNum(m["until"], 0)) > now {
			live = append(live, m)
		}
	}
	if len(live) > 300 {
		live = live[:300]
	}
	riskKvSave(a.KV, "lic:risk:trust:idx", map[string]any{"items": live})
	return until
}

func riskIpTrusted(a *App, ip string) bool {
	if a.KV == nil || ip == "" || ip == "unknown" {
		return false
	}
	rec := riskKvJson(a.KV, "lic:risk:trust:"+riskIpHash(ip))
	return rec != nil && int64(riskNum(rec["until"], 0)) > riskNow()
}

func riskIpTrustClear(a *App, ip string) bool {
	if a.KV == nil || ip == "" {
		return false
	}
	hash := riskIpHash(ip)
	had := riskKvJson(a.KV, "lic:risk:trust:"+hash) != nil
	riskKvDelete(a.KV, "lic:risk:trust:"+hash)
	unlockIdx := lockKVKey("lic:risk:trust:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:risk:trust:idx")
	if idx != nil {
		items := []any{}
		for _, v := range riskSlice(idx["items"]) {
			m := riskMap(v)
			if m != nil && riskStr(m["h"]) != hash {
				items = append(items, m)
			}
		}
		idx["items"] = items
		riskKvSave(a.KV, "lic:risk:trust:idx", idx)
	}
	return had
}

func riskIpTrustList(a *App) []any {
	now := riskNow()
	out := []any{}
	if a.KV == nil {
		return out
	}
	for _, v := range riskSlice(riskKvJson(a.KV, "lic:risk:trust:idx")["items"]) {
		m := riskMap(v)
		if m != nil && int64(riskNum(m["until"], 0)) > now {
			out = append(out, m)
		}
	}
	return out
}

// ============================================================================
// IP ban
// ============================================================================

type riskBanOpts struct {
	Manual   bool
	Minutes  int
	FixedMin int
	Score    int
	Signals  []string
	Reason   string
	Src      string
	By       string
	Devices  []string
	Audit    bool
}

var (
	riskBanCacheMu  sync.Mutex
	riskBanCacheAt  int64
	riskBanCacheRec map[string]any
)

func riskIpBanActive(rec map[string]any, now int64) bool {
	u := int64(riskNum(rec["until"], 0))
	return u == 0 || u > now
}

func riskIpBanApply(a *App, ip string, opts riskBanOpts, cfg *riskCfg) map[string]any {
	if ip == "" || ip == "unknown" {
		return nil
	}
	if riskIpAllowlisted(ip, cfg.Allow) {
		return map[string]any{"skipped": "allow", "ip": ip}
	}
	if !opts.Manual && cfg.TrustHours > 0 && riskIpTrusted(a, ip) {
		return map[string]any{"skipped": "trust", "ip": ip}
	}
	if a.KV == nil {
		return nil
	}
	now := riskNow()
	hash := riskIpHash(ip)
	key := "lic:banip:" + hash
	unlockKey := lockKVKey(key)
	defer unlockKey()
	prev := riskKvJson(a.KV, key)
	lv := 0
	if prev != nil && now-int64(riskNum(prev["at"], 0)) < 7*86400000 {
		lv = min(3, riskInt(prev["lv"], 0)+1)
	}
	minutes := 0
	if opts.Manual {
		minutes = max(0, opts.Minutes)
	} else if opts.FixedMin > 0 {
		minutes = min(1440, opts.FixedMin)
	} else {
		factor := int(math.Pow(3, float64(min(2, max(0, lv)))))
		minutes = max(1, min(cfg.MaxMin, int(math.Round(float64(cfg.BaseMin)*float64(factor)))))
	}
	var until int64
	if opts.Manual && minutes == 0 {
		until = 0
	} else {
		until = now + int64(max(1, minutes))*60000
	}
	reason := riskStr(opts.Reason)
	if len(reason) > 80 {
		reason = reason[:80]
	}
	src := riskStr(opts.Src)
	if len(src) > 12 {
		src = src[:12]
	}
	by := riskStr(opts.By)
	if by == "" {
		by = "auto"
	}
	if len(by) > 32 {
		by = by[:32]
	}
	sigs := []any{}
	for _, s := range opts.Signals {
		if len(s) > 32 {
			s = s[:32]
		}
		sigs = append(sigs, s)
		if len(sigs) == 8 {
			break
		}
	}
	devs := []any{}
	for _, d := range opts.Devices {
		if len(d) > 8 {
			d = d[len(d)-8:]
		}
		devs = append(devs, d)
		if len(devs) == 4 {
			break
		}
	}
	rec := map[string]any{
		"at": now, "until": until, "ip": ip, "reason": reason,
		"s":   int(math.Min(100, math.Max(0, math.Round(float64(opts.Score))))),
		"sig": sigs, "lv": lv, "src": src, "by": by, "dev": devs,
	}
	if until > 0 {
		rec["_exp"] = until + 7*86400000
	}
	riskKvSave(a.KV, key, rec)
	// index
	unlockIdx := lockKVKey("lic:banip:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:banip:idx")
	items := []any{}
	if idx != nil {
		items = riskSlice(idx["items"])
	}
	found := false
	for _, v := range items {
		m := riskMap(v)
		if m != nil && riskStr(m["ip"]) == ip {
			for k, val := range map[string]any{"at": now, "until": until, "reason": reason, "s": rec["s"], "src": src, "lv": lv, "by": by, "dev": devs, "rev": nil} {
				if val == nil {
					delete(m, k)
				} else {
					m[k] = val
				}
			}
			found = true
			break
		}
	}
	if !found {
		items = append([]any{map[string]any{"ip": ip, "at": now, "until": until, "reason": reason, "s": rec["s"], "src": src, "lv": lv, "by": by, "dev": devs}}, items...)
	}
	live := []any{}
	for _, v := range items {
		m := riskMap(v)
		if m == nil {
			continue
		}
		if u := int64(riskNum(m["until"], 0)); u > 0 && now-u > 7*86400000 {
			continue
		}
		live = append(live, m)
	}
	if len(live) > 300 {
		live = live[:300]
	}
	riskKvSave(a.KV, "lic:banip:idx", map[string]any{"items": live})
	riskBanIdxInvalidate()
	riskBanCacheMu.Lock()
	riskBanCacheRec = rec
	riskBanCacheAt = now
	riskBanCacheMu.Unlock()
	if opts.Audit {
		riskAudit(a, "ip_ban", map[string]any{"ip": ip, "reason": reason, "until": until})
	}
	return rec
}

func riskIpBanClear(a *App, ip string, by string) bool {
	if a.KV == nil || ip == "" {
		return false
	}
	now := riskNow()
	hash := riskIpHash(ip)
	key := "lic:banip:" + hash
	rec := riskKvJson(a.KV, key)
	riskKvDelete(a.KV, key)
	riskBanCacheMu.Lock()
	if riskBanCacheRec != nil && riskStr(riskBanCacheRec["ip"]) == ip {
		riskBanCacheRec = nil
	}
	riskBanCacheMu.Unlock()
	unlockIdx := lockKVKey("lic:banip:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:banip:idx")
	if idx != nil {
		for _, v := range riskSlice(idx["items"]) {
			m := riskMap(v)
			if m != nil && riskStr(m["ip"]) == ip {
				m["rev"] = now
				m["until"] = now
			}
		}
		riskKvSave(a.KV, "lic:banip:idx", idx)
		riskBanIdxInvalidate()
	}
	if rec != nil {
		riskAudit(a, "ip_unban", map[string]any{"ip": ip, "by": by})
	}
	return rec != nil
}

func riskIpBanResponse(c *RequestContext, rec map[string]any) {
	until := int64(riskNum(rec["until"], 0))
	msg := "该来源已被限制访问。"
	headers := map[string]string{}
	if until > 0 {
		msg = fmt.Sprintf("该来源已被临时限制，请 %s 后再试。", riskHtmlTime(until))
		headers["Retry-After"] = strconv.FormatInt(max(1, (until-riskNow())/1000+1), 10)
	}
	c.W.Header().Set("content-type", "application/json")
	for k, v := range c.App.corsHeaders(c.R) {
		c.W.Header().Set(k, v)
	}
	for k, v := range headers {
		c.W.Header().Set(k, v)
	}
	c.W.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(c.W).Encode(map[string]any{
		"error": msg, "code": "csh_ip_restricted", "until": until,
		"reason": riskStr(rec["reason"]),
	})
}

var (
	riskBanIdxMu         sync.Mutex
	riskBanIdxAt         int64
	riskBanIdxItemsCache []any
)

func riskBanIdxCached(a *App) []any {
	if a == nil || a.KV == nil {
		return nil
	}
	now := riskNow()
	riskBanIdxMu.Lock()
	if riskBanIdxAt > 0 && now-riskBanIdxAt < 2000 {
		items := riskBanIdxItemsCache
		riskBanIdxMu.Unlock()
		return items
	}
	riskBanIdxMu.Unlock()
	items := riskSlice(riskKvJson(a.KV, "lic:banip:idx")["items"])
	riskBanIdxMu.Lock()
	riskBanIdxAt = now
	riskBanIdxItemsCache = items
	riskBanIdxMu.Unlock()
	return items
}

func riskBanIdxInvalidate() {
	riskBanIdxMu.Lock()
	riskBanIdxAt = 0
	riskBanIdxItemsCache = nil
	riskBanIdxMu.Unlock()
}

func riskIpGuard(c *RequestContext, info map[string]any, signals map[string]string, cfg *riskCfg) bool {
	ip := c.IP
	if ip == "" || ip == "unknown" || riskIpAllowlisted(ip, cfg.Allow) {
		return false
	}
	// Subnet ban check from index.
	if a := c.App; a.KV != nil {
		cidr := riskSubnetOf(ip)
		for _, v := range riskBanIdxCached(a) {
			m := riskMap(v)
			if m == nil || riskStr(m["ip"]) != cidr {
				continue
			}
			if riskNum(m["rev"], 0) == 0 && riskIpBanActive(m, riskNow()) {
				info["ip_banned"] = "subnet:" + strconv.FormatInt(int64(riskNum(m["until"], 0)), 10)
				riskIpBanResponse(c, m)
				return true
			}
		}
		// Direct IP ban. Skip KV read on cold non-sensitive traffic.
		sensitive := riskDeviceIdOf(c.R) != "" || riskDeviceRequired[c.Path] ||
			riskSurfaceOf(c.Path) == "download" || riskSurfaceOf(c.Path) == "oss" || riskSurfaceOf(c.Path) == "mirror"
		if len(signals) > 0 || sensitive {
			rec := riskKvJson(a.KV, "lic:banip:"+riskIpHash(ip))
			if rec != nil && riskIpBanActive(rec, riskNow()) {
				info["ip_banned"] = riskStr(rec["src"]) + ":" + strconv.FormatInt(int64(riskNum(rec["until"], 0)), 10)
				riskIpBanResponse(c, rec)
				return true
			}
		}
	}
	return false
}

// ============================================================================
// Honeypot
// ============================================================================

func riskHpHit(a *App, ip string, opts map[string]any) map[string]any {
	if a.KV == nil {
		return nil
	}
	now := riskNow()
	key := "lic:risk:hp:" + riskIpHash(ip)
	unlockKey := lockKVKey(key)
	defer unlockKey()
	rec := riskKvJson(a.KV, key)
	hits := 0
	first := now
	last := now
	if rec != nil {
		hits = riskInt(rec["hits"], 0)
		first = int64(riskNum(rec["first"], float64(now)))
		last = int64(riskNum(rec["last"], float64(now)))
	}
	hits += int(riskNum(opts["hits"], 1))
	if hits < 1 {
		hits = 1
	}
	if int64(riskNum(opts["at"], float64(now))) > last {
		last = int64(riskNum(opts["at"], float64(now)))
	}
	until := last + 3*86400000
	rec = map[string]any{"ip": ip, "hits": hits, "first": first, "last": last, "until": until, "_exp": until}
	riskKvSave(a.KV, key, rec)
	unlockIdx := lockKVKey("lic:risk:hp:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:risk:hp:idx")
	items := []any{}
	if idx != nil {
		items = riskSlice(idx["items"])
	}
	found := false
	for _, v := range items {
		m := riskMap(v)
		if m != nil && riskStr(m["ip"]) == ip {
			m["hits"] = hits
			m["until"] = until
			m["last"] = last
			found = true
			break
		}
	}
	if !found {
		items = append([]any{map[string]any{"h": riskIpHash(ip), "ip": ip, "hits": hits, "until": until, "last": last}}, items...)
	}
	live := []any{}
	for _, v := range items {
		m := riskMap(v)
		if m != nil && int64(riskNum(m["until"], 0)) > now {
			live = append(live, m)
		}
	}
	if len(live) > 2000 {
		live = live[:2000]
	}
	riskKvSave(a.KV, "lic:risk:hp:idx", map[string]any{"items": live})
	return rec
}

func riskHpGet(a *App, ip string) map[string]any {
	if a.KV == nil || ip == "" || ip == "unknown" {
		return nil
	}
	rec := riskKvJson(a.KV, "lic:risk:hp:"+riskIpHash(ip))
	if rec == nil || int64(riskNum(rec["until"], 0)) <= riskNow() {
		return nil
	}
	return rec
}

func riskHpBonus(a *App, hits int) int {
	per := int(riskEnvNum(a.Cfg, "CSH_HP_SCORE_PER", 6, 0, 100))
	ceiling := int(riskEnvNum(a.Cfg, "CSH_HP_SCORE_MAX", 36, 0, 100))
	return min(ceiling, per*max(1, hits))
}

// ============================================================================
// Attacker reputation
// ============================================================================

var riskRepWeights = map[string]int{
	"hp": 8, "decoy": 10, "cred": 14, "reuse": 24, "sshfail": 4,
	"sshaccept": 10, "ml": 15, "ban": 10, "subnet": 20, "report": 3,
}

const riskRepKeepMs = int64(30 * 86400000)
const riskRepHalfMs = float64(24 * 3600000)
const riskRepMax = 400.0

func riskRepDecay(score float64, dtMs int64) float64 {
	if score <= 0 {
		return 0
	}
	if dtMs < 0 {
		dtMs = 0
	}
	return score * math.Pow(0.5, float64(dtMs)/riskRepHalfMs)
}

func riskRepIndexPut(a *App, hash string, rec map[string]any, now int64) {
	unlockIdx := lockKVKey("lic:risk:rep:idx")
	defer unlockIdx()
	idx := riskKvJson(a.KV, "lic:risk:rep:idx")
	keep := []any{}
	if idx != nil {
		for _, v := range riskSlice(idx["items"]) {
			m := riskMap(v)
			if m == nil {
				continue
			}
			if int64(riskNum(m["at"], 0)) > now-riskRepKeepMs {
				keep = append(keep, m)
			}
		}
	}
	kinds := map[string]any{}
	count := 0
	for k, v := range riskMap(rec["kinds"]) {
		if count >= 6 {
			break
		}
		kinds[k] = v
		count++
	}
	item := map[string]any{
		"h": hash, "ip": riskStr(rec["ip"]), "s": riskNum(rec["s"], 0), "at": int64(riskNum(rec["at"], 0)),
		"n": riskInt(rec["n"], 0), "lv": riskRepLevel(riskNum(rec["s"], 0)), "k": kinds,
	}
	replaced := false
	for i, v := range keep {
		m := riskMap(v)
		if m == nil {
			continue
		}
		if riskStr(m["h"]) == hash || riskStr(m["ip"]) == riskStr(rec["ip"]) {
			keep[i] = item
			replaced = true
			break
		}
	}
	if !replaced {
		keep = append([]any{item}, keep...)
	}
	sort.SliceStable(keep, func(i, j int) bool {
		return riskNum(riskMap(keep[i])["s"], 0) > riskNum(riskMap(keep[j])["s"], 0)
	})
	if len(keep) > 500 {
		keep = keep[:500]
	}
	riskKvSave(a.KV, "lic:risk:rep:idx", map[string]any{"at": now, "items": keep})
}

func riskRepAdd(a *App, ip string, weight int, kind string) {
	if a.KV == nil || ip == "" || ip == "unknown" || riskInPrivateNet(ip) {
		return
	}
	w := float64(weight)
	if w < 0 {
		w = 0
	}
	if w > 100 {
		w = 100
	}
	if w == 0 {
		return
	}
	now := riskNow()
	hash := riskIpHash(ip)
	key := "lic:risk:rep:" + hash
	unlockKey := lockKVKey(key)
	defer unlockKey()
	rec := riskKvJson(a.KV, key)
	base := 0.0
	kinds := map[string]any{}
	n := 0
	prevScore := 0.0
	if rec != nil {
		prevScore = riskNum(rec["s"], 0)
		base = riskRepDecay(prevScore, now-int64(riskNum(rec["at"], float64(now))))
		for k, v := range riskMap(rec["kinds"]) {
			kinds[k] = v
		}
		n = riskInt(rec["n"], 0)
	}
	s := math.Round(math.Min(riskRepMax, base+w)*10) / 10
	k := riskStr(kind)
	if k == "" {
		k = "event"
	}
	if len(k) > 12 {
		k = k[:12]
	}
	kn := riskInt(kinds[k], 0) + 1
	if kn > 9999 {
		kn = 9999
	}
	kinds[k] = kn
	n++
	newRec := map[string]any{"ip": ip, "s": s, "at": now, "n": n, "kinds": kinds, "_exp": now + riskRepKeepMs}
	riskKvSave(a.KV, key, newRec)
	if n <= 3 || n%5 == 0 || (prevScore < 30 && s >= 30) || (prevScore < 60 && s >= 60) {
		riskRepIndexPut(a, hash, newRec, now)
	}
}

func riskRepLevel(s float64) string {
	if s >= 80 {
		return "critical"
	}
	if s >= 60 {
		return "high"
	}
	if s >= 30 {
		return "watch"
	}
	return "low"
}

// ============================================================================
// Live ML verdict & license guard
// ============================================================================

var (
	riskMlNoteMu sync.Mutex
	riskMlNotes  = map[string]*riskMlNoteEntry{}
)

type riskMlNoteEntry struct {
	At    int64
	N     int
	Paths map[string]bool
}

func riskMlNote(ip, path string, now int64) (int, int) {
	riskMlNoteMu.Lock()
	defer riskMlNoteMu.Unlock()
	e := riskMlNotes[ip]
	if e == nil || now-e.At > 600000 {
		e = &riskMlNoteEntry{Paths: map[string]bool{}}
		riskMlNotes[ip] = e
	}
	e.At = now
	if !e.Paths[path] {
		e.Paths[path] = true
	}
	e.N++
	if len(riskMlNotes) > 2000 {
		for k, v := range riskMlNotes {
			if now-v.At > 600000 {
				delete(riskMlNotes, k)
			}
		}
	}
	return e.N, len(e.Paths)
}

func riskLiveVerdict(c *RequestContext, signals map[string]string, model *riskMlModel, score float64, cfg *riskCfg) map[string]any {
	if !cfg.On || model == nil || c.IP == "" || c.IP == "unknown" || riskIpAllowlisted(c.IP, cfg.Allow) || score < model.High {
		return nil
	}
	strong := []string{}
	for _, k := range riskAutobanStrong {
		if signals[k] != "" {
			strong = append(strong, k)
		}
	}
	actP := math.Max(model.High, cfg.MlAct)
	minStrong := max(1, cfg.MinEvidence-1)
	scoreInt := int(math.Round(score * 100))
	if score >= actP && len(strong) >= minStrong {
		if len(strong) > 3 {
			strong = strong[:3]
		}
		return map[string]any{
			"ip": c.IP, "reason": "ml+" + strings.Join(strong, "+"), "score": scoreInt,
			"signals": append(append([]string{}, strong...), "ml_high"),
		}
	}
	if len(strong) >= 1 {
		n, paths := riskMlNote(c.IP, c.Path, riskNow())
		if n >= max(1, cfg.MinHits) && paths >= max(2, cfg.MinPaths) {
			return map[string]any{
				"ip": c.IP, "reason": fmt.Sprintf("ml_repeat %d/%d", n, paths), "score": scoreInt,
				"signals": []string{"ml_high", "ml_repeat"},
			}
		}
	}
	return nil
}

var licGatedPrefixes = []string{"/api/submit", "/api/echocave", "/api/feedback", "/api/oss-sign", "/api/announce/"}

func riskLicenseGuard(c *RequestContext) (bool, map[string]string, bool) {
	matched := false
	for _, p := range licGatedPrefixes {
		if c.Path == p || strings.HasPrefix(c.Path, p) {
			matched = true
			break
		}
	}
	if !matched {
		return false, nil, false
	}
	device := strings.TrimSpace(c.R.Header.Get("x-csh-device"))
	if device == "" {
		device = strings.TrimSpace(c.R.Header.Get("x-csh-did"))
	}
	if len(device) > 64 {
		device = device[:64]
	}
	build := strings.TrimSpace(c.R.Header.Get("x-csh-build"))
	signature := strings.TrimSpace(c.R.Header.Get("x-csh-sig"))
	if device != "" {
		if ban := riskLicBanInfo(c.App.KV, device); ban != nil {
			c.App.jsonResponse(c, http.StatusForbidden, map[string]any{
				"error": riskLicBanMessage(ban), "code": "csh_device_banned",
				"until": int64(riskNum(ban["until"], 0)),
			})
			return true, nil, false
		}
	}
	if secret := riskLicSecret(c.App); secret != "" && device != "" {
		token := strings.TrimSpace(c.R.Header.Get("x-csh-lic"))
		if riskLicVerifyToken(c.App, token, device) != nil {
			return false, nil, false
		}
	}
	if build != "" && riskLicVerifyBuild(c.App, build, signature) {
		if riskLicSecret(c.App) != "" && device != "" {
			officialDays := int(riskEnvNum(c.App.Cfg, "CSH_LICENSE_DAYS", 30, 1, 36500))
			if v := riskSetting(riskSettingsOf(c.App), "licOfficialDays", ""); riskStr(v) != "" {
				officialDays = max(1, riskInt(v, officialDays))
			}
			token, payload := riskLicIssueToken(c.App, device, "official", officialDays)
			return false, map[string]string{
				"X-CSH-Lic": token, "X-CSH-Lic-Exp": strconv.FormatInt(payload.E, 10),
			}, false
		}
		return false, nil, false
	}
	// Browser / legacy exemptions.
	if riskLicBrowserAllowed(c) || (build == "" && riskLicLegacyOpen(c.App)) {
		return false, nil, false
	}
	if !riskLicEnforce(c.App) {
		return false, nil, false
	}
	c.App.jsonResponse(c, http.StatusForbidden, map[string]any{
		"error": "您使用的 ClassSoftwareHub 不是正版，请输入激活码激活。", "code": "csh_license_required",
	})
	return true, nil, false
}

var scriptUaRe = regexp.MustCompile(`(?i)curl|wget|python|httpx|httpie|aiohttp|okhttp|go-http-client|java/|libwww|node-fetch|undici|axios|powershell|postmanruntime|insomnia|scrapy|guzzle|restsharp`)

func riskLicBrowserAllowed(c *RequestContext) bool {
	mode := c.R.Header.Get("sec-fetch-mode")
	if mode == "" {
		return false
	}
	S := riskSettingsOf(c.App)
	strict := true
	if v, ok := S["licBrowserStrict"]; ok && v != nil {
		strict = riskStr(v) != "false"
	}
	if strict {
		site := c.R.Header.Get("sec-fetch-site")
		if site != "same-origin" && site != "same-site" && site != "cross-site" {
			return false
		}
		dest := c.R.Header.Get("sec-fetch-dest")
		if dest != "" && dest != "empty" {
			return false
		}
		ua := c.R.Header.Get("user-agent")
		if len(ua) < 12 || scriptUaRe.MatchString(ua) {
			return false
		}
	}
	raw := c.R.Header.Get("origin")
	if raw == "" {
		raw = c.R.Header.Get("referer")
	}
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	origins := c.App.Cfg.CSV("CSH_LIC_BROWSER_ORIGINS", "")
	for _, o := range origins {
		o = strings.ToLower(strings.TrimSpace(o))
		if o == "" {
			continue
		}
		if host == o || strings.HasSuffix(host, "."+o) {
			return true
		}
	}
	return false
}

func riskLicLegacyOpen(a *App) bool {
	now := riskNow()
	S := riskSettingsOf(a)
	v := riskSetting(S, "licLegacyUntil", a.Cfg.Get("CSH_LIC_LEGACY_UNTIL", ""))
	t, err := time.Parse(time.RFC3339, riskStr(v))
	if err == nil && now < t.UnixMilli() {
		return true
	}
	return false
}

func riskLicEnforce(a *App) bool {
	S := riskSettingsOf(a)
	if v, ok := S["licEnforce"]; ok && v != nil {
		if b, ok := v.(bool); ok {
			return b
		}
		s := strings.ToLower(riskStr(v))
		if s == "true" || s == "1" {
			return true
		}
		if s == "false" || s == "0" {
			if at, ok := S["licEnforceAt"]; ok {
				if t, err := time.Parse(time.RFC3339, riskStr(at)); err == nil {
					return riskNow() >= t.UnixMilli()
				}
			}
			return false
		}
	}
	if strings.EqualFold(a.Cfg.Get("CSH_LIC_ENFORCE", ""), "true") {
		return true
	}
	if at := a.Cfg.Get("CSH_LIC_ENFORCE_AT", ""); at != "" {
		if t, err := time.Parse(time.RFC3339, at); err == nil {
			return riskNow() >= t.UnixMilli()
		}
	}
	return false
}

// ============================================================================
// deviceGuard
// ============================================================================

func riskDeviceGuard(c *RequestContext, info map[string]any, S map[string]any) bool {
	if !strings.HasPrefix(c.Path, "/api/") || strings.HasPrefix(c.Path, "/api/admin/") {
		return false
	}
	device := riskDeviceIdOf(c.R)
	if device == "" {
		return false
	}
	if ban := riskLicBanInfo(c.App.KV, device); ban != nil {
		riskRepLogEvent(c.App.KV, device, map[string]any{"kind": "banned", "path": c.Path})
		info["banned_hit"] = "1"
		c.App.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
			"error": riskLicBanMessage(ban), "code": "csh_device_banned",
			"until": int64(riskNum(ban["until"], 0)),
		})
		return true
	}
	tier := riskRepTierOf(c.Path, S)
	if tier == nil {
		return false
	}
	chk := riskRepCheck(c.App.KV, device, tier, c.Path, S)
	if chk.OK {
		if chk.Burst {
			info["burst"] = fmt.Sprintf("%s:%d/%d", c.Path, chk.Used, chk.Limit)
		}
		return false
	}
	riskRepLogEvent(c.App.KV, device, map[string]any{"kind": "rate_limited", "path": c.Path, "scope": chk.Scope, "used": chk.Used, "limit": chk.Limit})
	info["rate_limited"] = fmt.Sprintf("%s:%s:%d/%d", c.Path, chk.Scope, chk.Used, chk.Limit)
	msg := fmt.Sprintf("今天的请求次数已达上限（%d 次），请明天再试。", chk.Limit)
	if chk.Scope == "minute" {
		msg = fmt.Sprintf("请求过于频繁（每分钟最多 %d 次），请稍后再试。", chk.Limit)
	}
	c.App.jsonResponse(c, http.StatusTooManyRequests, map[string]any{
		"error": msg, "code": "csh_device_rate_limited",
		"scope": chk.Scope, "limit": chk.Limit, "used": chk.Used,
	})
	return true
}

// ============================================================================
// runGuards — workerFetch middleware chain for client APIs
// ============================================================================

func (a *App) runGuards(c *RequestContext) bool {
	if !strings.HasPrefix(c.Path, "/api/") || strings.HasPrefix(c.Path, "/api/admin/") {
		return false
	}
	isClient := !strings.HasPrefix(c.Path, "/api/admin/")
	if !isClient {
		return false
	}
	info := map[string]any{}
	S := riskSettingsOf(a)
	cfg := riskAutoBanCfg(a, S)
	preRisk := riskSignalsOf(c.R, c.URL)

	// Crawler verification bypasses all client risk gates.
	if riskCrawlerVerified(a, c.IP, c.R.Header.Get("user-agent")) != "" {
		return false
	}

	if c.App.KV == nil {
		return false
	}

	hpRec := riskHpGet(a, c.IP)
	model := riskMlModelLoad(a)
	mlScore := 0.0
	mlSignals := map[string]string{}
	if cfg.MlOn && model != nil {
		assess := riskMlAssess(model, riskMlRequestEvent(c))
		mlScore = assess.P
		for k, v := range assess.Signals {
			mlSignals[k] = v
		}
		if hpRec != nil && c.R.Header.Get("user-agent") != "" {
			mlScore = math.Min(1, mlScore+float64(riskHpBonus(a, riskInt(hpRec["hits"], 1)))/100)
			mlSignals["honeypot_hits"] = strconv.Itoa(riskInt(hpRec["hits"], 1))
		}
		if mlScore >= model.High {
			_, _ = riskMlNote(c.IP, c.Path, riskNow())
			mlSignals["ml_repeat"] = "1"
		}
	}

	// 11. deviceGuard.
	if riskDeviceGuard(c, info, S) {
		return true
	}
	// 12. IP / subnet ban.
	if riskIpGuard(c, info, preRisk, cfg) {
		return true
	}
	// 13. Honeypot preblacklist.
	if hpRec != nil && c.R.Header.Get("user-agent") == "" && cfg.On {
		opts := riskBanOpts{
			Score: 100, Reason: fmt.Sprintf("honeypot-preban:%d次:no-ua", riskInt(hpRec["hits"], 1)),
			Src: "honeypot", Signals: []string{"honeypot_hits"}, Audit: true,
		}
		rec := riskIpBanApply(a, c.IP, opts, cfg)
		if rec != nil && rec["skipped"] == nil {
			liveSignals := map[string]string{}
			for k, v := range preRisk {
				liveSignals[k] = v
			}
			for k, v := range mlSignals {
				liveSignals[k] = v
			}
			riskObserve(a, c, liveSignals, infoToSignals(info), false)
			riskIpBanResponse(c, rec)
			return true
		}
		// 允许名单等跳过封禁时继续放行，不吞请求。
	}
	// 14. HP netban: net observe/evaluate is best-effort, do not block on error.
	if hpRec != nil && cfg.NetOn {
		// no in-memory net aggregation persisted across restarts in this port;
		// reputation is still recorded.
		riskRepAdd(a, c.IP, riskRepWeights["hp"], "hp")
	}
	// 15. Live ML verdict.
	if hpRec == nil && cfg.On && model != nil {
		liveSignals := map[string]string{}
		for k, v := range preRisk {
			liveSignals[k] = v
		}
		for k, v := range mlSignals {
			liveSignals[k] = v
		}
		if verdict := riskLiveVerdict(c, liveSignals, model, mlScore, cfg); verdict != nil {
			sigs, _ := verdict["signals"].([]string)
			rec := riskIpBanApply(a, c.IP, riskBanOpts{
				Score: riskInt(verdict["score"], 100), Reason: riskStr(verdict["reason"]),
				Src: "ml", Signals: sigs, Audit: true,
			}, cfg)
			riskObserve(a, c, liveSignals, infoToSignals(info), false)
			if rec != nil && rec["skipped"] == nil {
				riskIpBanResponse(c, rec)
				return true
			}
			// 允许名单等跳过封禁时继续放行，不吞请求。
		}
	}
	// 16. License guard.
	if handled, headers, _ := riskLicenseGuard(c); handled {
		return true
	} else if len(headers) > 0 {
		for k, v := range headers {
			c.R.Header.Set(k, v)
		}
	}
	// recordRisk()
	liveSignals := map[string]string{}
	for k, v := range preRisk {
		liveSignals[k] = v
	}
	for k, v := range mlSignals {
		liveSignals[k] = v
	}
	riskObserve(a, c, liveSignals, infoToSignals(info), false)
	_ = rand.Int() // keep math/rand imported for compatibility with future jitter
	return false
}

func infoToSignals(info map[string]any) map[string]string {
	out := map[string]string{}
	for k, v := range info {
		if v != nil {
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

// Keep hmac/hex imported for potential extension of helpers in this file.
var _ = hmac.Equal
var _ = hex.EncodeToString
