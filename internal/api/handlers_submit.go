package api

// submit handlers: POST /api/submit, /api/echocave, /api/feedback
// Behavioral source: spec-download.md §1 (L2283-2716 of the JS Worker).

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

var dlCategories = map[string]bool{
	"classroom": true, "office": true, "system": true,
	"media": true, "network": true, "utility": true,
}

var dlFeedbackKinds = map[string]bool{"report": true, "suggestion": true}
var dlFeedbackSubKinds = map[string]bool{"interaction": true, "link": true, "other": true}

const dlAgeArmorPrefix = "-----BEGIN AGE ENCRYPTED FILE-----"

// ---- validate() (L2201-2281) ---------------------------------------------

func dlValidate(d map[string]any) []string {
	var errors []string
	id := dlStr(d["id"])
	if !dlIDRe.MatchString(id) {
		errors = append(errors, "id 只能用小写英文、数字、短横线，且以字母或数字开头")
	}
	if len(id) > 60 {
		errors = append(errors, "id 太长")
	}
	if dlStr(d["name"]) == "" {
		errors = append(errors, "缺少软件名称")
	}
	category := dlStr(d["category"])
	if category == "" {
		errors = append(errors, "缺少分类")
	}
	if category != "" && !dlCategories[category] {
		errors = append(errors, "分类不合法")
	}
	if dlStr(d["tagline"]) == "" {
		errors = append(errors, "缺少一句话简介")
	}
	if dlStr(d["description"]) == "" {
		errors = append(errors, "缺少详细介绍")
	}

	if raw, exists := d["downloads"]; exists {
		if _, ok := raw.([]any); !ok {
			errors = append(errors, "downloads 必须是数组")
		}
	}
	if arr, ok := d["downloads"].([]any); ok && len(arr) > 5 {
		errors = append(errors, "下载项最多 5 个，更多版本请在详情里给官网或 GitHub Releases 链接")
	}
	if raw, exists := d["previews"]; exists {
		pr := dlNormalizePreviews(raw)
		if !pr.ok {
			errors = append(errors, pr.err)
		}
	}

	if len([]rune(dlStr(d["name"]))) > 120 {
		errors = append(errors, "软件名称太长（最多 120 字）")
	}
	if len([]rune(dlStr(d["tagline"]))) > 300 {
		errors = append(errors, "一句话简介太长（最多 300 字）")
	}
	if len([]rune(dlStr(d["description"]))) > 8000 {
		errors = append(errors, "详细介绍太长（最多 8000 字）")
	}

	for _, k := range []string{"icon", "website", "github", "store"} {
		v, exists := d[k]
		if !exists {
			continue
		}
		s, ok := v.(string)
		if !ok || s == "" {
			continue
		}
		if !dlHTTPRe.MatchString(s) {
			errors = append(errors, k+" 必须以 http:// 或 https:// 开头")
		}
	}

	if arr, ok := d["downloads"].([]any); ok {
		for i, item := range arr {
			m := dlMap(item)
			rawURL := ""
			if m != nil {
				if s, ok := m["url"].(string); ok {
					rawURL = strings.TrimSpace(s)
				}
			}
			if rawURL == "" {
				continue
			}
			match := dlURLSchemeRe.FindStringSubmatch(rawURL)
			if match == nil {
				continue
			}
			switch strings.ToLower(match[1]) {
			case "http", "https", "oss", "ms-windows-store":
			default:
				errors = append(errors, "第 "+strconv.Itoa(i+1)+" 个下载项的地址协议不受支持（只允许 http(s):// 或 oss://）")
			}
		}
	}

	if raw, exists := d["platforms"]; exists && raw != nil {
		arr, ok := raw.([]any)
		if !ok {
			errors = append(errors, "platforms 必须是数组")
		} else if len(arr) > 16 {
			errors = append(errors, "platforms 最多 16 个")
		} else {
			for _, p := range arr {
				key := strings.ToLower(strings.TrimSpace(dlStr(p)))
				if !dlPlatformKeyRe.MatchString(key) {
					errors = append(errors, "platforms 含非法平台标识："+dlSliceRunes(dlStr(p), 20))
					break
				}
			}
		}
	}

	if raw, exists := d["_系统版本"]; exists && raw != nil {
		m := dlMap(raw)
		if m == nil {
			errors = append(errors, "_系统版本 格式不正确")
		} else {
			badShape := false
			badVersion := false
			for pk, v := range m {
				if !dlPlatformKeyRe.MatchString(strings.ToLower(strings.TrimSpace(pk))) {
					badShape = true
					break
				}
				versions, ok := v.([]any)
				if !ok || len(versions) > 32 {
					badShape = true
					break
				}
				for _, it := range versions {
					if !dlPlatformKeyRe.MatchString(strings.ToLower(strings.TrimSpace(dlStr(it)))) {
						badVersion = true
						break
					}
				}
				if badVersion {
					break
				}
			}
			if badShape {
				errors = append(errors, "_系统版本 格式不正确")
			} else if badVersion {
				errors = append(errors, "_系统版本 含非法版本标识")
			}
		}
	}
	return errors
}

type dlPreviewResult struct {
	ok    bool
	err   string
	value []string
}

var dlPreviewHosts = map[string]bool{
	"api.classsoftwarehub.cn": true,
	"classsoftwarehub.cn": true,
	"www.classsoftwarehub.cn": true,
	"submit.132614.xyz": true,
	"cshapi.132614.xyz": true,
	"classsoftwarehub.132614.xyz": true,
	"classsoftwarehub.us.ci": true,
	"classsoftwarehub.xfane.com": true,
}

func dlPreviewHostAllowed(host string) bool { return dlPreviewHosts[strings.ToLower(host)] }

func dlNormalizePreviewUrl(raw any) string {
	s, ok := raw.(string)
	if !ok {
		return ""
	}
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 2048 {
		return ""
	}
	if dlPreviewBadRe.MatchString(s) {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || !dlPreviewHostAllowed(u.Hostname()) || u.Path != "/api/preview" {
		return ""
	}
	if u.User != nil || u.Fragment != "" {
		return ""
	}
	q := u.Query()
	if len(q) != 1 {
		return ""
	}
	keys, has := q["k"]
	if !has || len(keys) != 1 || !dlPreviewKeyOk(keys[0]) {
		return ""
	}
	return "https://api.classsoftwarehub.cn/api/preview?k=" + dlJSUriComponent(keys[0])
}

func dlNormalizePreviews(raw any) dlPreviewResult {
	if raw == nil {
		return dlPreviewResult{ok: true}
	}
	arr, ok := raw.([]any)
	if !ok {
		return dlPreviewResult{err: "previews 必须是数组"}
	}
	if len(arr) > 5 {
		return dlPreviewResult{err: "previews 最多 5 个"}
	}
	out := []string{}
	for _, item := range arr {
		s, ok := item.(string)
		if !ok || strings.TrimSpace(s) == "" || len(s) > 2048 {
			return dlPreviewResult{err: "previews 必须是非空且有长度上限的字符串"}
		}
		n := dlNormalizePreviewUrl(item)
		if n == "" {
			return dlPreviewResult{err: "previews 只能包含本站规范的 /api/preview 托管地址"}
		}
		found := false
		for _, x := range out {
			if x == n {
				found = true
				break
			}
		}
		if !found {
			out = append(out, n)
		}
	}
	return dlPreviewResult{ok: true, value: out}
}

// ---- URL OSS key collection (L617-662) ----------------------------------

func dlOssKeyOfUrl(raw any) string {
	s := dlStr(raw)
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var key string
	if len(s) > 7 && strings.EqualFold(s[:7], "oss://") {
		body := s[7:]
		if i := strings.IndexAny(body, "?#"); i >= 0 {
			body = body[:i]
		}
		body = strings.TrimLeft(body, "/")
		decoded, err := url.QueryUnescape(body)
		if err != nil {
			return ""
		}
		key = decoded
	} else if u, err := url.Parse(s); err == nil {
		switch u.Path {
		case "/api/preview":
			norm := dlNormalizePreviewUrl(s)
			if norm == "" {
				return ""
			}
			nu, _ := url.Parse(norm)
			key = nu.Query().Get("k")
		case "/api/icon", "/api/dl":
			key = u.Query().Get("k")
		}
	}
	if key == "" || strings.Contains(key, "..") || dlDangerRe.MatchString(key) {
		return ""
	}
	if strings.HasPrefix(key, "preview/") && !dlPreviewKeyOk(key) {
		return ""
	}
	return key
}

func dlCollectOssKeys(d map[string]any) []string {
	keys := []string{dlOssKeyOfUrl(d["icon"])}
	if arr, ok := d["downloads"].([]any); ok {
		for _, item := range arr {
			if m := dlMap(item); m != nil {
				keys = append(keys, dlOssKeyOfUrl(m["url"]))
			}
		}
	}
	if arr, ok := d["previews"].([]any); ok {
		for _, item := range arr {
			keys = append(keys, dlOssKeyOfUrl(item))
		}
	}
	return dlUnique(keys)
}

// ---- GitHub helpers ------------------------------------------------------

func dlGithubBase(app *App) string {
	return "https://api.github.com/repos/" +
		app.Cfg.Get("GITHUB_OWNER", "c1201y") + "/" +
		app.Cfg.Get("GITHUB_REPO", "classsoftwarehub") + "/contents"
}

func dlGithubHeaders(app *App, contentType bool) map[string]string {
	h := map[string]string{
		"Authorization":        "Bearer " + app.Cfg.Get("GITHUB_TOKEN", ""),
		"Accept":               "application/vnd.github+json",
		"User-Agent":           "classsoftwarehub-worker",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if contentType {
		h["Content-Type"] = "application/json"
	}
	return h
}

func dlGithubPut(app *App, path, message, content string) bool {
	endpoint := dlGithubBase(app) + "/" + dlEncodePath(path)
	body := dlPrettyJSON(map[string]any{
		"message": message,
		"content": base64.StdEncoding.EncodeToString([]byte(content)),
		"branch":  app.Cfg.Get("GITHUB_BRANCH", "main"),
	})
	req, err := http.NewRequest(http.MethodPut, endpoint, bytes.NewBufferString(body))
	if err != nil {
		return false
	}
	for k, v := range dlGithubHeaders(app, true) {
		req.Header.Set(k, v)
	}
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode >= 200 && res.StatusCode < 300
}

func dlGithubGetOK(app *App, path string) bool {
	ref := app.Cfg.Get("GITHUB_BRANCH", "main")
	endpoint := dlGithubBase(app) + "/" + dlEncodePath(path) + "?ref=" + dlJSUriComponent(ref)
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return false
	}
	for k, v := range dlGithubHeaders(app, false) {
		req.Header.Set(k, v)
	}
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode >= 200 && res.StatusCode < 300
}

// ---- submitter / gate ----------------------------------------------------

func dlSubmitterIdOf(d map[string]any) string {
	raw := strings.TrimSpace(dlStr(d["_设备"]))
	if raw == "" {
		raw = strings.TrimSpace(dlStr(d["fp"]))
	}
	if len(raw) < 8 || len(raw) > 256 {
		return ""
	}
	return dlSHA256Hex(raw)[:16]
}

func dlCountPendingIssues(app *App, sid string) int {
	if sid == "" {
		return -1
	}
	q := "repo:" + app.Cfg.Get("GITHUB_OWNER", "c1201y") + "/" +
		app.Cfg.Get("GITHUB_REPO", "classsoftwarehub") +
		` is:issue is:open label:待审核 "csh-submitter:` + sid + `"`
	endpoint := "https://api.github.com/search/issues?q=" + dlJSUriComponent(q) + "&per_page=1"
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return -1
	}
	for k, v := range dlGithubHeaders(app, false) {
		req.Header.Set(k, v)
	}
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return -1
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return -1
	}
	var j map[string]any
	_ = json.NewDecoder(res.Body).Decode(&j)
	n, ok := dlFinite(j["total_count"])
	if !ok {
		return -1
	}
	return int(n)
}

type dlGateResult struct {
	ok     bool
	status int
	err    string
	// tickT 为本次占用配额的时间戳（>0 时失败需 submit-untick 回滚）
	tickT float64
}

func dlSubmitGate(app *App, d map[string]any, sid string) dlGateResult {
	limits := dlSubmitLimits(app)
	if dlBool(limits["requireSource"]) {
		hasUpload := false
		for _, k := range dlCollectOssKeys(d) {
			if strings.HasPrefix(k, "upload/") {
				hasUpload = true
				break
			}
		}
		hasGithub := strings.TrimSpace(dlStr(d["github"])) != ""
		if !hasUpload && !hasGithub {
			hasWebsite := strings.TrimSpace(dlStr(d["website"])) != ""
			hasStore := strings.TrimSpace(dlStr(d["store"])) != ""
			hasLink := false
			if arr, ok := d["downloads"].([]any); ok {
				for _, item := range arr {
					m := dlMap(item)
					if m == nil {
						continue
					}
					u := strings.TrimSpace(dlStr(m["url"]))
					if !dlHTTPRe.MatchString(u) {
						continue
					}
					if _, err := url.Parse(u); err == nil {
						hasLink = true
						break
					}
				}
			}
			if !hasWebsite && !hasStore && !hasLink {
				return dlGateResult{ok: false, status: http.StatusForbidden,
					err: "这条投稿没有任何来源：请至少填写「官方网站」或「应用商店链接」，并在下载项里给出一条下载地址（官网下载页 / 网盘 / 直链均可）。如果软件有公开仓库，填 GitHub 仓库会更方便审核。"}
			}
		}
	}
	if sid == "" {
		return dlGateResult{ok: true}
	}
	maxPending := dlNum(limits["maxPending"])
	if maxPending > 0 {
		n := dlCountPendingIssues(app, sid)
		if n >= 0 && float64(n) >= maxPending {
			return dlGateResult{ok: false, status: http.StatusTooManyRequests,
				err: "你还有 " + dlFmtNum(float64(n)) + " 条投稿在等待审核（上限 " +
					dlFmtNum(maxPending) + " 条），请等管理员处理完再提交新的。"}
		}
	}
	maxPerDay := dlNum(limits["maxPerDay"])
	tickT := float64(0)
	if maxPerDay > 0 {
		tick := dlRegistryOp(app, map[string]any{"op": "submit-tick", "sid": sid, "max": maxPerDay})
		if tick != nil && dlBool(tick["ok"]) {
			if !dlBool(tick["allowed"]) {
				return dlGateResult{ok: false, status: http.StatusTooManyRequests,
					err: "提交太频繁：同一台设备 24 小时内最多提交 " + dlFmtNum(maxPerDay) + " 次，请稍后再试。"}
			}
			tickT = dlNum(tick["t"])
		}
	}
	return dlGateResult{ok: true, tickT: tickT}
}

func dlFmtNum(n float64) string {
	if n == mathTrunc(n) {
		return strconv.FormatInt(int64(n), 10)
	}
	return strconv.FormatFloat(n, 'f', -1, 64)
}

func mathTrunc(f float64) float64 {
	if f < 0 {
		return -mathFloor(-f)
	}
	return mathFloor(f)
}

func mathFloor(f float64) float64 { return float64(int64(f)) }

// ---- known platform keys -------------------------------------------------

func dlKnownPlatformKeys(app *App) map[string]bool {
	path := "软件数据/platforms.json"
	endpoint := dlGithubBase(app) + "/" + dlEncodePath(path) + "?ref=" +
		dlJSUriComponent(app.Cfg.Get("GITHUB_BRANCH", "main"))
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	for k, v := range dlGithubHeaders(app, false) {
		req.Header.Set(k, v)
	}
	res, err := app.HTTPClient.Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		return nil
	}
	var info map[string]any
	if err := json.NewDecoder(res.Body).Decode(&info); err != nil {
		return nil
	}
	content := strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "").Replace(dlStr(info["content"]))
	b, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return nil
	}
	var list []any
	if err := json.Unmarshal(b, &list); err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, item := range list {
		if m := dlMap(item); m != nil {
			if k, ok := m["key"].(string); ok {
				out[k] = true
			}
		}
	}
	return out
}

// ---- handleSubmit --------------------------------------------------------

func (a *App) handleSubmit(c *RequestContext) {
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	if errs := dlValidate(d); len(errs) > 0 {
		a.jsonResponse(c, http.StatusBadRequest, errBody(strings.Join(errs, "；")))
		return
	}

	// 投稿身份由服务端可信 IP 派生，不采用请求体里可随意轮换的 _设备/fp。
	sid := dlSubmitterIdOf(map[string]any{"fp": "ip:" + dlIPOf(c)})
	gate := dlSubmitGate(a, d, sid)
	if !gate.ok {
		a.jsonResponse(c, gate.status, errBody(gate.err))
		return
	}
	// 配额已占用：只有真正写入 GitHub 草稿成功才算一次；任何校验/探测/写入失败都回滚
	submittedOK := false
	if gate.tickT > 0 && sid != "" {
		defer func() {
			if !submittedOK {
				_ = dlRegistryOp(a, map[string]any{"op": "submit-untick", "sid": sid, "t": gate.tickT})
			}
		}()
	}

	referenced := dlUnique(filterPrefixes(dlCollectOssKeys(d), "upload/", "preview/"))
	previewReferenced := filterPrefixes(referenced, "preview/")
	regMap := dlRegistryGetMany(a, referenced)
	if regMap == nil && len(previewReferenced) > 0 {
		a.jsonResponse(c, http.StatusServiceUnavailable, errBody("预览图登记表暂不可用，请稍后重试。"))
		return
	}
	if regMap != nil {
		unknown := []string{}
		for _, k := range referenced {
			f := dlMap(regMap[k])
			if f == nil || dlNum(f["deleted"]) != 0 ||
				(strings.HasPrefix(k, "preview/") && dlStr(f["origin"]) != "preview") {
				unknown = append(unknown, k)
			}
		}
		if len(unknown) > 0 {
			a.jsonResponse(c, http.StatusBadRequest, map[string]any{
				"error":   "附件里有本站未登记的文件地址（可能已被自动清理，或不是由本站上传的）。请重新在页面上传一次再提交。",
				"invalid": unknown,
			})
			return
		}
	}

	type probeResult struct {
		key    string
		actual float64
		decl   float64
		limit  float64
		gone   bool
		purge  bool
		reason string
	}
	probes := make([]probeResult, len(referenced))
	// HEAD probes capped at 4 concurrent.
	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i, k := range referenced {
		wg.Add(1)
		go func(idx int, key string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			isPreview := strings.HasPrefix(key, "preview/")
			relay, err := dlRelayOpenCtx(c.R.Context(), a, key, http.MethodHead, "", "relay")
			if err != nil || (relay == nil || !relay.hasStream) {
				if isPreview {
					probes[idx] = probeResult{key: key, reason: "HEAD 无响应"}
				}
				return
			}
			relay.close()
			if relay.status == http.StatusNotFound {
				probes[idx] = probeResult{key: key, gone: true}
				return
			}
			if relay.status >= 200 && relay.status < 300 {
				actual, haveActual := dlFiniteString(relay.headers["content-length"])
				var rec map[string]any
				if regMap != nil {
					rec = dlMap(regMap[key])
				}
				declared := float64(0)
				if rec != nil {
					if n, ok := dlFinite(rec["size"]); ok {
						declared = n
					}
				}
				if isPreview {
					if !haveActual || actual <= 0 || declared <= 0 {
						probes[idx] = probeResult{key: key, reason: "预览图 Content-Length 或登记大小无效"}
						return
					}
					if actual > dlPreviewMax || declared > dlPreviewMax || actual > declared {
						probes[idx] = probeResult{key: key, purge: true, reason: "预览图超出大小上限或与登记不符"}
						return
					}
				} else {
					limit := dlOssMaxBytes
					if rec != nil && dlStr(rec["origin"]) == "icon" {
						limit = dlIconSignMax
					}
					if haveActual && actual > 0 && (actual > limit || (declared > 0 && actual > declared)) {
						probes[idx] = probeResult{key: key, actual: actual, decl: declared, limit: limit}
					}
				}
			} else if isPreview {
				probes[idx] = probeResult{key: key, reason: "预览图 HEAD HTTP " + strconv.Itoa(relay.status)}
			}
		}(i, k)
	}
	wg.Wait()

	var gone, oversize []probeResult
	for _, p := range probes {
		if p.key == "" {
			continue
		}
		if p.gone {
			gone = append(gone, p)
		} else {
			oversize = append(oversize, p)
		}
	}
	if len(oversize) > 0 {
		for _, item := range oversize {
			purgeable := !strings.HasPrefix(item.key, "preview/") || item.purge
			if !purgeable {
				continue
			}
			_ = a.dlPurgeOne(item.key, nil)
		}
		invalid := make([]any, 0, len(oversize))
		for _, item := range oversize {
			o := newDlObj()
			o.set("key", item.key)
			if item.actual > 0 {
				o.set("actual", item.actual)
			}
			if item.decl > 0 {
				o.set("declared", item.decl)
			}
			if item.limit > 0 {
				o.set("limit", item.limit)
			}
			if item.reason != "" {
				o.set("reason", item.reason)
			}
			if item.purge {
				o.set("purge", true)
			}
			invalid = append(invalid, o)
		}
		a.jsonResponse(c, http.StatusRequestEntityTooLarge, map[string]any{
			"error":   "上传文件的实际大小与登记不符或超出上限，已拒绝；确认超限的对象已清理，请重新上传。",
			"invalid": invalid,
		})
		return
	}
	if len(gone) > 0 {
		missing := make([]string, 0, len(gone))
		for _, p := range gone {
			missing = append(missing, p.key)
		}
		a.jsonResponse(c, http.StatusConflict, map[string]any{
			"error":   "附件已因长时间未提交被自动清理（上传后 " + dlFmtNum(dlGcOrphanMinutes(a)) + " 分钟内需完成提交），请重新上传后再提交",
			"missing": missing,
		})
		return
	}

	timestamp := time.Now().UnixMilli()
	filePath := "submissions/" + dlStr(d["id"]) + "-" + strconv.FormatInt(timestamp, 10) + ".json"
	idAlreadyExists := dlGithubGetOK(a, "软件数据/apps/"+dlStr(d["id"])+".json")

	platforms := dlNormalizePlatforms(d["platforms"])
	if len(platforms) > 0 {
		known := dlKnownPlatformKeys(a)
		if known != nil {
			unknown := []string{}
			for _, p := range platforms {
				if !known[p] {
					unknown = append(unknown, p)
				}
			}
			if len(unknown) > 0 {
				a.jsonResponse(c, http.StatusBadRequest, errBody(
					"platforms 含站点未定义的平台："+strings.Join(unknown, "、")+"，请刷新页面后重新选择"))
				return
			}
		}
	}

	fileContent := newDlObj()
	fileContent.set("id", d["id"])
	fileContent.set("name", dlCleanText(d["name"], 120))
	fileContent.set("icon", dlCleanText(d["icon"], 1000))
	fileContent.set("category", d["category"])
	fileContent.set("tagline", dlCleanText(d["tagline"], 300))
	fileContent.set("description", dlCleanText(d["description"], 8000))
	fileContent.set("version", dlCleanText(d["version"], 60))
	fileContent.set("size", dlCleanText(d["size"], 60))
	fileContent.set("system", dlCleanText(d["system"], 200))
	fileContent.set("website", dlCleanText(d["website"], 1000))
	fileContent.set("github", dlCleanText(d["github"], 1000))
	downloads := []*dlObj{}
	if arr, ok := d["downloads"].([]any); ok {
		for _, item := range arr {
			m := dlMap(item)
			if m == nil || dlStr(m["url"]) == "" {
				continue
			}
			dm := newDlObj()
			dm.set("platform", dlCleanText(m["platform"], 120))
			if note := dlCleanText(m["note"], 500); note != "" {
				dm.set("note", note)
			}
			if sz := dlCleanText(m["size"], 60); sz != "" {
				dm.set("size", sz)
			}
			if hash := dlHexStripRe.ReplaceAllString(dlStr(m["hash"]), ""); hash != "" {
				dm.set("hash", strings.ToLower(hash))
			}
			if kind := strings.ToLower(strings.TrimSpace(dlStr(m["kind"]))); dlDownloadKinds[kind] {
				dm.set("kind", kind)
			}
			dm.set("url", dlCleanText(m["url"], 1000))
			downloads = append(downloads, dm)
		}
	}
	fileContent.set("downloads", downloads)
	if f, ok := dlFinite(d["sort"]); ok {
		fileContent.set("sort", f)
	} else {
		fileContent.set("sort", float64(99))
	}
	if pr := dlNormalizePreviews(d["previews"]); pr.ok && len(pr.value) > 0 {
		fileContent.set("previews", pr.value)
	} else if pr.ok && d["previews"] != nil && len(pr.value) == 0 {
		fileContent.set("previews", []string{})
	}
	if notice := dlCleanText(d["notice"], 1000); notice != "" {
		fileContent.set("notice", notice)
	}
	if len(platforms) > 0 {
		fileContent.set("platforms", platforms)
	}
	if store := dlCleanText(d["store"], 1000); store != "" {
		fileContent.set("store", store)
	}
	if note := dlCleanText(d["维护备注"], 1000); note != "" {
		fileContent.set("维护备注", note)
	}

	submission := newDlObj()
	submission.set("_提交时间", dlISO(timestamp))
	submission.set("_原始ID冲突", idAlreadyExists)
	for _, k := range fileContent.keys {
		submission.set(k, fileContent.m[k])
	}
	if sid != "" {
		submission.set("_提交指纹", sid)
	}
	meta := map[string]bool{"_联系方式": true, "_系统版本": true}
	for _, k := range dlSortedKeys(d) {
		if !meta[k] || submission.has(k) {
			continue
		}
		v := d[k]
		switch x := v.(type) {
		case string:
			limit := 300
			if k == "_联系方式" {
				limit = 4000
			}
			if s := dlCleanText(x, limit); s != "" {
				submission.set(k, s)
			}
		case float64, json.Number, int, int64, bool:
			submission.set(k, v)
		case map[string]any:
			if k == "_系统版本" {
				if sanitized := dlSanitizePlatformMeta(v, platforms); sanitized != nil {
					submission.set(k, sanitized)
				}
			}
		}
	}

	content := dlPrettyJSON(submission)
	if !dlGithubPut(a, filePath, "submit: "+dlStr(d["name"])+" ("+dlStr(d["id"])+")", content) {
		a.jsonResponse(c, http.StatusInternalServerError, errBody("提交失败，请稍后再试"))
		return
	}
	submittedOK = true

	// 认领上传对象：失败重试 3 次；仍失败必须在响应中告知（未认领对象会被 GC 清理）。
	fileContentMap := map[string]any{}
	for _, k := range fileContent.keys {
		fileContentMap[k] = fileContent.m[k]
	}
	claimKeys := dlCollectOssKeys(fileContentMap)
	claimOK := false
	for attempt := 0; attempt < 3; attempt++ {
		if res := dlRegistryOp(a, map[string]any{"op": "file-claim", "keys": claimKeys}); res != nil && dlBool(res["ok"]) {
			claimOK = true
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	claimWarn := ""
	if !claimOK {
		claimWarn = "提交已送达，但文件登记失败：下载可能暂不可用，请联系管理员处理。"
		riskAudit(a, "submit-claim-failed", map[string]any{"id": dlStr(d["id"]), "keys": claimKeys})
	}

	message := "提交成功！管理员审核通过后会自动上线。"
	if idAlreadyExists {
		message = "提交成功！该 ID 已存在，管理员审核后会处理。"
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{"success": true, "message": message, "claimWarning": claimWarn})
}

var dlDownloadKinds = map[string]bool{"file": true, "store": true, "netdisk": true, "page": true}

func dlNormalizePlatforms(raw any) []string {
	arr, ok := raw.([]any)
	if !ok {
		return []string{}
	}
	out := []string{}
	for _, item := range arr {
		key := strings.ToLower(strings.TrimSpace(dlStr(item)))
		if key == "" || containsStr(out, key) {
			continue
		}
		out = append(out, key)
		if len(out) >= 16 {
			break
		}
	}
	return out
}

func dlSanitizePlatformMeta(raw any, allowed []string) map[string]any {
	m := dlMap(raw)
	if m == nil {
		return nil
	}
	out := map[string]any{}
	for pk, v := range m {
		if !dlPlatformKeyRe.MatchString(pk) || (len(allowed) > 0 && !containsStr(allowed, pk)) {
			continue
		}
		arr, ok := v.([]any)
		if !ok {
			continue
		}
		list := []string{}
		for _, item := range arr {
			key := strings.ToLower(strings.TrimSpace(dlStr(item)))
			if key == "" || !dlPlatformKeyRe.MatchString(key) || containsStr(list, key) {
				continue
			}
			list = append(list, key)
			if len(list) >= 32 {
				break
			}
		}
		if len(list) > 0 {
			out[pk] = list
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func filterPrefixes(in []string, prefixes ...string) []string {
	out := []string{}
	for _, s := range in {
		for _, p := range prefixes {
			if strings.HasPrefix(s, p) {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// ---- handleEchoCave ------------------------------------------------------

func (a *App) handleEchoCave(c *RequestContext) {
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	s := dlSettingsOf(a)
	text := ""
	if ts, ok := d["text"].(string); ok {
		text = strings.TrimSpace(ts)
	}
	if text == "" {
		a.jsonResponse(c, http.StatusBadRequest, errBody("先写一句话再投稿吧。"))
		return
	}
	maxLen := 20
	if n, ok := dlFinite(s["echoMaxLen"]); ok && n != 0 {
		maxLen = int(n)
	}
	if maxLen < 20 {
		maxLen = 20
	}
	if len([]rune(text)) > maxLen {
		a.jsonResponse(c, http.StatusBadRequest, errBody("字条太长啦，最多 "+strconv.Itoa(maxLen)+" 个字。"))
		return
	}
	dailyMax := 0
	if n, ok := dlFinite(s["echoMaxPerDay"]); ok {
		dailyMax = int(n)
	}
	quotaUsed := false
	if dailyMax > 0 {
		if !dlIPDailyAllow(a, "echo", dailyMax, c) {
			a.jsonResponse(c, http.StatusTooManyRequests, errBody("今天已经投过 "+strconv.Itoa(dailyMax)+" 条了，明天再来吧。"))
			return
		}
		quotaUsed = true
	}

	stamp := strconv.FormatInt(time.Now().UnixMilli(), 10) + "-" + dlRandom6()
	filePath := "submissions/echo-" + stamp + ".json"
	echoDraft := newDlObj()
	echoDraft.set("_类型", "回声洞")
	echoDraft.set("text", text)
	echoDraft.set("_提交时间", dlISO(time.Now().UnixMilli()))
	content := dlPrettyJSON(echoDraft) + "\n"
	if !dlGithubPut(a, filePath, "submit: 回声洞字条", content) {
		if quotaUsed {
			dlIPDailyRelease(a, "echo", c)
		}
		a.jsonResponse(c, http.StatusInternalServerError, errBody("投稿失败，请稍后再试"))
		return
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": true, "message": "投稿成功！审核通过后会出现在回声洞里。",
	})
}

// ---- handleFeedback ------------------------------------------------------

func (a *App) handleFeedback(c *RequestContext) {
	v, err := c.parseJSONBody()
	if err != nil {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请求格式错误"))
		return
	}
	d := dlMap(v)
	if d == nil {
		d = map[string]any{}
	}
	s := dlSettingsOf(a)

	str := func(key string) string {
		if s, ok := d[key].(string); ok {
			return strings.TrimSpace(s)
		}
		return ""
	}
	kind := str("kind")
	subKind := str("subKind")
	appID := str("appId")
	title := dlSpaceRe.ReplaceAllString(str("title"), " ")
	detail := str("detail")
	contact := str("contact")

	if !dlFeedbackKinds[kind] {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请选择反馈类型"))
		return
	}
	if kind == "report" && !dlFeedbackSubKinds[subKind] {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请选择问题类型"))
		return
	}
	if title == "" {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请填写标题"))
		return
	}
	if len([]rune(title)) > 80 {
		a.jsonResponse(c, http.StatusBadRequest, errBody("标题太长啦，最多 80 个字。"))
		return
	}
	if detail == "" {
		a.jsonResponse(c, http.StatusBadRequest, errBody("请填写详细描述"))
		return
	}
	if len([]rune(detail)) > 4000 {
		a.jsonResponse(c, http.StatusBadRequest, errBody("描述太长啦，最多 4000 个字。"))
		return
	}
	if appID != "" && !dlAppIDRe.MatchString(appID) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("涉及的软件 ID 不合法"))
		return
	}
	if len([]rune(contact)) > 4000 {
		a.jsonResponse(c, http.StatusBadRequest, errBody("联系方式太长啦。"))
		return
	}
	if contact != "" && !strings.HasPrefix(contact, dlAgeArmorPrefix) {
		a.jsonResponse(c, http.StatusBadRequest, errBody("联系方式必须先在本地加密后再提交"))
		return
	}

	fbMax := 0
	if n, ok := dlFinite(s["feedbackMaxPerDay"]); ok {
		fbMax = int(n)
	}
	fbQuotaUsed := false
	if fbMax > 0 {
		if !dlIPDailyAllow(a, "fb", fbMax, c) {
			a.jsonResponse(c, http.StatusTooManyRequests,
				errBody("今天已经提交过 "+strconv.Itoa(fbMax)+" 条反馈了，明天再来吧。"))
			return
		}
		fbQuotaUsed = true
	}

	draft := newDlObj()
	draft.set("_类型", "反馈")
	draft.set("kind", kind)
	if kind == "report" {
		draft.set("subKind", subKind)
	} else {
		draft.set("subKind", "")
	}
	draft.set("appId", appID)
	draft.set("title", title)
	draft.set("detail", detail)
	if contact != "" {
		draft.set("contact", contact)
	}
	draft.set("_提交时间", dlISO(time.Now().UnixMilli()))

	stamp := strconv.FormatInt(time.Now().UnixMilli(), 10) + "-" + dlRandom6()
	filePath := "submissions/feedback-" + stamp + ".json"
	content := dlPrettyJSON(draft) + "\n"
	message := "submit: 反馈 " + dlSliceRunes(title, 40)
	if !dlGithubPut(a, filePath, message, content) {
		if fbQuotaUsed {
			dlIPDailyRelease(a, "fb", c)
		}
		a.jsonResponse(c, http.StatusInternalServerError, errBody("提交失败，请稍后再试"))
		return
	}
	a.jsonResponse(c, http.StatusOK, map[string]any{
		"success": true, "message": "反馈已提交！会尽快出现在公开议题列表里。",
	})
}

// dlIPDailyRelease 回滚一次 dlIPDailyAllow 的占用（写入失败时不计入次数配额）。
func dlIPDailyRelease(app *App, scope string, c *RequestContext) {
	if app.KV == nil {
		return
	}
	ipHash := dlSHA256Hex(dlIPOf(c))
	if len(ipHash) > 24 {
		ipHash = ipHash[:24]
	}
	day := time.Now().UTC().Format("2006-01-02")
	key := "quota:" + scope + ":" + ipHash + ":" + day
	unlock := lockKVKey(key)
	defer unlock()
	cur := dlMap(dlKvJson(app, key))
	if cur == nil {
		return
	}
	used := int(dlNum(cur["n"]))
	if used <= 0 {
		return
	}
	cur["n"] = float64(used - 1)
	_ = dlKvSave(app, key, cur)
}

// dlIPDailyAllow mirrors ipDailyAllow: quota:<scope>:<sha256(ip)[:24]>:<UTC day>,
// expires in 2 days, fails open when KV is unavailable.
func dlIPDailyAllow(app *App, scope string, limit int, c *RequestContext) bool {
	if app.KV == nil {
		return true
	}
	ipHash := dlSHA256Hex(dlIPOf(c))
	if len(ipHash) > 24 {
		ipHash = ipHash[:24]
	}
	day := time.Now().UTC().Format("2006-01-02")
	key := "quota:" + scope + ":" + ipHash + ":" + day
	next, ok := dlKvUpdate(app, key, func(cur any) (any, bool) {
		used := 0
		if m := dlMap(cur); m != nil {
			used = int(dlNum(m["n"]))
		}
		if used >= limit {
			return nil, false
		}
		return map[string]any{
			"n":    float64(used + 1),
			"_exp": float64(time.Now().UnixMilli() + 2*86400*1000),
		}, true
	})
	if !ok || next == nil {
		return false
	}
	return dlNum(dlMap(next)["n"]) <= float64(limit)
}
