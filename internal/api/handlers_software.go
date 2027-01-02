package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// GET /api/software —— 站点软件目录聚合接口。
// 服务端从站点仓库 软件数据/ 拉取 categories.json、platforms.json 与 apps/*.json，
// 汇总为前端直接可用的对象；带内存缓存与 stale 兜底，避免每个页面访问都打 GitHub。
const (
	softwareCatalogTTL       = 5 * time.Minute
	softwareCatalogStale     = 60 * time.Minute
	softwareCatalogFetchConc = 8
	softwareCatalogFetchMax  = 4 << 20
)

type softwareCatalogCache struct {
	at      time.Time
	sha     string
	payload []byte
}

type softwareIssue struct {
	File string `json:"file"`
	Raw  string `json:"raw"`
}

type softwareCatalogResponse struct {
	OK         bool              `json:"ok"`
	SHA        string            `json:"sha,omitempty"`
	UpdatedAt  string            `json:"updatedAt"`
	Count      int               `json:"count"`
	Categories json.RawMessage   `json:"categories"`
	Platforms  json.RawMessage   `json:"platforms"`
	Apps       []json.RawMessage `json:"apps"`
	Issues     []softwareIssue   `json:"issues"`
}

type softwareRepoCfg struct {
	owner, repo, branch, token string
}

func (a *App) softwareCfg() softwareRepoCfg {
	return softwareRepoCfg{
		owner:  a.Cfg.Get("GITHUB_OWNER", "c1201y"),
		repo:   a.Cfg.Get("GITHUB_REPO", "ClassSoftwareHub"),
		branch: a.Cfg.Get("GITHUB_BRANCH", "main"),
		token:  a.Cfg.Get("GITHUB_TOKEN", ""),
	}
}

func softwareEncodePath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func (a *App) softwareGithubGet(ctx context.Context, rawURL, accept string) ([]byte, error) {
	cfg := a.softwareCfg()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if cfg.token != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.token)
	}
	if accept == "" {
		accept = "application/vnd.github+json"
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "classsoftwarehub-worker")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	client := a.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
		return nil, fmt.Errorf("GitHub HTTP %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, softwareCatalogFetchMax))
	if err != nil {
		return nil, err
	}
	return body, nil
}

func (a *App) softwareGithubJSON(ctx context.Context, rawURL string, out any) error {
	body, err := a.softwareGithubGet(ctx, rawURL, "application/vnd.github+json")
	if err != nil {
		return err
	}
	return json.Unmarshal(body, out)
}

func (a *App) softwareGithubHeadSha(ctx context.Context, cfg softwareRepoCfg, apiBase string) (string, error) {
	var ref struct {
		Object *struct {
			SHA string `json:"sha"`
		} `json:"object"`
	}
	u := fmt.Sprintf("%s/git/ref/heads/%s", apiBase, url.PathEscape(cfg.branch))
	if err := a.softwareGithubJSON(ctx, u, &ref); err != nil {
		return "", err
	}
	if ref.Object == nil || ref.Object.SHA == "" {
		return "", errors.New("无法读取仓库提交号")
	}
	return ref.Object.SHA, nil
}

func softwareParseRaw(file string, raw []byte, issues *[]softwareIssue) (json.RawMessage, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(string(raw), "\uFEFF"))
	if trimmed == "" {
		*issues = append(*issues, softwareIssue{File: file, Raw: "empty response"})
		return nil, false
	}
	var probe any
	if err := json.Unmarshal([]byte(trimmed), &probe); err != nil {
		*issues = append(*issues, softwareIssue{File: file, Raw: err.Error()})
		return nil, false
	}
	return json.RawMessage(trimmed), true
}

func (a *App) softwareFetchCatalog(ctx context.Context, cfg softwareRepoCfg, apiBase string) ([]byte, string, error) {
	sha, err := a.softwareGithubHeadSha(ctx, cfg, apiBase)
	if err != nil {
		return nil, "", err
	}
	var dirRes []struct {
		Name string `json:"name"`
		Path string `json:"path"`
		Type string `json:"type"`
	}
	dirURL := fmt.Sprintf("%s/contents/%s?ref=%s", apiBase, softwareEncodePath("软件数据/apps"), url.QueryEscape(sha))
	if err := a.softwareGithubJSON(ctx, dirURL, &dirRes); err != nil {
		return nil, "", err
	}
	var appPaths []string
	for _, item := range dirRes {
		if item.Type != "file" || item.Path == "" || !strings.HasSuffix(item.Path, ".json") || strings.HasPrefix(item.Name, "_") {
			continue
		}
		appPaths = append(appPaths, item.Path)
	}
	if len(appPaths) == 0 {
		return nil, "", errors.New("软件目录为空")
	}

	files := append([]string{"软件数据/categories.json", "软件数据/platforms.json"}, appPaths...)
	type fetchResult struct {
		body []byte
		err  error
	}
	results := make([]fetchResult, len(files))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := softwareCatalogFetchConc
	if workers > len(files) {
		workers = len(files)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				fileCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				u := fmt.Sprintf("%s/contents/%s?ref=%s", apiBase, softwareEncodePath(files[idx]), url.QueryEscape(sha))
				body, fetchErr := a.softwareGithubGet(fileCtx, u, "application/vnd.github.raw+json")
				cancel()
				results[idx] = fetchResult{body: body, err: fetchErr}
			}
		}()
	}
	for i := range files {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	issues := make([]softwareIssue, 0)
	categories := json.RawMessage("[]")
	platforms := json.RawMessage("[]")
	if results[0].err != nil {
		issues = append(issues, softwareIssue{File: "categories.json", Raw: results[0].err.Error()})
	} else if raw, ok := softwareParseRaw("categories.json", results[0].body, &issues); ok {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			issues = append(issues, softwareIssue{File: "categories.json", Raw: err.Error()})
		} else {
			categories = raw
		}
	}
	if results[1].err != nil {
		issues = append(issues, softwareIssue{File: "platforms.json", Raw: results[1].err.Error()})
	} else if raw, ok := softwareParseRaw("platforms.json", results[1].body, &issues); ok {
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			issues = append(issues, softwareIssue{File: "platforms.json", Raw: err.Error()})
		} else {
			platforms = raw
		}
	}

	type appEntry struct {
		raw     json.RawMessage
		hasSort bool
		sortVal float64
		name    string
	}
	apps := make([]appEntry, 0, len(appPaths))
	for i, path := range appPaths {
		file := path[strings.LastIndex(path, "/")+1:]
		res := results[i+2]
		if res.err != nil {
			issues = append(issues, softwareIssue{File: file, Raw: res.err.Error()})
			continue
		}
		raw, ok := softwareParseRaw(file, res.body, &issues)
		if !ok {
			continue
		}
		trimmed := strings.TrimSpace(string(raw))
		if !strings.HasPrefix(trimmed, "{") {
			issues = append(issues, softwareIssue{File: file, Raw: "top-level value is not an object"})
			continue
		}
		var meta struct {
			Sort *float64 `json:"sort"`
			Name string   `json:"name"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil {
			issues = append(issues, softwareIssue{File: file, Raw: err.Error()})
			continue
		}
		entry := appEntry{raw: raw, name: strings.ToLower(meta.Name)}
		if meta.Sort != nil {
			entry.hasSort = true
			entry.sortVal = *meta.Sort
		}
		apps = append(apps, entry)
	}
	if len(apps) == 0 {
		return nil, "", errors.New("软件数据解析为空")
	}
	sort.SliceStable(apps, func(i, j int) bool {
		ai, aj := apps[i], apps[j]
		if ai.hasSort != aj.hasSort {
			return ai.hasSort
		}
		if ai.hasSort && ai.sortVal != aj.sortVal {
			return ai.sortVal < aj.sortVal
		}
		return ai.name < aj.name
	})
	rawApps := make([]json.RawMessage, len(apps))
	for i, entry := range apps {
		rawApps[i] = entry.raw
	}
	resp := softwareCatalogResponse{
		OK:         true,
		SHA:        sha,
		UpdatedAt:  time.Now().UTC().Format("2006-01-02T15:04:05.000Z"),
		Count:      len(rawApps),
		Categories: categories,
		Platforms:  platforms,
		Apps:       rawApps,
		Issues:     issues,
	}
	payload, err := json.Marshal(resp)
	if err != nil {
		return nil, "", err
	}
	return payload, sha, nil
}

// handleSoftware GET|HEAD /api/software
func (a *App) handleSoftware(c *RequestContext) {
	a.softwareMu.Lock()
	defer a.softwareMu.Unlock()

	now := time.Now()
	if a.softwareCache != nil && now.Sub(a.softwareCache.at) < softwareCatalogTTL {
		a.writeSoftwareCatalog(c, a.softwareCache.payload, a.softwareCache.sha)
		return
	}

	cfg := a.softwareCfg()
	apiBase := fmt.Sprintf("https://api.github.com/repos/%s/%s", url.PathEscape(cfg.owner), url.PathEscape(cfg.repo))
	ctx, cancel := context.WithTimeout(c.R.Context(), 60*time.Second)
	defer cancel()

	headSha := ""
	if sha, err := a.softwareGithubHeadSha(ctx, cfg, apiBase); err == nil {
		headSha = sha
	}
	if a.softwareCache != nil && headSha != "" && a.softwareCache.sha == headSha {
		a.softwareCache.at = now
		a.writeSoftwareCatalog(c, a.softwareCache.payload, a.softwareCache.sha)
		return
	}

	payload, sha, err := a.softwareFetchCatalog(ctx, cfg, apiBase)
	if err != nil {
		if a.softwareCache != nil && now.Sub(a.softwareCache.at) < softwareCatalogStale {
			a.writeSoftwareCatalog(c, a.softwareCache.payload, a.softwareCache.sha)
			return
		}
		a.jsonResponse(c, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "软件目录暂时不可用"})
		return
	}
	a.softwareCache = &softwareCatalogCache{at: time.Now(), sha: sha, payload: payload}
	a.writeSoftwareCatalog(c, payload, sha)
}

func (a *App) writeSoftwareCatalog(c *RequestContext, payload []byte, sha string) {
	for k, v := range a.corsHeaders(c.R) {
		c.W.Header().Set(k, v)
	}
	c.W.Header().Set("Content-Type", "application/json; charset=utf-8")
	c.W.Header().Set("Cache-Control", "public, max-age=60, stale-while-revalidate=300")
	if sha != "" {
		c.W.Header().Set("ETag", `"`+sha+`"`)
	}
	c.W.Header().Set("X-Content-Type-Options", "nosniff")
	c.W.WriteHeader(http.StatusOK)
	if c.Method != http.MethodHead {
		_, _ = c.W.Write(payload)
	}
}
