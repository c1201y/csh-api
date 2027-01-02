package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	catalogGitHub  = contributionGitHubAPI
	catalogRepo    = "c1201y/ClassSoftwareHub"
	catalogPath    = "/repos/" + catalogRepo
	catalogMaxSize = contributionTextMax
)

var (
	catalogID         = regexp.MustCompile(`^[a-z0-9-]{1,100}$`)
	catalogSHA        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	catalogImage      = regexp.MustCompile(`(?i)^data:image/(webp|png|jpeg|gif);base64,[a-z0-9+/]+=*$`)
	catalogObject     = regexp.MustCompile(`^oss://releases/[\pL\pN_.()/-]+$`)
	catalogChecksum   = regexp.MustCompile(`(?i)^[a-f0-9]+$`)
	catalogCategories = strings.Fields("classroom office system media network utility")
	catalogPlatforms  = strings.Fields("windows macos linux android ios web")
)

type catalogRepository struct {
	ID            int64  `json:"id"`
	NodeID        string `json:"node_id"`
	FullName      string `json:"full_name"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	Private       bool   `json:"private"`
	Fork          bool   `json:"fork"`
	Owner         struct {
		ID    int64
		Login string
	}
	Permissions    struct{ Push bool }
	Parent, Source *catalogRepository
}

type catalogRef struct {
	Ref    string
	Object struct{ Type, SHA string }
}

type catalogHead struct {
	Repo catalogRepository
	SHA  string
}

func catalogErr(code string) error { return &contributionError{Code: code} }

func catalogPending() error { return &contributionError{Code: "fork-pending", RetryAfter: "5"} }

func catalogRefPath(branch string) string {
	parts := strings.Split(branch, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return "/git/ref/heads/" + strings.Join(parts, "/")
}

func catalogGitHubStatus(status int, err error, expected int) error {
	if err != nil {
		return err
	}
	if status == expected {
		return nil
	}
	switch status {
	case http.StatusUnauthorized:
		return catalogErr("unauthenticated")
	case http.StatusForbidden, http.StatusUnavailableForLegalReasons:
		return catalogErr("permission")
	default:
		return catalogErr("github")
	}
}

func (c *contributor) catalogGet(ctx context.Context, token, path string, out any) error {
	status, err := c.fetchJSON(ctx, http.MethodGet, catalogGitHub+path, token, nil, out)
	return catalogGitHubStatus(status, err, http.StatusOK)
}

func (c *contributor) catalogHead(ctx context.Context, token string) (catalogHead, error) {
	var head catalogHead
	if err := c.catalogGet(ctx, token, catalogPath, &head.Repo); err != nil {
		return head, err
	}
	if head.Repo.Private || head.Repo.Fork || !strings.EqualFold(head.Repo.FullName, catalogRepo) || head.Repo.ID <= 0 || head.Repo.DefaultBranch == "" {
		return head, catalogErr("github")
	}
	var ref catalogRef
	if err := c.catalogGet(ctx, token, catalogPath+catalogRefPath(head.Repo.DefaultBranch), &ref); err != nil {
		return head, err
	}
	if ref.Ref != "refs/heads/"+head.Repo.DefaultBranch || ref.Object.Type != "commit" || !catalogSHA.MatchString(ref.Object.SHA) {
		return head, catalogErr("github")
	}
	head.SHA = ref.Object.SHA
	return head, nil
}

func (c *contributor) catalogAppSHA(ctx context.Context, token, commit, id, missing string) (string, error) {
	parts := []string{"软件数据", "apps", id + ".json"}
	sha := commit
	for i, name := range parts {
		var tree struct {
			Truncated bool
			Tree      []struct{ Path, Mode, Type, SHA string }
		}
		if err := c.catalogGet(ctx, token, catalogPath+"/git/trees/"+sha, &tree); err != nil {
			return "", err
		}
		if tree.Truncated || tree.Tree == nil {
			return "", catalogErr("github")
		}
		sha = ""
		for _, e := range tree.Tree {
			if e.Path != name {
				continue
			}
			if (i < 2 && e.Type == "tree" && e.Mode == "040000") || (i == 2 && e.Type == "blob" && e.Mode == "100644") {
				sha = e.SHA
			}
			break
		}
		if !catalogSHA.MatchString(sha) {
			return "", catalogErr(missing)
		}
	}
	return sha, nil
}

func (c *contributor) catalogAppText(ctx context.Context, token, sha string) (string, error) {
	var blob struct {
		SHA, Encoding, Content string
		Size                   int
	}
	if err := c.catalogGet(ctx, token, catalogPath+"/git/blobs/"+sha, &blob); err != nil {
		return "", err
	}
	if blob.Size > catalogMaxSize {
		return "", catalogErr("invalid")
	}
	if blob.SHA != sha || blob.Encoding != "base64" || blob.Size < 0 {
		return "", catalogErr("github")
	}
	raw, err := base64.StdEncoding.DecodeString(blob.Content)
	if err != nil || len(raw) != blob.Size || !utf8.Valid(raw) {
		return "", catalogErr("github")
	}
	return string(raw), nil
}

func (c *contributor) getApp(ctx context.Context, token, id string) (sha, text string, err error) {
	if !catalogID.MatchString(id) {
		return "", "", catalogErr("invalid")
	}
	head, err := c.catalogHead(ctx, token)
	if err != nil {
		return "", "", err
	}
	sha, err = c.catalogAppSHA(ctx, token, head.SHA, id, "not-found")
	if err != nil {
		return "", "", err
	}
	text, err = c.catalogAppText(ctx, token, sha)
	return sha, text, err
}

func catalogContains(values []string, value string) bool {
	for _, v := range values {
		if v == value {
			return true
		}
	}
	return false
}

func catalogURL(value, kind string) bool {
	if value == "" {
		return true
	}
	if strings.ContainsAny(value, "\\") || strings.IndexFunc(value, func(r rune) bool { return r <= 32 || r == 127 }) >= 0 {
		return false
	}
	if kind == "icon" && catalogImage.MatchString(value) {
		return true
	}
	if kind == "download" && catalogObject.MatchString(value) {
		for _, s := range strings.Split(strings.TrimPrefix(value, "oss://releases/"), "/") {
			if s == "." || s == ".." {
				return false
			}
		}
		return true
	}
	u, err := url.Parse(value)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil
}

func catalogParse(text, id string) (map[string]any, error) {
	var data map[string]any
	if len(text) > catalogMaxSize || !utf8.ValidString(text) || json.Unmarshal([]byte(strings.TrimPrefix(text, "\uFEFF")), &data) != nil || data["id"] != id {
		return nil, catalogErr("invalid")
	}
	name, _ := data["name"].(string)
	category, _ := data["category"].(string)
	if strings.TrimSpace(name) == "" || !catalogContains(catalogCategories, category) {
		return nil, catalogErr("invalid")
	}
	fields := strings.Fields("name icon tagline description version size system website github author license notice store 维护备注")
	for _, key := range strings.Fields("name tagline description version size system author license notice") {
		fields = append(fields, key+"En", key+"Zh")
	}
	for _, key := range fields {
		if v, ok := data[key]; ok {
			if _, ok = v.(string); !ok {
				return nil, catalogErr("invalid")
			}
		}
	}
	for _, key := range []string{"icon", "website", "github", "store"} {
		if v, ok := data[key].(string); ok && !catalogURL(v, key) {
			return nil, catalogErr("invalid")
		}
	}
	if v, ok := data["sort"]; ok {
		if _, ok = v.(float64); !ok {
			return nil, catalogErr("invalid")
		}
	}
	if v, ok := data["platforms"]; ok {
		list, ok := v.([]any)
		if !ok {
			return nil, catalogErr("invalid")
		}
		for _, x := range list {
			key, _ := x.(string)
			if !catalogContains(catalogPlatforms, key) {
				return nil, catalogErr("invalid")
			}
		}
	}
	if v, ok := data["previews"]; ok {
		if res := dlNormalizePreviews(v); !res.ok {
			return nil, catalogErr("invalid")
		}
	}
	if v, ok := data["downloads"]; ok {
		list, ok := v.([]any)
		if !ok {
			return nil, catalogErr("invalid")
		}
		for _, x := range list {
			item, ok := x.(map[string]any)
			if !ok {
				return nil, catalogErr("invalid")
			}
			if _, ok = item["platform"].(string); !ok {
				return nil, catalogErr("invalid")
			}
			for _, key := range strings.Fields("platformEn platformZh note noteEn noteZh size sizeZh hash url kind") {
				if v, ok := item[key]; ok {
					if _, ok = v.(string); !ok {
						return nil, catalogErr("invalid")
					}
				}
			}
			if v, ok := item["kind"].(string); ok && !catalogContains([]string{"file", "page", "netdisk", "store"}, v) {
				return nil, catalogErr("invalid")
			}
			if v, ok := item["url"].(string); ok && !catalogURL(v, "download") {
				return nil, catalogErr("invalid")
			}
			if v, ok := item["hash"].(string); ok && v != "" {
				switch len(v) {
				case 32, 40, 56, 64, 96, 128:
				default:
					return nil, catalogErr("invalid")
				}
				if !catalogChecksum.MatchString(v) {
					return nil, catalogErr("invalid")
				}
			}
		}
	}
	return data, nil
}

func catalogMatches(repo *catalogRepository, upstream catalogRepository) bool {
	return repo != nil && repo.ID == upstream.ID && strings.EqualFold(repo.FullName, catalogRepo)
}

func (c *contributor) catalogFork(ctx context.Context, token string, user contributionUser, upstream catalogRepository) (catalogRepository, error) {
	var fork catalogRepository
	if strings.EqualFold(user.Login, "c1201y") {
		return fork, catalogErr("permission")
	}
	fullName := user.Login + "/ClassSoftwareHub"
	status, err := c.fetchJSON(ctx, http.MethodGet, catalogGitHub+"/repos/"+fullName, token, nil, &fork)
	if status == http.StatusNotFound && err == nil {
		var result struct {
			Errors []struct{ Code, Message string }
		}
		status, err = c.fetchJSON(ctx, http.MethodPost, catalogGitHub+catalogPath+"/forks", token, map[string]bool{"default_branch_only": true}, &result)
		if err != nil {
			return fork, err
		}
		if status == http.StatusAccepted {
			return fork, catalogPending()
		}
		if status == http.StatusUnprocessableEntity {
			for _, item := range result.Errors {
				if item.Code == "already_exists" || strings.Contains(strings.ToLower(item.Message), "name already exists") {
					return fork, catalogErr("fork-conflict")
				}
			}
		}
		return fork, catalogGitHubStatus(status, nil, http.StatusAccepted)
	}
	if err = catalogGitHubStatus(status, err, http.StatusOK); err != nil {
		return fork, err
	}
	if !strings.EqualFold(fork.FullName, fullName) || !strings.EqualFold(fork.Name, "ClassSoftwareHub") || !strings.EqualFold(fork.Owner.Login, user.Login) || fork.Owner.ID != user.ID || fork.ID <= 0 || fork.ID == upstream.ID || !fork.Fork || fork.Private || !fork.Permissions.Push {
		return fork, catalogErr("fork-conflict")
	}
	if fork.Parent == nil || fork.Source == nil {
		return fork, catalogPending()
	}
	if !catalogMatches(fork.Parent, upstream) || !catalogMatches(fork.Source, upstream) || fork.NodeID == "" {
		return fork, catalogErr("fork-conflict")
	}
	return fork, nil
}

type catalogMutation struct {
	Errors []struct{ Type, Message string }
	Data   struct {
		CreateRef struct {
			Ref struct {
				ID, Name string
				Target   struct{ OID string }
			}
		}
		CreateCommitOnBranch struct {
			Commit struct {
				OID     string
				Parents struct{ Nodes []struct{ OID string } }
			}
		}
	}
}

func (c *contributor) catalogGraph(ctx context.Context, token, query string, input map[string]any, out *catalogMutation) error {
	status, err := c.fetchJSON(ctx, http.MethodPost, catalogGitHub+"/graphql", token, map[string]any{"query": query, "variables": map[string]any{"input": input}}, out)
	if err = catalogGitHubStatus(status, err, http.StatusOK); err != nil {
		return err
	}
	for _, e := range out.Errors {
		msg := strings.ToLower(e.Message)
		switch {
		case e.Type == "RATE_LIMITED":
			return catalogErr("rate-limit")
		case e.Type == "FORBIDDEN":
			return catalogErr("permission")
		case e.Type == "STALE_DATA" || strings.Contains(msg, "expected head") || strings.Contains(msg, "expected branch to point"):
			return catalogErr("stale")
		case strings.Contains(msg, "empty repository") || strings.Contains(msg, "repository is empty") || strings.Contains(msg, "could not resolve to a commit"):
			return catalogPending()
		}
	}
	if len(out.Errors) > 0 {
		return catalogErr("github")
	}
	return nil
}

func (c *contributor) createPullRequest(ctx context.Context, token string, edit contributionEdit) (string, error) {
	if !catalogID.MatchString(edit.ID) || !catalogSHA.MatchString(edit.SHA) {
		return "", catalogErr("invalid")
	}
	proposed, err := catalogParse(edit.Text, edit.ID)
	if err != nil {
		return "", err
	}
	base, err := c.catalogHead(ctx, token)
	if err != nil {
		return "", err
	}
	sha, err := c.catalogAppSHA(ctx, token, base.SHA, edit.ID, "stale")
	if err != nil {
		return "", err
	}
	if sha != edit.SHA {
		return "", catalogErr("stale")
	}
	old, err := c.catalogAppText(ctx, token, sha)
	if err != nil {
		return "", err
	}
	var parsed any
	if json.Unmarshal([]byte(strings.TrimPrefix(old, "\uFEFF")), &parsed) == nil && reflect.DeepEqual(parsed, proposed) {
		return "", catalogErr("unchanged")
	}
	user, err := c.githubUser(ctx, token)
	if err != nil {
		return "", err
	}
	fork, err := c.catalogFork(ctx, token, user, base.Repo)
	if err != nil {
		return "", err
	}
	var forkCommit struct{ SHA string }
	status, err := c.fetchJSON(ctx, http.MethodGet, catalogGitHub+"/repos/"+fork.FullName+"/git/commits/"+base.SHA, token, nil, &forkCommit)
	if err == nil && (status == http.StatusNotFound || status == http.StatusConflict) {
		return "", catalogPending()
	}
	if err = catalogGitHubStatus(status, err, http.StatusOK); err != nil {
		return "", err
	}
	if forkCommit.SHA != base.SHA {
		return "", catalogErr("github")
	}

	var random [12]byte
	if _, err = rand.Read(random[:]); err != nil {
		return "", catalogErr("github")
	}
	branch := "csh-update-" + edit.ID + "-" + hex.EncodeToString(random[:])
	refName := "refs/heads/" + branch
	file := "软件数据/apps/" + edit.ID + ".json"
	title := "Update app data: " + edit.ID
	var created, changed catalogMutation
	// Write by immutable fork/ref IDs. The new commit atomically checks the branch's expected parent.
	err = c.catalogGraph(ctx, token, `mutation ($input: CreateRefInput!) { createRef(input:$input) { ref { id name target { oid } } } }`, map[string]any{"repositoryId": fork.NodeID, "name": refName, "oid": base.SHA}, &created)
	if err != nil {
		return "", err
	}
	ref := created.Data.CreateRef.Ref
	if ref.ID == "" || (ref.Name != branch && ref.Name != refName) || ref.Target.OID != base.SHA {
		return "", catalogErr("github")
	}
	err = c.catalogGraph(ctx, token, `mutation ($input: CreateCommitOnBranchInput!) { createCommitOnBranch(input:$input) { commit { oid parents(first: 2) { nodes { oid } } } } }`, map[string]any{
		"branch": map[string]string{"id": ref.ID}, "expectedHeadOid": base.SHA, "message": map[string]string{"headline": title},
		"fileChanges": map[string]any{"additions": []map[string]string{{"path": file, "contents": base64.StdEncoding.EncodeToString([]byte(edit.Text))}}},
	}, &changed)
	if err != nil {
		return "", err
	}
	commit := changed.Data.CreateCommitOnBranch.Commit
	if !catalogSHA.MatchString(commit.OID) || len(commit.Parents.Nodes) != 1 || commit.Parents.Nodes[0].OID != base.SHA {
		return "", catalogErr("github")
	}

	latest, err := c.catalogHead(ctx, token)
	if err != nil {
		return "", err
	}
	if latest.SHA != base.SHA || latest.Repo.DefaultBranch != base.Repo.DefaultBranch || latest.Repo.ID != base.Repo.ID {
		return "", catalogErr("stale")
	}
	var head catalogRef
	status, err = c.fetchJSON(ctx, http.MethodGet, catalogGitHub+"/repos/"+fork.FullName+catalogRefPath(branch), token, nil, &head)
	if err == nil && (status == http.StatusNotFound || status == http.StatusConflict) {
		return "", catalogErr("stale")
	}
	if err = catalogGitHubStatus(status, err, http.StatusOK); err != nil {
		return "", err
	}
	if head.Ref != refName || head.Object.Type != "commit" || head.Object.SHA != commit.OID {
		return "", catalogErr("stale")
	}

	reason := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(strings.TrimSpace(edit.Reason))
	body := "Proposed edit to `" + file + "`.\n\nReason:\n\n    " + strings.ReplaceAll(reason, "\n", "\n    ")
	var pr struct{ Number int64 }
	status, err = c.fetchJSON(ctx, http.MethodPost, catalogGitHub+catalogPath+"/pulls", token, map[string]any{
		"title": title, "body": body, "base": base.Repo.DefaultBranch, "head": user.Login + ":" + branch, "head_repo": fork.Name, "maintainer_can_modify": false,
	}, &pr)
	if err = catalogGitHubStatus(status, err, http.StatusCreated); err != nil {
		return "", err
	}
	if pr.Number <= 0 {
		return "", catalogErr("github")
	}
	return "https://github.com/" + catalogRepo + "/pull/" + strconv.FormatInt(pr.Number, 10), nil
}
