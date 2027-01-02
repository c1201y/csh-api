package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestCatalogValidate(t *testing.T) {
	const simple = `{"id":"demo","name":"示例","category":"system","platforms":["windows"],"downloads":[{"platform":"","url":"oss://releases/2026/软件.zip"}]}`
	if _, err := catalogParse(simple, "demo"); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`null`, `{"id":[]}`, strings.Replace(simple, `"demo"`, `"../demo"`, 1), strings.Replace(simple, `"system"`, `"not-a-category"`, 1), strings.Replace(simple, `"windows"`, `"not-a-platform"`, 1), strings.Replace(simple, `oss://releases/2026/软件.zip`, `oss://releases/../secret`, 1), strings.Replace(simple, `oss://releases/2026/软件.zip`, `javascript:alert(1)`, 1)} {
		if _, err := catalogParse(text, "demo"); err == nil {
			t.Errorf("accepted invalid data %s", text)
		}
	}
}

type catalogTransport func(*http.Request) (*http.Response, error)

func (f catalogTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCatalogPullRequest(t *testing.T) {
	const old = `{"id":"demo","name":"示例","category":"system","version":"1"}`
	const next = `{"id":"demo","name":"示例","category":"system","version":"2"}`
	oid := func(c string) string { return strings.Repeat(c, 40) }
	for _, scenario := range []string{"success", "stale", "unchanged", "new fork", "foreign fork", "base moved"} {
		t.Run(scenario, func(t *testing.T) {
			var branch string
			refs, writes, prWrites := 0, 0, 0
			repo := map[string]any{"id": 1, "full_name": catalogRepo, "default_branch": "main"}
			id, text := oid("d"), next
			if scenario == "stale" {
				id = oid("e")
			}
			if scenario == "unchanged" {
				text = old
			}
			token := "test-user-token"
			transport := catalogTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Host != "api.github.com" || r.Header.Get("Authorization") != "Bearer "+token {
					t.Fatalf("unexpected request %s", r.URL)
				}
				status := http.StatusOK
				var payload any
				ref := func(branch, sha string) map[string]any {
					return map[string]any{"ref": "refs/heads/" + branch, "object": map[string]string{"type": "commit", "sha": sha}}
				}
				tree := func(path, mode, kind, sha string) map[string]any {
					return map[string]any{"tree": []map[string]string{{"path": path, "mode": mode, "type": kind, "sha": sha}}, "truncated": false}
				}
				switch r.Method + " " + r.URL.Path {
				case "GET " + catalogPath:
					payload = repo
				case "GET " + catalogPath + "/git/ref/heads/main":
					refs++
					sha := oid("a")
					if scenario == "base moved" && refs > 1 {
						sha = oid("f")
					}
					payload = ref("main", sha)
				case "GET " + catalogPath + "/git/trees/" + oid("a"):
					payload = tree("软件数据", "040000", "tree", oid("b"))
				case "GET " + catalogPath + "/git/trees/" + oid("b"):
					payload = tree("apps", "040000", "tree", oid("c"))
				case "GET " + catalogPath + "/git/trees/" + oid("c"):
					payload = tree("demo.json", "100644", "blob", oid("d"))
				case "GET " + catalogPath + "/git/blobs/" + oid("d"):
					payload = map[string]any{"sha": oid("d"), "encoding": "base64", "content": base64.StdEncoding.EncodeToString([]byte(old)), "size": len(old)}
				case "GET /user":
					payload = map[string]any{"id": 2, "login": "contributor", "type": "User"}
				case "GET /repos/contributor/ClassSoftwareHub":
					payload = map[string]any{"id": 3, "node_id": "fork-id", "name": "ClassSoftwareHub", "full_name": "contributor/ClassSoftwareHub", "owner": map[string]any{"id": 2, "login": "contributor"}, "fork": scenario != "foreign fork", "permissions": map[string]bool{"push": true}, "parent": repo, "source": repo}
					if scenario == "new fork" {
						status = http.StatusNotFound
						payload = map[string]string{"message": "Not Found"}
					}
				case "POST " + catalogPath + "/forks":
					if scenario != "new fork" {
						t.Fatal("unexpected fork request")
					}
					status = http.StatusAccepted
					payload = map[string]any{}
				case "GET /repos/contributor/ClassSoftwareHub/git/commits/" + oid("a"):
					payload = map[string]string{"sha": oid("a")}
				case "POST /graphql":
					writes++
					var request struct {
						Query     string
						Variables struct{ Input map[string]json.RawMessage }
					}
					if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
						t.Fatal(err)
					}
					input := request.Variables.Input
					switch {
					case strings.Contains(request.Query, "CreateRefInput"):
						if string(input["repositoryId"]) != `"fork-id"` || string(input["oid"]) != `"`+oid("a")+`"` {
							t.Fatalf("incorrect branch origin: %s", input)
						}
						var refName string
						_ = json.Unmarshal(input["name"], &refName)
						branch = strings.TrimPrefix(refName, "refs/heads/")
						payload = map[string]any{"data": map[string]any{"createRef": map[string]any{"ref": map[string]any{"id": "ref-id", "name": branch, "target": map[string]string{"oid": oid("a")}}}}}
					case strings.Contains(request.Query, "CreateCommitOnBranchInput"):
						var changes struct {
							Additions []struct{ Path, Contents string }
						}
						if err := json.Unmarshal(input["fileChanges"], &changes); err != nil {
							t.Fatal(err)
						}
						if string(input["expectedHeadOid"]) != `"`+oid("a")+`"` || string(input["branch"]) != `{"id":"ref-id"}` || len(changes.Additions) != 1 || changes.Additions[0].Path != "软件数据/apps/demo.json" || changes.Additions[0].Contents != base64.StdEncoding.EncodeToString([]byte(next)) {
							t.Fatalf("unexpected commit contents: %s", input)
						}
						payload = json.RawMessage(`{"data":{"createCommitOnBranch":{"commit":{"oid":"` + oid("e") + `","parents":{"nodes":[{"oid":"` + oid("a") + `"}]}}}}}`)
					default:
						t.Fatal("unexpected GraphQL mutation")
					}
				case "GET /repos/contributor/ClassSoftwareHub/git/ref/heads/" + branch:
					payload = ref(branch, oid("e"))
				case "POST " + catalogPath + "/pulls":
					prWrites++
					var pr map[string]any
					if err := json.NewDecoder(r.Body).Decode(&pr); err != nil {
						t.Fatal(err)
					}
					if pr["base"] != "main" || pr["head"] != "contributor:"+branch || pr["maintainer_can_modify"] != false {
						t.Fatalf("unexpected PR: %v", pr)
					}
					status = http.StatusCreated
					payload = map[string]int{"number": 42}
				default:
					t.Fatalf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				buf, err := json.Marshal(payload)
				if err != nil {
					t.Fatal(err)
				}
				return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(string(buf)))}, nil
			})
			c := &contributor{client: &http.Client{Transport: transport}}
			url, err := c.createPullRequest(context.Background(), token, contributionEdit{ID: "demo", SHA: id, Text: text, Reason: "更新版本"})
			wantCode := map[string]string{"stale": "stale", "unchanged": "unchanged", "new fork": "fork-pending", "foreign fork": "fork-conflict", "base moved": "stale"}[scenario]
			if scenario == "success" {
				if err != nil || url != "https://github.com/c1201y/ClassSoftwareHub/pull/42" || writes != 2 || prWrites != 1 {
					t.Fatalf("url=%s err=%v writes=%d PRs=%d", url, err, writes, prWrites)
				}
			} else {
				var failure *contributionError
				if !errors.As(err, &failure) || failure.Code != wantCode || prWrites != 0 || (scenario != "base moved" && writes != 0) {
					t.Fatalf("want %s; url=%s err=%v writes=%d PRs=%d", wantCode, url, err, writes, prWrites)
				}
			}
		})
	}
}
