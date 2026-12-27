package api

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

const (
	contributionTestSite  = "https://example.test"
	contributionTestAPI   = "https://api.example.test"
	contributionTestToken = "mock-bearer-for-tests"
)

type contributionTransportFunc func(*http.Request) (*http.Response, error)

func (f contributionTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func contributionTestConfig(key string) string {
	return map[string]string{
		"CSH_CONTRIB_SITE_ORIGIN":          contributionTestSite,
		"CSH_CONTRIB_PUBLIC_ORIGIN":        contributionTestAPI,
		"CSH_CONTRIB_GITHUB_CLIENT_ID":     "unit-test-only",
		"CSH_CONTRIB_GITHUB_CLIENT_SECRET": "mock-client-secret",
		"CSH_CONTRIB_SESSION_KEY":          strings.Repeat("40", 32),
	}[key]
}

func contributionTestResponse(status int, text string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(text)), Header: make(http.Header)}
}

func contributionTestRequest(c *contributor, method, path, origin string, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, contributionTestAPI+contributionPrefix+path, nil)
	if origin != "" {
		r.Header.Set("Origin", origin)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	c.serve(w, r)
	return w
}

func TestContributionOAuthPKCEAndSession(t *testing.T) {
	var challenge string
	exchanges, users := 0, 0
	c := newContributor(contributionTestConfig, contributionTransportFunc(func(r *http.Request) (*http.Response, error) {
		if deadline, ok := r.Context().Deadline(); !ok || time.Until(deadline) > 8*time.Second {
			t.Fatalf("missing bounded provider context deadline: %v %v", deadline, ok)
		}
		switch r.URL.String() {
		case "https://github.com/login/oauth/access_token":
			exchanges++
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if r.Form.Get("client_secret") != contributionTestConfig("CSH_CONTRIB_GITHUB_CLIENT_SECRET") || r.Form.Get("code") != "one-time-code" || r.Form.Get("redirect_uri") != contributionTestAPI+contributionCallback {
				t.Fatalf("unexpected token exchange: %v", r.Form)
			}
			verification := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(verification[:]) != challenge {
				t.Fatal("PKCE verifier did not match challenge")
			}
			return contributionTestResponse(200, `{"access_token":"`+contributionTestToken+`","token_type":"bearer","scope":"public_repo","expires_in":120,"refresh_token":"not retained"}`), nil
		case "https://api.github.com/user":
			users++
			if r.Header.Get("Authorization") != "Bearer "+contributionTestToken {
				t.Fatal("missing server-side OAuth token")
			}
			return contributionTestResponse(200, `{"login":"tester","type":"User","id":1234}`), nil
		default:
			t.Fatalf("unexpected provider request %s", r.URL)
			return nil, fmt.Errorf("unexpected request")
		}
	}))
	login := contributionTestRequest(c, "GET", "/login?return=https://evil.test/", "", nil)
	location, err := url.Parse(login.Header().Get("Location"))
	if err != nil || login.Code != 303 || location.Host != "github.com" || location.Path != "/login/oauth/authorize" {
		t.Fatalf("bad login response %d %v", login.Code, login.Header())
	}
	query := location.Query()
	challenge = query.Get("code_challenge")
	state := query.Get("state")
	if len(challenge) != 43 || len(state) != 43 || query.Get("code_challenge_method") != "S256" || query.Get("scope") != "public_repo" || query.Get("redirect_uri") != contributionTestAPI+contributionCallback {
		t.Fatalf("invalid authorization parameters %v", query)
	}
	flow := login.Result().Cookies()[0]
	if flow.Name != contributionFlowCookie || flow.Path != "/" || flow.Domain != "" || !flow.Secure || !flow.HttpOnly || flow.SameSite != http.SameSiteLaxMode {
		t.Fatalf("bad OAuth cookie %v", flow)
	}
	wrong := contributionTestRequest(c, "GET", "/callback?code=one-time-code&state=other", "", flow)
	if wrong.Header().Get("Location") != contributionTestSite+"/#/admin?login=failed" || exchanges != 0 {
		t.Fatalf("invalid state not rejected: %v", wrong.Header())
	}
	good := contributionTestRequest(c, "GET", "/callback?code=one-time-code&state="+state+"&return=https://evil.test", "", flow)
	if good.Header().Get("Location") != contributionTestSite+"/#/admin" || exchanges != 1 || users != 1 {
		t.Fatalf("valid sign-in failed: %v", good.Header())
	}
	cookies := good.Result().Cookies()
	if len(cookies) != 2 || cookies[0].Name != contributionFlowCookie || cookies[0].MaxAge >= 0 {
		t.Fatalf("flow cookie not consumed: %v", cookies)
	}
	session := cookies[1]
	if session.Name != contributionSessionCookie || session.MaxAge != 120 || !session.Secure || !session.HttpOnly || session.Path != "/" || session.Domain != "" || session.SameSite != http.SameSiteStrictMode || strings.Contains(session.Value, contributionTestToken) {
		t.Fatalf("unsafe session cookie: %v", session)
	}
	read := contributionTestRequest(c, "GET", "/session", contributionTestSite, session)
	if read.Code != 200 || strings.TrimSpace(read.Body.String()) != `{"login":"tester"}` || users != 2 || read.Header().Get("Access-Control-Allow-Origin") != contributionTestSite || read.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("bad session response: %d %s", read.Code, read.Body)
	}
	logout := contributionTestRequest(c, "POST", "/logout", contributionTestSite, session)
	if logout.Code != 200 || len(logout.Result().Cookies()) != 2 || logout.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("did not clear session: %d %v", logout.Code, logout.Header())
	}
}

func TestContributionOriginAndSessionGuards(t *testing.T) {
	c := newContributor(contributionTestConfig, contributionTransportFunc(func(r *http.Request) (*http.Response, error) {
		t.Fatalf("unexpected provider call %s", r.URL)
		return nil, nil
	}))
	for _, origin := range []string{"", "null", "https://other.example.test", contributionTestSite + ".evil"} {
		w := contributionTestRequest(c, "POST", "/logout", origin, nil)
		if w.Code != 403 || w.Header().Get("Access-Control-Allow-Origin") != "" || len(w.Result().Cookies()) != 0 {
			t.Fatalf("bad %q CSRF handling: %d %v", origin, w.Code, w.Header())
		}
	}
	w := contributionTestRequest(c, "GET", "/session", contributionTestSite, nil)
	if w.Code != 401 {
		t.Fatalf("session without cookie: %d", w.Code)
	}
	valid, err := c.seal(contributionSessionCookie, contributionGrant{Token: contributionTestToken, UserID: 1234, Expires: time.Now().Unix() + 100})
	if err != nil {
		t.Fatal(err)
	}
	if valid[0] == 'A' {
		valid = "B" + valid[1:]
	} else {
		valid = "A" + valid[1:]
	}
	expired, err := c.seal(contributionSessionCookie, contributionGrant{Token: contributionTestToken, UserID: 1234, Expires: time.Now().Unix() - 1})
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{expired, valid} {
		w = contributionTestRequest(c, "GET", "/session", contributionTestSite, &http.Cookie{Name: contributionSessionCookie, Value: value})
		if w.Code != 401 {
			t.Fatalf("accepted invalid or expired cookie: %d", w.Code)
		}
	}
	r := httptest.NewRequest("OPTIONS", contributionTestAPI+contributionPrefix+"/pull-requests", nil)
	r.Header.Set("Origin", contributionTestSite)
	r.Header.Set("Access-Control-Request-Method", "POST")
	r.Header.Set("Access-Control-Request-Headers", "content-type")
	w = httptest.NewRecorder()
	c.serve(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Methods") != "POST" {
		t.Fatalf("preflight failed %d %v", w.Code, w.Header())
	}
	r.Header.Set("Access-Control-Request-Headers", "content-type, authorization")
	w = httptest.NewRecorder()
	c.serve(w, r)
	if w.Code != 403 {
		t.Fatalf("unexpected header allowed: %d", w.Code)
	}
	r = httptest.NewRequest("GET", "https://bad.example.test"+contributionPrefix+"/login", nil)
	w = httptest.NewRecorder()
	c.serve(w, r)
	if w.Code != 403 {
		t.Fatalf("wrong public host accepted: %d", w.Code)
	}
}

func TestContributionDisabledAndRateLimited(t *testing.T) {
	disabled := newContributor(func(key string) string {
		if key == "CSH_CONTRIB_SESSION_KEY" {
			return ""
		}
		return contributionTestConfig(key)
	}, nil)
	w := contributionTestRequest(disabled, "GET", "/session", contributionTestSite, nil)
	if w.Code != 503 || w.Header().Get("Access-Control-Allow-Origin") != contributionTestSite || strings.TrimSpace(w.Body.String()) != `{"code":"unavailable"}` {
		t.Fatalf("disabled routing did not fail closed: %d %v %s", w.Code, w.Header(), w.Body)
	}
	c := newContributor(contributionTestConfig, contributionTransportFunc(func(r *http.Request) (*http.Response, error) {
		res := contributionTestResponse(403, `{"message":"secondary rate limit"}`)
		res.Header.Set("Retry-After", "17")
		return res, nil
	}))
	session, err := c.seal(contributionSessionCookie, contributionGrant{Token: contributionTestToken, UserID: 1234, Expires: time.Now().Unix() + 100})
	if err != nil {
		t.Fatal(err)
	}
	w = contributionTestRequest(c, "GET", "/session", contributionTestSite, &http.Cookie{Name: contributionSessionCookie, Value: session})
	if w.Code != 429 || w.Header().Get("Retry-After") != "17" || strings.TrimSpace(w.Body.String()) != `{"code":"rate-limit"}` {
		t.Fatalf("rate limit not propagated: %d %v %s", w.Code, w.Header(), w.Body)
	}
}

func TestContributionProviderNeverRedirectsCredentials(t *testing.T) {
	calls := 0
	c := newContributor(contributionTestConfig, contributionTransportFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		res := contributionTestResponse(307, `{"message":"redirect"}`)
		res.Header.Set("Location", "https://evil.test/oauth")
		return res, nil
	}))
	_, err := c.fetchJSON(t.Context(), "GET", contributionGitHubAPI+"/user", contributionTestToken, nil, nil)
	if err == nil || calls != 1 {
		t.Fatalf("unexpected redirect handling: %v calls=%d", err, calls)
	}
}
