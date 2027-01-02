package api

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	contributionPrefix         = "/api/contribute"
	contributionCallback       = contributionPrefix + "/callback"
	contributionFlowCookie     = "__Host-csh-contrib-flow"
	contributionSessionCookie  = "__Host-csh-contrib-session"
	contributionFlowSeconds    = 600
	contributionSessionSeconds = 1800
	contributionTextMax        = 64 * 1024
	contributionBodyMax        = contributionTextMax*6 + 4096
	contributionGitHub         = "https://github.com"
	contributionGitHubAPI      = "https://api.github.com"
)

var (
	contributionIDPattern    = regexp.MustCompile(`^[a-z0-9-]{1,100}$`)
	contributionSHAPattern   = regexp.MustCompile(`^[a-f0-9]{40}$`)
	contributionTokenPattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	contributionLoginPattern = regexp.MustCompile(`(?i)^[a-z0-9][a-z0-9-]{0,38}$`)
	contributionRetryPattern = regexp.MustCompile(`^[0-9]{1,7}$`)
	configuredContributor    = sync.OnceValue(func() *contributor {
		return newContributor(os.Getenv, nil)
	})
)

type contributor struct {
	siteOrigin, publicOrigin, publicHost string
	clientID, clientSecret               string
	key                                  cipher.AEAD
	client                               *http.Client
}

type contributionError struct {
	Code       string
	RetryAfter string
}

func (e *contributionError) Error() string { return e.Code }

type contributionEdit struct {
	ID     string `json:"id"`
	SHA    string `json:"sha"`
	Text   string `json:"text"`
	Reason string `json:"reason"`
}

type contributionUser struct {
	Login string `json:"login"`
	ID    int64  `json:"id"`
	Type  string `json:"type"`
}

type contributionGrant struct {
	Expires  int64  `json:"exp"`
	State    string `json:"state,omitempty"`
	Verifier string `json:"verifier,omitempty"`
	Token    string `json:"token,omitempty"`
	UserID   int64  `json:"userID,omitempty"`
}

func contributionOrigin(raw string) (*url.URL, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || raw != "https://"+u.Host || u.Host != strings.ToLower(u.Host) {
		return nil, false
	}
	return u, true
}

func newContributor(getenv func(string) string, transport http.RoundTripper) *contributor {
	const env = "CSH_CONTRIB_"
	c := &contributor{}
	if site := getenv(env + "SITE_ORIGIN"); site != "" {
		if _, ok := contributionOrigin(site); ok {
			c.siteOrigin = site
		}
	}
	public := getenv(env + "PUBLIC_ORIGIN")
	endpoint, ok := contributionOrigin(public)
	clientID, clientSecret := getenv(env+"GITHUB_CLIENT_ID"), getenv(env+"GITHUB_CLIENT_SECRET")
	key, err := hex.DecodeString(getenv(env + "SESSION_KEY"))
	if c.siteOrigin == "" || !ok || c.siteOrigin == public || clientID == "" || clientSecret == "" || err != nil || len(key) != 32 {
		return c
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return c
	}
	c.key, err = cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return c
	}
	c.publicOrigin, c.publicHost = public, endpoint.Host
	c.clientID, c.clientSecret = clientID, clientSecret
	c.client = &http.Client{
		Transport:     transport,
		Timeout:       8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

func contributionJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func contributionFailure(w http.ResponseWriter, err error) {
	var failure *contributionError
	if !errors.As(err, &failure) {
		failure = &contributionError{Code: "github"}
	}
	var status int
	switch failure.Code {
	case "invalid", "unchanged":
		status = http.StatusBadRequest
	case "unauthenticated":
		status = http.StatusUnauthorized
	case "permission":
		status = http.StatusForbidden
	case "not-found":
		status = http.StatusNotFound
	case "stale", "fork-conflict", "fork-pending":
		status = http.StatusConflict
	case "rate-limit":
		status = http.StatusTooManyRequests
	case "unavailable":
		status = http.StatusServiceUnavailable
	case "github", "network":
		status = http.StatusBadGateway
	default:
		failure = &contributionError{Code: "github"}
		status = http.StatusBadGateway
	}
	if contributionRetryPattern.MatchString(failure.RetryAfter) {
		w.Header().Set("Retry-After", failure.RetryAfter)
	}
	contributionJSON(w, status, map[string]string{"code": failure.Code})
}

func contributionCookie(w http.ResponseWriter, name, value string, seconds int, sameSite http.SameSite) {
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: seconds, Secure: true, HttpOnly: true, SameSite: sameSite,
	})
}

func (c *contributor) cookieAAD(name string) []byte {
	return []byte("csh-contrib:v1:" + c.siteOrigin + ":" + c.publicOrigin + ":" + name)
}

func (c *contributor) seal(name string, grant contributionGrant) (string, error) {
	plain, err := json.Marshal(grant)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(c.key.Seal(nil, nil, plain, c.cookieAAD(name))), nil
}

func (c *contributor) open(r *http.Request, name string) (contributionGrant, bool) {
	var grant contributionGrant
	cookies := r.CookiesNamed(name)
	if len(cookies) != 1 || len(cookies[0].Value) > 3500 {
		return grant, false
	}
	sealed, err := base64.RawURLEncoding.Strict().DecodeString(cookies[0].Value)
	if err != nil {
		return grant, false
	}
	plain, err := c.key.Open(nil, nil, sealed, c.cookieAAD(name))
	if err != nil {
		return grant, false
	}
	if err := json.Unmarshal(plain, &grant); err != nil {
		return grant, false
	}
	return grant, grant.Expires > time.Now().Unix()
}

func contributionRandom() string {
	var data [32]byte
	_, _ = rand.Read(data[:]) // Go's crypto/rand.Reader never returns an error.
	return base64.RawURLEncoding.EncodeToString(data[:])
}

func contributionValidToken(token string) bool {
	return len(token) <= 1024 && contributionTokenPattern.MatchString(token)
}

func contributionNavigation(r *http.Request) bool {
	mode, dest := r.Header.Get("Sec-Fetch-Mode"), r.Header.Get("Sec-Fetch-Dest")
	return (mode == "" || mode == "navigate") && (dest == "" || dest == "document")
}

func (c *contributor) login(w http.ResponseWriter, r *http.Request) {
	if !contributionNavigation(r) {
		contributionFailure(w, &contributionError{Code: "permission"})
		return
	}
	state, verifier := contributionRandom(), contributionRandom()
	challenge := sha256.Sum256([]byte(verifier))
	sealed, err := c.seal(contributionFlowCookie, contributionGrant{State: state, Verifier: verifier, Expires: time.Now().Unix() + contributionFlowSeconds})
	if err != nil {
		contributionFailure(w, err)
		return
	}
	contributionCookie(w, contributionFlowCookie, sealed, contributionFlowSeconds, http.SameSiteLaxMode)
	params := url.Values{
		"client_id": {c.clientID}, "redirect_uri": {c.publicOrigin + contributionCallback}, "scope": {"public_repo"},
		"state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(challenge[:])}, "code_challenge_method": {"S256"},
	}
	http.Redirect(w, r, contributionGitHub+"/login/oauth/authorize?"+params.Encode(), http.StatusSeeOther)
}

func (c *contributor) callback(w http.ResponseWriter, r *http.Request) {
	target := c.siteOrigin + "/#/admin"
	if err := c.finishLogin(w, r); err != nil {
		target += "?login=failed"
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (c *contributor) finishLogin(w http.ResponseWriter, r *http.Request) error {
	if !contributionNavigation(r) {
		return &contributionError{Code: "permission"}
	}
	grant, ok := c.open(r, contributionFlowCookie)
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || !ok || len(query["state"]) != 1 || subtle.ConstantTimeCompare([]byte(query.Get("state")), []byte(grant.State)) != 1 {
		return &contributionError{Code: "invalid"}
	}
	contributionCookie(w, contributionFlowCookie, "", -1, http.SameSiteLaxMode)
	code := query.Get("code")
	if query.Has("error") || len(query["code"]) != 1 || code == "" || len(code) > 1024 {
		return &contributionError{Code: "invalid"}
	}
	form := url.Values{
		"client_id": {c.clientID}, "client_secret": {c.clientSecret}, "code": {code},
		"redirect_uri": {c.publicOrigin + contributionCallback}, "code_verifier": {grant.Verifier},
	}
	var oauth struct {
		Token     string `json:"access_token"`
		TokenType string `json:"token_type"`
		Scope     string `json:"scope"`
		Expires   *int   `json:"expires_in"`
		Error     string `json:"error"`
	}
	status, err := c.fetchJSON(r.Context(), http.MethodPost, contributionGitHub+"/login/oauth/access_token", "", form, &oauth)
	if err != nil {
		return err
	}
	if status != http.StatusOK || oauth.Error != "" || !strings.EqualFold(oauth.TokenType, "bearer") || strings.TrimSpace(oauth.Scope) != "public_repo" || !contributionValidToken(oauth.Token) {
		return &contributionError{Code: "permission"}
	}
	ttl := contributionSessionSeconds
	if oauth.Expires != nil {
		ttl = min(ttl, *oauth.Expires)
	}
	if ttl <= 0 {
		return &contributionError{Code: "unauthenticated"}
	}
	user, err := c.githubUser(r.Context(), oauth.Token)
	if err != nil {
		return err
	}
	sealed, err := c.seal(contributionSessionCookie, contributionGrant{Token: oauth.Token, UserID: user.ID, Expires: time.Now().Unix() + int64(ttl)})
	if err != nil {
		return err
	}
	contributionCookie(w, contributionSessionCookie, sealed, ttl, http.SameSiteStrictMode)
	return nil
}

func (c *contributor) githubUser(ctx context.Context, token string) (contributionUser, error) {
	var user contributionUser
	status, err := c.fetchJSON(ctx, http.MethodGet, contributionGitHubAPI+"/user", token, nil, &user)
	if err != nil {
		return user, err
	}
	switch status {
	case http.StatusUnauthorized:
		return user, &contributionError{Code: "unauthenticated"}
	case http.StatusForbidden:
		return user, &contributionError{Code: "permission"}
	case http.StatusOK:
	default:
		return user, &contributionError{Code: "github"}
	}
	if !contributionLoginPattern.MatchString(user.Login) || user.ID <= 0 || user.Type != "User" {
		return user, &contributionError{Code: "permission"}
	}
	return user, nil
}

func contributionRoute(path string) (name, method, id string) {
	switch strings.TrimPrefix(path, contributionPrefix) {
	case "/login":
		return "login", http.MethodGet, ""
	case "/callback":
		return "callback", http.MethodGet, ""
	case "/session":
		return "session", http.MethodGet, ""
	case "/logout":
		return "logout", http.MethodPost, ""
	case "/pull-requests":
		return "pull-requests", http.MethodPost, ""
	default:
		if id, ok := strings.CutPrefix(path, contributionPrefix+"/apps/"); ok {
			return "apps", http.MethodGet, id
		}
		return "", "", ""
	}
}

func (c *contributor) serve(w http.ResponseWriter, r *http.Request, claimKeys ...func(string)) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Add("Vary", "Origin")
	if c.publicHost != "" && !strings.EqualFold(r.Host, c.publicHost) {
		contributionFailure(w, &contributionError{Code: "permission"})
		return
	}
	origins := r.Header.Values("Origin")
	allowed := len(origins) == 1 && c.siteOrigin != "" && origins[0] == c.siteOrigin
	if allowed {
		h.Set("Access-Control-Allow-Origin", c.siteOrigin)
		h.Set("Access-Control-Allow-Credentials", "true")
		h.Set("Access-Control-Expose-Headers", "Retry-After")
	}
	name, method, id := contributionRoute(r.URL.Path)
	if name == "" {
		contributionFailure(w, &contributionError{Code: "not-found"})
		return
	}
	if r.Method == http.MethodOptions {
		h.Add("Vary", "Access-Control-Request-Method, Access-Control-Request-Headers")
		if !allowed || r.Header.Get("Access-Control-Request-Method") != method || name == "login" || name == "callback" || !contributionPreflightHeaders(r) {
			contributionFailure(w, &contributionError{Code: "permission"})
			return
		}
		h.Set("Access-Control-Allow-Methods", method)
		h.Set("Access-Control-Allow-Headers", "Content-Type")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != method {
		h.Set("Allow", method)
		contributionJSON(w, http.StatusMethodNotAllowed, map[string]string{"code": "invalid"})
		return
	}
	if (method == http.MethodPost || len(origins) != 0) && !allowed {
		contributionFailure(w, &contributionError{Code: "permission"})
		return
	}
	if c.key == nil {
		if name == "callback" && c.siteOrigin != "" {
			http.Redirect(w, r, c.siteOrigin+"/#/admin?login=failed", http.StatusSeeOther)
			return
		}
		contributionFailure(w, &contributionError{Code: "unavailable"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	r = r.WithContext(ctx)
	switch name {
	case "login":
		c.login(w, r)
		return
	case "callback":
		c.callback(w, r)
		return
	case "logout":
		contributionCookie(w, contributionSessionCookie, "", -1, http.SameSiteStrictMode)
		contributionCookie(w, contributionFlowCookie, "", -1, http.SameSiteLaxMode)
		contributionJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	grant, ok := c.open(r, contributionSessionCookie)
	if !ok || !contributionValidToken(grant.Token) || grant.UserID <= 0 {
		contributionFailure(w, &contributionError{Code: "unauthenticated"})
		return
	}
	switch name {
	case "session":
		user, err := c.githubUser(ctx, grant.Token)
		if err != nil {
			contributionFailure(w, err)
			return
		}
		if user.ID != grant.UserID {
			contributionFailure(w, &contributionError{Code: "unauthenticated"})
			return
		}
		contributionJSON(w, http.StatusOK, map[string]string{"login": user.Login})
	case "apps":
		if !contributionIDPattern.MatchString(id) {
			contributionFailure(w, &contributionError{Code: "invalid"})
			return
		}
		sha, text, err := c.getApp(ctx, grant.Token, id)
		if err != nil {
			contributionFailure(w, err)
			return
		}
		contributionJSON(w, http.StatusOK, map[string]string{"sha": sha, "text": text})
	case "pull-requests":
		edit, err := contributionSubmission(w, r)
		if err != nil {
			contributionFailure(w, err)
			return
		}
		link, err := c.createPullRequest(ctx, grant.Token, edit)
		if err != nil {
			contributionFailure(w, err)
			return
		}
		if len(claimKeys) > 0 && claimKeys[0] != nil {
			claimKeys[0](edit.Text)
		}
		contributionJSON(w, http.StatusCreated, map[string]string{"url": link})
	}
}

func contributionPreflightHeaders(r *http.Request) bool {
	for _, value := range r.Header.Values("Access-Control-Request-Headers") {
		for _, name := range strings.Split(value, ",") {
			if !strings.EqualFold(strings.TrimSpace(name), "Content-Type") {
				return false
			}
		}
	}
	return true
}

func contributionSubmission(w http.ResponseWriter, r *http.Request) (contributionEdit, error) {
	var edit contributionEdit
	invalid := &contributionError{Code: "invalid"}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.ContentLength > contributionBodyMax {
		return edit, invalid
	}
	body := http.MaxBytesReader(w, r.Body, contributionBodyMax)
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil || !utf8.Valid(data) || json.Unmarshal(data, &edit) != nil {
		return edit, invalid
	}
	trimmed := strings.TrimSpace(edit.Reason)
	if !contributionIDPattern.MatchString(edit.ID) || !contributionSHAPattern.MatchString(edit.SHA) || edit.Text == "" || len(edit.Text) > contributionTextMax || utf8.RuneCountInString(trimmed) < 2 || utf8.RuneCountInString(edit.Reason) > 500 {
		return edit, invalid
	}
	edit.Reason = trimmed
	return edit, nil
}

// fetchJSON never follows provider redirects. Non-success statuses are returned
// to the caller, except known rate limits, which carry a structured error.
func (c *contributor) fetchJSON(ctx context.Context, method, absoluteURL, token string, body any, result any) (int, error) {
	endpoint, err := url.Parse(absoluteURL)
	if err != nil || endpoint.User != nil || endpoint.Scheme != "https" || (endpoint.Host != "api.github.com" && (endpoint.Host != "github.com" || endpoint.Path != "/login/oauth/access_token" || token != "")) {
		return 0, &contributionError{Code: "github"}
	}
	var reader io.Reader
	var contentType string
	switch value := body.(type) {
	case nil:
	case url.Values:
		reader = strings.NewReader(value.Encode())
		contentType = "application/x-www-form-urlencoded"
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return 0, &contributionError{Code: "github"}
		}
		reader = bytes.NewReader(data)
		contentType = "application/json"
	}
	req, err := http.NewRequestWithContext(ctx, method, absoluteURL, reader)
	if err != nil {
		return 0, &contributionError{Code: "github"}
	}
	req.Header.Set("User-Agent", "ClassSoftwareHub-Contribute")
	req.Header.Set("Accept", "application/json")
	if endpoint.Host == "api.github.com" {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	res, err := c.client.Do(req)
	if err != nil {
		return 0, &contributionError{Code: "network"}
	}
	defer res.Body.Close()
	status := res.StatusCode
	if status >= 300 && status < 400 {
		return status, &contributionError{Code: "github"}
	}
	const maxResponse = 4 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil {
		return status, &contributionError{Code: "network"}
	}
	if len(data) > maxResponse {
		return status, &contributionError{Code: "github"}
	}
	var diagnostic struct {
		Message string `json:"message"`
	}
	if status == http.StatusForbidden {
		_ = json.Unmarshal(data, &diagnostic)
	}
	retry := res.Header.Get("Retry-After")
	if status == http.StatusTooManyRequests || (status == http.StatusForbidden && (retry != "" || res.Header.Get("X-RateLimit-Remaining") == "0" || strings.Contains(strings.ToLower(diagnostic.Message), "rate limit"))) {
		return status, &contributionError{Code: "rate-limit", RetryAfter: retry}
	}
	if result != nil && (len(data) != 0 || status != http.StatusNoContent) {
		if err := json.Unmarshal(data, result); err != nil && status >= 200 && status < 300 {
			return status, &contributionError{Code: "github"}
		}
	}
	return status, nil
}
