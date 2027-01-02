package api

// Aliyun OSS V4 presigning helpers (spec-core.md §2). The signing derivation is
// shared across PUT/POST/GET/signed-URL helpers: the secret is prefixed with the
// literal "aliyun_v4" and the HMAC key for each derivation step is the raw
// 32-byte digest of the previous step (never a hex string).

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// signEnv is the minimal env surface needed for OSS signing.
type signEnv interface {
	Get(key, fallback string) string
}

// ---------------------------------------------------------------------------
// Generic helpers (shared with announce/status handlers).
// ---------------------------------------------------------------------------

var ossMultiDotRe = regexp.MustCompile(`\.{2,}`)

func pad2(n int) string {
	if n < 0 {
		n = -n
	}
	return fmt.Sprintf("%02d", n)
}

// uriEncode implements RFC3986 encoding as JS encodeURIComponent plus escapes
// for the unreserved-looking characters ! ' ( ) *.
func uriEncode(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// jsEncodeURIComponent is encodeURIComponent used to build the response
// content-disposition header. It escapes UTF-8 bytes as %XX but leaves the
// characters ! ' ( ) * unescaped (JS encodeURIComponent behavior).
func jsEncodeURIComponent(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' ||
			c == '!' || c == '\'' || c == '(' || c == ')' || c == '*' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

func toHex(b []byte) string { return hex.EncodeToString(b) }

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func hmacSHA256Hex(key []byte, data string) string {
	return hex.EncodeToString(hmacSHA256(key, []byte(data)))
}

// ctEqual is a constant-time string comparison.
func ctEqual(a, b string) bool {
	return hmac.Equal([]byte(a), []byte(b))
}

// toBase64Std is btoa(UTF-8(text)).
func toBase64Std(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// ossSafeName mirrors ossSafeName() from §1.2.
func ossSafeName(raw string) string {
	base := raw
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	// UNSAFE_NAME_RE: control chars, bidi/zero-width marks, slash-alikes,
	// Windows reserved characters, % and # -> '_'. The JS regex uses '+', so
	// consecutive unsafe characters collapse into a single underscore.
	isUnsafe := func(r rune) bool {
		return r <= 0x1f || r == 0x7f ||
			(r >= 0x200b && r <= 0x200f) || (r >= 0x202a && r <= 0x202e) ||
			(r >= 0x2066 && r <= 0x2069) || strings.ContainsRune(`\:*?"<>|%#`, r)
	}
	var b strings.Builder
	inUnsafe := false
	for _, r := range base {
		if isUnsafe(r) {
			if !inUnsafe {
				b.WriteByte('_')
				inUnsafe = true
			}
		} else {
			b.WriteRune(r)
			inUnsafe = false
		}
	}
	base = b.String()
	base = strings.TrimLeft(base, ".")
	base = ossMultiDotRe.ReplaceAllString(base, ".")
	base = strings.TrimRight(base, " .")
	base = strings.TrimSpace(base)
	if base == "" {
		base = "file"
	}
	return truncateRunes(base, 100)
}

// truncateRunes cuts a UTF-8 string to at most max runes.
func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

// sniffImage returns the MIME type by magic bytes, or "".
func sniffImage(b []byte) string {
	has := func(off int, sig ...byte) bool {
		if off+len(sig) > len(b) {
			return false
		}
		for i, v := range sig {
			if b[off+i] != v {
				return false
			}
		}
		return true
	}
	switch {
	case has(0, 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a):
		return "image/png"
	case has(0, 0xff, 0xd8, 0xff):
		return "image/jpeg"
	case has(0, 0x47, 0x49, 0x46, 0x38):
		return "image/gif"
	case has(0, 0x42, 0x4d):
		return "image/bmp"
	case has(0, 0x52, 0x49, 0x46, 0x46) && has(8, 0x57, 0x45, 0x42, 0x50):
		return "image/webp"
	case has(0, 0x00, 0x00, 0x01, 0x00):
		return "image/x-icon"
	}
	return ""
}

// ---------------------------------------------------------------------------
// OSS V4 signing core.
// ---------------------------------------------------------------------------

const ossAlgo = "OSS4-HMAC-SHA256"

type ossV4Context struct {
	region     string
	endpoint   string
	bucket     string
	host       string
	dateStr    string
	amzDate    string
	scope      string
	keyID      string
	secret     string
	publicBase string
}

func newOSSV4Context(env signEnv, now time.Time) ossV4Context {
	u := now.UTC()
	region := strings.TrimSpace(env.Get("OSS_REGION", "cn-shanghai"))
	endpoint := strings.TrimSpace(env.Get("OSS_ENDPOINT", ""))
	if endpoint == "" {
		endpoint = "oss-" + region + ".aliyuncs.com"
	}
	bucket := strings.TrimSpace(env.Get("OSS_BUCKET", ""))
	dateStr := u.Format("20060102")
	return ossV4Context{
		region:     region,
		endpoint:   endpoint,
		bucket:     bucket,
		host:       bucket + "." + endpoint,
		dateStr:    dateStr,
		amzDate:    dateStr + "T" + u.Format("150405") + "Z",
		scope:      dateStr + "/" + region + "/oss/aliyun_v4_request",
		keyID:      strings.TrimSpace(env.Get("OSS_ACCESS_KEY_ID", "")),
		secret:     env.Get("OSS_ACCESS_KEY_SECRET", ""),
		publicBase: strings.TrimSpace(env.Get("OSS_PUBLIC_BASE", "")),
	}
}

// ossSigningKey derives the V4 signing key from the aliyan_v4-prefixed secret.
func ossSigningKey(secret, dateStr, region string) []byte {
	seed := []byte("aliyun_v4" + secret)
	kDate := hmacSHA256(seed, []byte(dateStr))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("oss"))
	return hmacSHA256(kService, []byte("aliyun_v4_request"))
}

func encodeOSSKey(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = uriEncode(p)
	}
	return strings.Join(parts, "/")
}

// ossCanonicalQuery builds canonicalQuery by sorting keys.
func ossCanonicalQuery(query map[string]string) string {
	keys := make([]string, 0, len(query))
	for k := range query {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, uriEncode(k)+"="+uriEncode(query[k]))
	}
	return strings.Join(parts, "&")
}

// ossV4Signature performs the canonical-request signature derivation.
func (ctx ossV4Context) signature(method, encKey, canonicalQuery, canonicalHeaders, additionalHeaders string) string {
	canonicalURI := "/" + ctx.bucket + "/" + encKey
	canonicalRequest := strings.Join([]string{
		method, canonicalURI, canonicalQuery, canonicalHeaders, additionalHeaders, "UNSIGNED-PAYLOAD",
	}, "\n")
	stringToSign := strings.Join([]string{
		ossAlgo, ctx.amzDate, ctx.scope, sha256Hex(canonicalRequest),
	}, "\n")
	return hmacSHA256Hex(ossSigningKey(ctx.secret, ctx.dateStr, ctx.region), stringToSign)
}

// ossPresignPut returns the PUT presigned URL, public URL and bare host.
func ossPresignPut(env signEnv, key, contentType string, expiresIn int, now time.Time) (url, publicURL, host string) {
	ctx := newOSSV4Context(env, now)
	encKey := encodeOSSKey(key)
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         ctx.keyID + "/" + ctx.scope,
		"x-oss-date":               ctx.amzDate,
		"x-oss-expires":            strconv.Itoa(expiresIn),
		"x-oss-signature-version":  ossAlgo,
	}
	canonicalQuery := ossCanonicalQuery(query)
	canonicalHeaders := "content-type:" + contentType + "\nhost:" + ctx.host + "\n"
	sig := ctx.signature("PUT", encKey, canonicalQuery, canonicalHeaders, "host")
	url = "https://" + ctx.host + "/" + encKey + "?" + canonicalQuery + "&x-oss-signature=" + sig
	base := ctx.publicBase
	if base == "" {
		base = "https://" + ctx.host
	}
	base = strings.TrimRight(base, "/")
	publicURL = base + "/" + encKey
	return url, publicURL, ctx.host
}

// ossPresignPost returns the POST policy form fields.
func ossPresignPost(env signEnv, key, contentType string, maxBytes int64, expiresIn int, now time.Time) (string, map[string]any) {
	ctx := newOSSV4Context(env, now)
	credential := ctx.keyID + "/" + ctx.dateStr + "/" + ctx.region + "/oss/aliyun_v4_request"
	if maxBytes < 1 {
		maxBytes = 1
	}
	expiration := now.Add(time.Duration(expiresIn) * time.Second).UTC().Format("2006-01-02T15:04:05.000Z")
	policy := map[string]any{
		"expiration": expiration,
		"conditions": []any{
			[]any{"eq", "$key", key},
			[]any{"eq", "$Content-Type", contentType},
			[]any{"content-length-range", 1, maxBytes},
			map[string]any{"x-oss-signature-version": ossAlgo},
			map[string]any{"x-oss-credential": credential},
			map[string]any{"x-oss-date": ctx.amzDate},
		},
	}
	// json.Marshal on a map produces deterministic key order in Go (sorted),
	// which is fine: the policy JSON is signed as-is and OSS validates the
	// decoded object, not its byte-for-byte serialization.
	policyBytes, _ := json.Marshal(policy)
	policyJSON := string(policyBytes)
	policyB64 := toBase64Std(policyJSON)
	sig := hmacSHA256Hex(ossSigningKey(ctx.secret, ctx.dateStr, ctx.region), policyB64)
	fields := map[string]any{
		"key":                     key,
		"policy":                  policyB64,
		"x-oss-signature-version": ossAlgo,
		"x-oss-credential":        credential,
		"x-oss-date":              ctx.amzDate,
		"x-oss-signature":         sig,
		"Content-Type":            contentType,
		"success_action_status":   "200",
	}
	return "https://" + ctx.host, fields
}

// ossPresignGet returns a GET presigned URL for downloading a private object.
func ossPresignGet(env signEnv, key string, expiresIn int, fileName string, now time.Time) string {
	ctx := newOSSV4Context(env, now)
	encKey := encodeOSSKey(key)
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         ctx.keyID + "/" + ctx.scope,
		"x-oss-date":               ctx.amzDate,
		"x-oss-expires":            strconv.Itoa(expiresIn),
		"x-oss-signature-version":  ossAlgo,
	}
	if fileName != "" {
		query["response-content-disposition"] = "attachment; filename*=UTF-8''" + jsEncodeURIComponent(fileName)
	}
	canonicalQuery := ossCanonicalQuery(query)
	canonicalHeaders := "host:" + ctx.host + "\n"
	sig := ctx.signature("GET", encKey, canonicalQuery, canonicalHeaders, "host")
	return "https://" + ctx.host + "/" + encKey + "?" + canonicalQuery + "&x-oss-signature=" + sig
}

// ossSignedUrl mirrors ossSignedUrl(): arbitrary method + extra query params,
// 900-second expiry, used by the status OSS probe.
func ossSignedUrl(env signEnv, method, key string, extraQuery map[string]string, now time.Time) string {
	ctx := newOSSV4Context(env, now)
	encKey := encodeOSSKey(key)
	query := map[string]string{
		"x-oss-additional-headers": "host",
		"x-oss-credential":         ctx.keyID + "/" + ctx.scope,
		"x-oss-date":               ctx.amzDate,
		"x-oss-expires":            "900",
		"x-oss-signature-version":  ossAlgo,
	}
	for k, v := range extraQuery {
		query[k] = v
	}
	canonicalQuery := ossCanonicalQuery(query)
	canonicalHeaders := "host:" + ctx.host + "\n"
	sig := ctx.signature(method, encKey, canonicalQuery, canonicalHeaders, "host")
	return "https://" + ctx.host + "/" + encKey + "?" + canonicalQuery + "&x-oss-signature=" + sig
}
