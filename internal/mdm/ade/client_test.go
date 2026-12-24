package ade

import (
	"context"
	"crypto/hmac"
	"crypto/sha1" // #nosec G505 -- independent fixture verification of Apple's required ADE OAuth 1.0a HMAC-SHA1 signature.
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const cursorSentinel = "abcdef0123456789abcdef0123456789"

var fixtureNow = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

type fixtureTransport func(*http.Request) (*http.Response, error)

func (f fixtureTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(status int, body, session string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"X-Adm-Auth-Session": []string{session}}, Body: io.NopCloser(strings.NewReader(body))}
}

type fixtureBodyFailure struct{}

func (fixtureBodyFailure) Read([]byte) (int, error) {
	return 0, fmt.Errorf("synthetic body failure %s SESSION-REJECTED", cursorSentinel)
}
func failedBodyResponse(status int) *http.Response {
	r := response(status, "", "SESSION-REJECTED")
	r.Body = io.NopCloser(io.MultiReader(strings.NewReader(`{"echo":"`+cursorSentinel+`"}`), fixtureBodyFailure{}))
	return r
}
func assertSafeExchangeError(t *testing.T, err error, status int) {
	t.Helper()
	errorCode(t, err, "invalid-response")
	var e *ADEError
	if !errors.As(err, &e) || e.HTTPStatus != status {
		t.Fatalf("known response status lost: %v", err)
	}
	for _, s := range []string{cursorSentinel, url.QueryEscape(cursorSentinel), "synthetic body failure", "SESSION-REJECTED"} {
		if strings.Contains(fmt.Sprintf("%#v", err), s) {
			t.Fatal("exchange error exposed private body/header/cause")
		}
	}
}
func tokenJSON(expiry string) []byte {
	return []byte(fmt.Sprintf(`{"consumer_key":"consumer +/","consumer_secret":"secret &/","access_token":"access +/","access_secret":"access-secret &/","access_token_expiry":%s}`, expiry))
}
func fixtureFile(t *testing.T, raw []byte) CredentialCoordinates {
	t.Helper()
	// Outside the repository tree: a file written under it would change the inputs Go's test
	// cache records for this package, and the root directory's listing for every test that walks it.
	path, err := filepath.Abs(filepath.Join(t.TempDir(), "token.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(raw)
	return CredentialCoordinates{path, "sha256:" + hex.EncodeToString(digest[:])}
}
func checkedTransport(t *testing.T, f fixtureTransport) fixtureTransport {
	t.Helper()
	return func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" || r.URL.User != nil || r.URL.Fragment != "" {
			t.Fatalf("forbidden nonfixture request")
		}
		allowed := map[string]string{"/session": "GET", "/server/devices": "POST", "/devices/sync": "POST", "/profile/devices": "PUT", "/device/activationlock": "POST"}
		if r.URL.Path == "/profile" {
			if r.Method != "GET" && r.Method != "POST" {
				t.Fatal("wrong profile method")
			}
		} else if allowed[r.URL.Path] != r.Method {
			t.Fatal("outside operation allowlist")
		}
		if r.URL.RawQuery != "" && (r.URL.Path != "/profile" || r.Method != "GET" || len(r.URL.Query()) != 1 || r.URL.Query().Get("profile_uuid") == "") {
			t.Fatal("forbidden query")
		}
		if strings.Contains(r.URL.String(), cursorSentinel) || r.Header.Get("User-Agent") == "" || r.Header.Get("X-Server-Protocol-Version") != "10" {
			t.Fatal("URL secrecy or mandatory header contract")
		}
		return f(r)
	}
}
func clientFixture(t *testing.T, now func() time.Time, f fixtureTransport) (*Client, CredentialCoordinates) {
	t.Helper()
	src, _ := NewFileTokenSource(now)
	c, err := NewClient(ClientConfig{UserAgent: "BrewMDM fixture", Now: now, Transport: checkedTransport(t, f)}, src)
	if err != nil {
		t.Fatal(err)
	}
	coords := fixtureFile(t, tokenJSON(strconv.Quote(fixtureNow.Add(time.Hour).Format(time.RFC3339Nano))))
	if err := c.BindCredential(context.Background(), coords); err != nil {
		t.Fatal(err)
	}
	return c, coords
}
func errorCode(t *testing.T, err error, want ADEErrorCode) {
	t.Helper()
	var e *ADEError
	if !errors.As(err, &e) || e == nil || e.Code != want {
		t.Fatalf("safe error got %v want %s", err, want)
	}
	if errors.Unwrap(err) != nil {
		t.Fatal("raw cause escaped")
	}
}
func pageJSON(sync bool) string {
	op := ""
	if sync {
		op = `,"op_type":"modified","op_date":"2030-01-01T01:02:03.123456789+01:00"`
	}
	return `{"cursor":"` + cursorSentinel + `","fetched_until":"2030-01-01T00:00:00Z","more_to_follow":true,"devices":[{"serial_number":"SYNTHETIC-1"` + op + `}]}`
}
func checkOAuth(t *testing.T, r *http.Request) {
	t.Helper()
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "OAuth ") {
		t.Fatal("OAuth absent")
	}
	p := url.Values{}
	for _, kv := range strings.Split(strings.TrimPrefix(auth, "OAuth "), ", ") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			t.Fatal("bad OAuth")
		}
		value, err := url.QueryUnescape(strings.Trim(pair[1], `"`))
		if err != nil {
			t.Fatal(err)
		}
		p.Set(pair[0], value)
	}
	signature := p.Get("oauth_signature")
	p.Del("oauth_signature")
	if p.Get("oauth_consumer_key") != "consumer +/" || p.Get("oauth_token") != "access +/" || p.Get("oauth_timestamp") != strconv.FormatInt(fixtureNow.Unix(), 10) || p.Get("oauth_signature_method") != "HMAC-SHA1" || p.Get("oauth_version") != "1.0" {
		t.Fatal("OAuth field contract")
	}
	nonce, err := hex.DecodeString(p.Get("oauth_nonce"))
	if err != nil || len(nonce) < 16 {
		t.Fatal("nonce entropy bound")
	}
	encode := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	normalized := strings.ReplaceAll(p.Encode(), "+", "%20")
	mac := hmac.New(sha1.New, []byte(encode("secret &/")+"&"+encode("access-secret &/")))
	_, _ = mac.Write([]byte("GET&" + encode("https://mdmenrollment.apple.com/session") + "&" + encode(normalized)))
	if signature != base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
		t.Fatal("actual OAuth signature differs")
	}
}
func TestPublicClientPaginationRotationAndSafeErrors(t *testing.T) {
	t.Parallel()
	calls := 0
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		calls++
		switch calls {
		case 1:
			checkOAuth(t, r)
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		case 2:
			if r.Header.Get("X-ADM-Auth-Session") != "SESSION-A" {
				t.Fatal("initial session")
			}
			return response(200, pageJSON(false), "SESSION-ROTATED"), nil
		case 3:
			body, _ := io.ReadAll(r.Body)
			var input map[string]any
			if json.Unmarshal(body, &input) != nil || input["cursor"] != cursorSentinel || r.Header.Get("X-ADM-Auth-Session") != "SESSION-ROTATED" {
				t.Fatal("continuation body or rotation missing")
			}
			return response(400, `{"error":"EXPIRED_CURSOR","echo":"`+cursorSentinel+`"}`, "SESSION-ERROR-ROTATED"), nil
		case 4:
			if r.Header.Get("X-ADM-Auth-Session") != "SESSION-ERROR-ROTATED" {
				t.Fatal("error response rotation lost")
			}
			return nil, fmt.Errorf("transport https://example.invalid/%s SESSION-A secret &/", cursorSentinel)
		default:
			t.Fatal("unexpected request")
			return nil, errors.New("fixture")
		}
	})
	page, err := c.FetchDevices(context.Background(), "")
	if err != nil || len(page.devices) != 1 || page.devices[0].OpType != nil {
		t.Fatalf("fetch boundary %v", err)
	}
	_, err = c.FetchDevices(context.Background(), page.cursor)
	errorCode(t, err, "EXPIRED_CURSOR")
	_, err = c.SyncDevices(context.Background(), cursorSentinel)
	if strings.Contains(fmt.Sprintf("%v", err), cursorSentinel) {
		t.Fatal("actual returned error leaked cursor sentinel")
	}
	errorCode(t, err, "upstream-unavailable")
	for _, value := range []any{err, page, c, *c, c.cache, c.cache.token, *c.cache.token, c.cache.coordinates} {
		for _, format := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			output := fmt.Sprintf(format, value)
			for _, sentinel := range []string{cursorSentinel, "SESSION-A", "SESSION-ROTATED", "consumer +/", "secret &/", "access-secret &/", c.cache.coordinates.Reference, c.cache.coordinates.Version} {
				if strings.Contains(output, sentinel) {
					t.Fatal("formatted private state leaked")
				}
			}
		}
	}
	if calls != 4 {
		t.Fatal("wrong actual request count")
	}
}
func TestPublicClientExpiryAndReplacement(t *testing.T) {
	t.Parallel()
	now := fixtureNow
	calls := 0
	sessions := 0
	current := ""
	c, a := clientFixture(t, func() time.Time { return now }, func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Path == "/session" {
			sessions++
			current = fmt.Sprintf("SESSION-%d", sessions)
			return response(200, `{"auth_session_token":"`+current+`"}`, ""), nil
		}
		if r.Header.Get("X-ADM-Auth-Session") != current {
			t.Fatal("stale cached session")
		}
		return response(200, pageJSON(false), ""), nil
	})
	if _, err := c.FetchDevices(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	// Same path, different exact bytes/version is a distinct credential generation.
	bRaw := append(tokenJSON(strconv.Quote(fixtureNow.Add(2*time.Hour).Format(time.RFC3339Nano))), '\n')
	if err := os.WriteFile(a.Reference, bRaw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(bRaw)
	b := CredentialCoordinates{a.Reference, "sha256:" + hex.EncodeToString(sum[:])}
	if err := c.BindCredential(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchDevices(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if sessions != 2 {
		t.Fatal("replacement reused old session")
	}
	before := calls
	missing := CredentialCoordinates{b.Reference + "-absent", b.Version}
	errorCode(t, c.BindCredential(context.Background(), missing), "credential-unavailable")
	_, err := c.FetchDevices(context.Background(), "")
	errorCode(t, err, "credential-unavailable")
	if calls != before {
		t.Fatal("failed B fell back to A")
	}
	if err := c.BindCredential(context.Background(), b); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchDevices(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	before = calls
	now = fixtureNow.Add(2 * time.Hour)
	_, err = c.FetchDevices(context.Background(), cursorSentinel)
	errorCode(t, err, "credential-expired")
	if calls != before {
		t.Fatal("expired credential sent next page using cached session")
	}
}
func TestPublicClientRetryExpiryAndRedirectRefusal(t *testing.T) {
	t.Parallel()
	t.Run("expiry-before-refresh", func(t *testing.T) {
		now := fixtureNow
		calls := 0
		c, _ := clientFixture(t, func() time.Time { return now }, func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			now = fixtureNow.Add(time.Hour)
			return response(401, `{"error":"SESSION_EXPIRED"}`, ""), nil
		})
		_, err := c.FetchDevices(context.Background(), "")
		errorCode(t, err, "credential-expired")
		if calls != 2 {
			t.Fatal("expired retry reached transport")
		}
	})
	t.Run("one-refresh-only", func(t *testing.T) {
		calls := 0
		nonces := map[string]bool{}
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == "/session" {
				checkOAuth(t, r)
				auth := r.Header.Get("Authorization")
				if nonces[auth] {
					t.Fatal("nonce reused")
				}
				nonces[auth] = true
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			return response(401, `{"error":"SESSION_EXPIRED"}`, ""), nil
		})
		_, err := c.FetchDevices(context.Background(), "")
		errorCode(t, err, "upstream-rejected")
		if calls != 4 {
			t.Fatal("retry not exactly bounded")
		}
	})
	t.Run("access-denied-terminal", func(t *testing.T) {
		calls := 0
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			return response(401, `{"error":"ACCESS_DENIED"}`, ""), nil
		})
		_, err := c.FetchDevices(context.Background(), "")
		errorCode(t, err, "ACCESS_DENIED")
		if calls != 2 {
			t.Fatal("terminal denial retried")
		}
		_, err = c.FetchDevices(context.Background(), "")
		errorCode(t, err, "credential-unavailable")
		if calls != 2 {
			t.Fatal("terminal denial left credential authority usable")
		}
	})
	for _, kind := range []string{"503", "transport", "malformed"} {
		t.Run("transient-session-"+kind, func(t *testing.T) {
			calls := 0
			c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					return response(200, `{"auth_session_token":"SESSION-OLD"}`, ""), nil
				case 2:
					if r.Header.Get("X-ADM-Auth-Session") != "SESSION-OLD" {
						t.Fatal("initial session missing")
					}
					return response(401, `{"error":"SESSION_EXPIRED"}`, ""), nil
				case 3:
					if r.URL.Path != "/session" {
						t.Fatal("refresh did not request session")
					}
					if kind == "transport" {
						return nil, errors.New("synthetic transient transport")
					}
					if kind == "malformed" {
						return response(200, `{"auth_session_token":null}`, "SESSION-REJECTED"), nil
					}
					return response(503, `{"error":"TEMPORARY_FAILURE"}`, "SESSION-REJECTED"), nil
				case 4:
					if r.URL.Path != "/session" || r.Header.Get("X-ADM-Auth-Session") != "" {
						t.Fatal("retry reused stale session rather than fresh OAuth session")
					}
					return response(200, `{"auth_session_token":"SESSION-FRESH"}`, ""), nil
				case 5:
					if r.URL.Path != "/server/devices" || r.Header.Get("X-ADM-Auth-Session") != "SESSION-FRESH" {
						t.Fatal("fresh session not used")
					}
					return response(200, pageJSON(false), ""), nil
				default:
					t.Fatal("unexpected transient retry")
					return nil, errors.New("fixture")
				}
			})
			_, err := c.FetchDevices(context.Background(), "")
			want := ADEErrorCode("upstream-rejected")
			if kind == "transport" {
				want = "upstream-unavailable"
			}
			if kind == "malformed" {
				want = "invalid-response"
			}
			errorCode(t, err, want)
			if _, err = c.FetchDevices(context.Background(), ""); err != nil {
				t.Fatalf("transient session failure discarded valid bound credentials: %v", err)
			}
			if calls != 5 {
				t.Fatal("transient session sequence incomplete")
			}
		})
	}
	t.Run("session-credential-denial", func(t *testing.T) {
		calls := 0
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(*http.Request) (*http.Response, error) {
			calls++
			return response(403, `{"error":"T_C_NOT_SIGNED"}`, "SESSION-REJECTED"), nil
		})
		_, err := c.FetchDevices(context.Background(), "")
		errorCode(t, err, "T_C_NOT_SIGNED")
		_, err = c.FetchDevices(context.Background(), "")
		errorCode(t, err, "credential-unavailable")
		if calls != 1 {
			t.Fatal("credential session denial reached HTTP again")
		}
	})
	for _, kind := range []string{"401-truncated", "401-oversized", "403-invalid-header"} {
		t.Run("known-session-denial-"+kind, func(t *testing.T) {
			calls := 0
			status := http.StatusUnauthorized
			if kind == "403-invalid-header" {
				status = http.StatusForbidden
			}
			c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
				calls++
				if r.URL.Path != "/session" {
					t.Fatal("session denial allowed an API request")
				}
				if kind == "401-truncated" {
					return failedBodyResponse(status), nil
				}
				if kind == "401-oversized" {
					return response(status, strings.Repeat("x", maxResponseBytes+1), "SESSION-REJECTED"), nil
				}
				return response(status, `{}`, "SESSION-REJECTED\n"), nil
			})
			_, err := c.FetchDevices(context.Background(), "")
			assertSafeExchangeError(t, err, status)
			_, err = c.FetchDevices(context.Background(), "")
			if calls != 1 {
				t.Fatal("known session auth denial permitted another credential-bearing request without rebind")
			}
			errorCode(t, err, "credential-unavailable")
		})
	}
	t.Run("known-api-403-failed-body", func(t *testing.T) {
		calls := 0
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			if calls == 3 {
				return failedBodyResponse(http.StatusForbidden), nil
			}
			return response(200, pageJSON(false), ""), nil
		})
		if _, err := c.FetchDevices(context.Background(), ""); err != nil {
			t.Fatal(err)
		}
		_, err := c.FetchDevices(context.Background(), cursorSentinel)
		assertSafeExchangeError(t, err, http.StatusForbidden)
		_, err = c.FetchDevices(context.Background(), "")
		if calls != 3 {
			t.Fatal("known API 403 permitted another request using rejected cached authority")
		}
		errorCode(t, err, "credential-unavailable")
	})
	for _, outcome := range []string{"succeeded", "denied-again"} {
		t.Run("known-api-401-failed-body-"+outcome, func(t *testing.T) {
			calls := 0
			c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
				calls++
				switch calls {
				case 1:
					return response(200, `{"auth_session_token":"SESSION-OLD"}`, ""), nil
				case 2:
					return response(200, pageJSON(false), ""), nil
				case 3:
					return failedBodyResponse(http.StatusUnauthorized), nil
				case 4:
					if r.URL.Path != "/session" || r.Header.Get("X-ADM-Auth-Session") != "" {
						t.Fatal("API 401 did not refresh via OAuth")
					}
					return response(200, `{"auth_session_token":"SESSION-FRESH"}`, ""), nil
				case 5:
					body, _ := io.ReadAll(r.Body)
					var input map[string]any
					if r.Header.Get("X-ADM-Auth-Session") != "SESSION-FRESH" || json.Unmarshal(body, &input) != nil || input["cursor"] != cursorSentinel {
						t.Fatal("401 retry lost fresh session or private continuation body")
					}
					if outcome == "denied-again" {
						return failedBodyResponse(http.StatusUnauthorized), nil
					}
					return response(200, pageJSON(false), ""), nil
				default:
					t.Fatal("API 401 exceeded one refresh/retry")
					return nil, errors.New("fixture")
				}
			})
			if _, err := c.FetchDevices(context.Background(), ""); err != nil {
				t.Fatal(err)
			}
			_, err := c.FetchDevices(context.Background(), cursorSentinel)
			if outcome == "succeeded" && err != nil {
				t.Fatalf("failed-body API 401 bypassed permitted refresh: %v", err)
			}
			if calls != 5 {
				t.Fatal("failed-body API 401 did not perform exactly one refresh and retry")
			}
			if outcome == "denied-again" {
				assertSafeExchangeError(t, err, http.StatusUnauthorized)
				_, err = c.FetchDevices(context.Background(), "")
				errorCode(t, err, "credential-unavailable")
				if calls != 5 {
					t.Fatal("repeated API auth denial retained usable credential authority")
				}
			}
		})
	}
	t.Run("real-http-redirect", func(t *testing.T) {
		leaked := 0
		sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { leaked++; w.WriteHeader(500) }))
		defer sink.Close()
		origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", sink.URL+"/"+cursorSentinel)
			w.WriteHeader(302)
		}))
		defer origin.Close()
		local, _ := url.Parse(origin.URL)
		rt := http.DefaultTransport.(*http.Transport).Clone()
		defer rt.CloseIdleConnections()
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			clone := r.Clone(r.Context())
			u := *r.URL
			clone.URL = &u
			clone.URL.Scheme = local.Scheme
			clone.URL.Host = local.Host
			return rt.RoundTrip(clone)
		})
		_, err := c.FetchDevices(context.Background(), "")
		errorCode(t, err, "upstream-rejected")
		if leaked != 0 {
			t.Fatal("redirect sent credentials to new target")
		}
	})
}
func TestPublicDecoderAndAssignmentSemantics(t *testing.T) {
	t.Parallel()
	t.Run("opaque-cursor-body", func(t *testing.T) {
		const opaque = "opaque +/cursor=?&not-hex"
		calls := 0
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			calls++
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			if calls == 3 {
				body, _ := io.ReadAll(r.Body)
				var input map[string]any
				if json.Unmarshal(body, &input) != nil || input["cursor"] != opaque {
					t.Fatal("opaque cursor lost from actual continuation JSON")
				}
			}
			if strings.Contains(r.URL.String(), opaque) || strings.Contains(r.URL.String(), url.QueryEscape(opaque)) || r.URL.RawQuery != "" {
				t.Fatal("opaque cursor leaked into URL")
			}
			return response(200, strings.ReplaceAll(pageJSON(false), cursorSentinel, opaque), ""), nil
		})
		p, err := c.FetchDevices(context.Background(), "")
		if err != nil {
			t.Fatalf("opaque upstream cursor rejected: %v", err)
		}
		if _, err = c.FetchDevices(context.Background(), p.cursor); err != nil {
			t.Fatalf("opaque continuation rejected: %v", err)
		}
		if calls != 3 {
			t.Fatal("opaque continuation did not reach real transport")
		}
	})
	t.Run("empty-profile-status", func(t *testing.T) {
		c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/session" {
				return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
			}
			return response(200, strings.Replace(pageJSON(false), `"serial_number":"SYNTHETIC-1"`, `"serial_number":"SYNTHETIC-1","profile_status":"empty"`, 1), ""), nil
		})
		p, err := c.FetchDevices(context.Background(), "")
		if err != nil {
			t.Fatalf("declared empty profile status rejected: %v", err)
		}
		if len(p.devices) != 1 || p.devices[0].ProfileStatus == nil || *p.devices[0].ProfileStatus != "empty" {
			t.Fatal("empty profile status not decoded")
		}
	})
	pageBody := pageJSON(false)
	assignment := `{"profile_uuid":"opaque-profile","devices":{"SYNTHETIC-1":"SUCCESS","SYNTHETIC-2":"THROTTLED"},"retry_after_seconds":73}`
	c, _ := clientFixture(t, func() time.Time { return fixtureNow }, func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/session" {
			return response(200, `{"auth_session_token":"SESSION-A"}`, ""), nil
		}
		if r.URL.Path == "/profile/devices" {
			return response(200, assignment, ""), nil
		}
		return response(200, pageBody, ""), nil
	})
	if _, err := c.FetchDevices(context.Background(), ""); err != nil {
		t.Fatal("fetch must permit absent operation fields")
	}
	_, err := c.SyncDevices(context.Background(), cursorSentinel)
	errorCode(t, err, "invalid-response")
	pageBody = pageJSON(true)
	p, err := c.SyncDevices(context.Background(), cursorSentinel)
	if err != nil || p.devices[0].OpDate.Location() != time.UTC || p.devices[0].OpDate.Nanosecond() != 123456789 {
		t.Fatalf("sync timestamp precision %v", err)
	}
	result, err := c.AssignProfile(context.Background(), "opaque-profile", []string{"SYNTHETIC-1", "SYNTHETIC-2"})
	if err != nil || result.Devices["SYNTHETIC-1"] != "SUCCESS" || result.Devices["SYNTHETIC-2"] != "THROTTLED" || result.RetryAfterSeconds == nil || *result.RetryAfterSeconds != 73 {
		t.Fatalf("exact serial/minimum retry contract %v", err)
	}
	assignment = `{"profile_uuid":"opaque-profile","devices":{"SYNTHETIC-1":"SUCCESS"}}`
	_, err = c.AssignProfile(context.Background(), "opaque-profile", []string{"SYNTHETIC-1", "SYNTHETIC-2"})
	errorCode(t, err, "invalid-response")
	assignment = `{"profile_uuid":"opaque-profile","devices":{"SYNTHETIC-1":"arbitrary-secret-rejection"},"retry_after_seconds":-1}`
	_, err = c.AssignProfile(context.Background(), "opaque-profile", []string{"SYNTHETIC-1"})
	errorCode(t, err, "invalid-response")
	assignment = `{"profile_uuid":"opaque-profile","devices":{"SYNTHETIC-1":"arbitrary-secret-rejection"}}`
	result, err = c.AssignProfile(context.Background(), "opaque-profile", []string{"SYNTHETIC-1"})
	if err != nil || result.Devices["SYNTHETIC-1"] != "upstream-rejected" {
		t.Fatal("arbitrary result retained")
	}
}
