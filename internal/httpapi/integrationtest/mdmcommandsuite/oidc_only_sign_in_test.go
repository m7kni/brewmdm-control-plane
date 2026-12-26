package mdmcommandsuite

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/accessread"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/policyread"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// The OIDC-only composition from the root console URL on an empty database,
// against a synthetic identity provider: the shipped router, session store,
// startup binding and shared OIDC admission, and no local authenticator.

const oidcOnlyOrigin = ownerEnrollmentTestOrigin

type oidcOnlyProvider struct {
	server *httptest.Server
	key    *rsa.PrivateKey
	down   atomic.Bool
	mu     sync.Mutex
	grants map[string]map[string]any
}

func newOIDCOnlyProvider(t *testing.T) *oidcOnlyProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider := &oidcOnlyProvider{key: key, grants: map[string]map[string]any{}}
	provider.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if provider.down.Load() {
			http.Error(w, "provider unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		issuer := provider.server.URL
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
				"response_types_supported": []string{"code"}, "code_challenge_methods_supported": []string{"S256"},
				"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
				"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256", "e": "AQAB",
				"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			}}})
		case "/token":
			_ = r.ParseForm()
			provider.mu.Lock()
			claims := provider.grants[r.Form.Get("code")]
			delete(provider.grants, r.Form.Get("code"))
			provider.mu.Unlock()
			if claims == nil {
				http.Error(w, "invalid grant", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			claims["iss"], claims["iat"], claims["exp"], claims["auth_time"] = issuer, now.Unix(), now.Add(time.Minute).Unix(), now.Unix()
			payload, _ := json.Marshal(claims)
			unsigned := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test-key","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload)
			digest := sha256.Sum256([]byte(unsigned))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				http.Error(w, "sign", http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "provider-access", "token_type": "Bearer", "id_token": unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(provider.server.Close)
	return provider
}

// oidcOnlyConsole boots the composition as one process start would.
func oidcOnlyConsole(t *testing.T, h *testdb.Harness, provider *oidcOnlyProvider) http.Handler {
	t.Helper()
	return startupOIDCTestConsole(t, h, provider, false)
}

func startupOIDCTestConsole(t *testing.T, h *testdb.Harness, provider *oidcOnlyProvider, mountSettings bool) http.Handler {
	t.Helper()
	ctx := context.Background()
	secret := base64.RawURLEncoding.EncodeToString([]byte("synthetic-client-secret-material"))
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	values := map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"BREWMDM_OIDC_ISSUER":                        provider.server.URL,
		"BREWMDM_OIDC_CLIENT_ID":                     "brewmdm-console",
		"BREWMDM_OIDC_REDIRECT_URI":                  oidcOnlyOrigin + "/api/v1/auth/oidc/callback",
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":           "break-glass-subject",
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":             "brewmdm_emergency",
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":       "secret://oidc/console",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR": "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":        secret,
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":         "attempt-key://oidc/console/version/1",
		"BREWMDM_OIDC_ATTEMPT_KEY":                   key,
	}
	process, err := config.LoadOIDCStartupTrust(func(name string) (string, bool) { value, ok := values[name]; return value, ok })
	if err != nil {
		t.Fatal(err)
	}
	trust, err := oidc.NewStartupTrust(process)
	if err != nil {
		t.Fatal(err)
	}
	pool, appender, client := h.ApplicationPool(), audit.NewPostgresAppender(), provider.server.Client()
	binding, err := oidc.InitializeStartupBinding(ctx, pool, trust, client, appender)
	if err != nil {
		t.Fatalf("startup binding: %v", err)
	}
	// The shared OIDC admission policy needs no retired authenticator.
	admission, err := quota.NewOIDCAdmissionController()
	if err != nil {
		t.Fatal(err)
	}
	factory, err := oidc.NewStartupBoundAuthenticationFactory(binding, pool, rand.Reader, client, oidc.NewAuthGeneralSessionMinter(rand.Reader), appender, admission)
	if err != nil {
		t.Fatal(err)
	}
	store := auth.NewStore(pool, appender)
	var instance string
	if err := pool.QueryRow(ctx, `SELECT instance_id FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: bytes.Repeat([]byte{0x42}, brewcrypto.KeyBytes)})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(ctx); err != nil {
		t.Fatal(err)
	}
	cipher, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	factory.WithContactCipher(cipher)
	reads := accessread.NewService(pool, 10)
	if err := reads.SetSSOProfileCustody(cipher); err != nil {
		t.Fatal(err)
	}
	if err := store.SetBrowserDisplayCustody(cipher); err != nil {
		t.Fatal(err)
	}
	writer := declarative.NewOperatorService(pool, appender, false).WithProtectedValueCustody(custody)
	enrolments, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	enrolments.WithEnrolmentRuntime(true, true)
	var settingsRoutes *httpapi.MDMSettingsCommandsRoutesConfig
	if mountSettings {
		enrolments.WithSettingsCommandsRuntime(true)
		settingsRoutes = &httpapi.MDMSettingsCommandsRoutesConfig{Sessions: store, Service: settings.NewService(pool, appender), ExpectedOrigin: oidcOnlyOrigin}
	}
	return oidcRouter(t, httpapi.RouterConfig{
		BrowserSessions:     store,
		MDMSettingsCommands: settingsRoutes,
		MDMDevices: &httpapi.MDMDeviceRoutesConfig{
			Sessions: store, Service: enrolments, ExpectedOrigin: oidcOnlyOrigin, ResponseBytes: 1 << 20,
		},
		WaveFiveReads: &httpapi.WaveFiveReadRoutesConfig{
			Sessions: store, Access: reads, Policy: policyread.NewService(pool, 10, 1048576), ExpectedOrigin: oidcOnlyOrigin,
			CursorUTF8Bytes: 4096, ResponseBytes: 1048576,
		},
		MDMDeclarations: &httpapi.MDMDeclarationRoutesConfig{Sessions: store, Authority: writer, Service: writer, ExpectedOrigin: oidcOnlyOrigin},
		OIDC: &oidc.HTTPRoutesConfig{
			Sessions: store, Configuration: oidc.NewPostgresHTTPConfiguration(pool),
			Authentication: factory, ExpectedOrigin: oidcOnlyOrigin,
		},
	})
}

type oidcOnlyBrowser struct {
	t       *testing.T
	console http.Handler
	cookies map[string]*http.Cookie
}

func (browser *oidcOnlyBrowser) csrfToken() string {
	if cookie := browser.cookies["__Host-brewmdm-csrf"]; cookie != nil {
		return cookie.Value
	}
	return ""
}

func (browser *oidcOnlyBrowser) send(method, path, site, mode string, configure ...func(*http.Request)) *httptest.ResponseRecorder {
	browser.t.Helper()
	var request *http.Request
	if method == http.MethodPost {
		request = httptest.NewRequest(method, oidcOnlyOrigin+path, strings.NewReader("{}"))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", oidcOnlyOrigin)
	} else {
		request = httptest.NewRequest(method, oidcOnlyOrigin+path, nil)
	}
	request.Header.Set("Sec-Fetch-Site", site)
	request.Header.Set("Sec-Fetch-Mode", mode)
	if mode == "navigate" {
		request.Header.Set("Sec-Fetch-Dest", "document")
	}
	for _, cookie := range browser.cookies {
		request.AddCookie(cookie)
	}
	if csrf := browser.csrfToken(); csrf != "" && mode == "cors" {
		request.Header.Set("X-CSRF-Token", csrf)
	}
	for _, apply := range configure {
		apply(request)
	}
	recorder := httptest.NewRecorder()
	browser.console.ServeHTTP(recorder, request)
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(browser.cookies, cookie.Name)
		} else {
			browser.cookies[cookie.Name] = cookie
		}
	}
	return recorder
}

func (browser *oidcOnlyBrowser) api(method, path string) *httptest.ResponseRecorder {
	browser.t.Helper()
	return browser.send(method, path, "same-origin", "cors")
}

// signIn follows the console's one sign-in link to the provider, which answers
// for subject, and returns the callback's status.
func (browser *oidcOnlyBrowser) signIn(provider *oidcOnlyProvider, subject string, entitled any) int {
	browser.t.Helper()
	return browser.signInWithClaims(provider, subject, entitled, nil)
}

func (browser *oidcOnlyBrowser) signInWithClaims(provider *oidcOnlyProvider, subject string, entitled any, optional map[string]any) int {
	browser.t.Helper()
	start := browser.send(http.MethodGet, "/api/v1/auth/oidc/start", "same-origin", "navigate")
	location, err := url.Parse(start.Header().Get("Location"))
	if start.Code != http.StatusSeeOther || err != nil || !strings.HasPrefix(location.String(), provider.server.URL+"/authorize?") {
		browser.t.Fatalf("start = %d %s, want the configured provider", start.Code, location)
	}
	claims := map[string]any{"sub": subject, "aud": "brewmdm-console", "nonce": location.Query().Get("nonce")}
	for name, value := range optional {
		claims[name] = value
	}
	if entitled != nil {
		claims["brewmdm_emergency"] = entitled
	}
	code := uuid.NewString()
	provider.mu.Lock()
	provider.grants[code] = claims
	provider.mu.Unlock()
	callback := browser.send(http.MethodGet, "/api/v1/auth/oidc/callback?state="+url.QueryEscape(location.Query().Get("state"))+"&code="+code, "cross-site", "navigate")
	if callback.Code == http.StatusSeeOther && callback.Header().Get("Location") != "/" {
		browser.t.Fatalf("callback redirects to %q", callback.Header().Get("Location"))
	}
	return callback.Code
}

func (browser *oidcOnlyBrowser) session(h *testdb.Harness, wantRelay, wantLinuxEnrolmentDisabled bool) map[string]any {
	browser.t.Helper()
	recorder := browser.api(http.MethodGet, "/api/v1/session")
	var view map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &view); err != nil || recorder.Code != http.StatusOK {
		browser.t.Fatalf("session = %d %s", recorder.Code, recorder.Body)
	}
	assertOIDCOnlySessionMembers(browser.t, h, view, wantRelay, wantLinuxEnrolmentDisabled)
	return view
}

func assertOIDCOnlySessionMembers(t *testing.T, h *testdb.Harness, view map[string]any, wantRelay, wantLinuxEnrolmentDisabled bool) {
	t.Helper()
	want := []string{
		"absoluteExpiresAt", "authenticated", "capabilities", "displayName", "idleExpiresAt",
		"ownerAuthority", "role", "scope", "userId",
	}
	if view["authenticated"] == true {
		want = append(want, "assignments")
		// Each signed-in fixture has one fleet-wide preset grant. Check its
		// stored identity on ordinary reads, proof-bound reads and refresh.
		var id, role string
		if err := h.AdminPool().QueryRow(t.Context(), `SELECT id::text,role FROM access_assignments WHERE user_id=$1 AND NOT limited`, view["userId"]).Scan(&id, &role); err != nil {
			t.Fatal(err)
		}
		var capabilities []any
		for _, capability := range authz.Capabilities(authz.Role(role)) {
			capabilities = append(capabilities, string(capability))
		}
		grants := []any{map[string]any{"id": id, "role": role, "limited": false, "capabilities": capabilities}}
		if view["role"] != role || !reflect.DeepEqual(view["capabilities"], capabilities) || !reflect.DeepEqual(view["assignments"], grants) {
			t.Fatal("session did not project exactly the signed-in user's preset assignment")
		}
	}
	if wantRelay {
		want = append(want, "protectedRelayWriteEligible")
		if view["protectedRelayWriteEligible"] != true {
			t.Fatal("the current browser session was not offered protected relay authoring")
		}
	}
	if wantLinuxEnrolmentDisabled {
		want = append(want, "linuxEnrolmentDisabled")
		if view["linuxEnrolmentDisabled"] != true {
			t.Fatal("the current browser session did not report unconfigured Linux enrolment")
		}
	}
	keys := slices.Sorted(maps.Keys(view))
	slices.Sort(want)
	if !slices.Equal(keys, want) {
		t.Fatalf("session members = %v, want %v", keys, want)
	}
}

func TestOIDCOnlyCompositionSignsInFromAnEmptyDatabase(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	provider := newOIDCOnlyProvider(t)
	console := oidcOnlyConsole(t, h, provider)
	open := func() *oidcOnlyBrowser {
		return &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
	}
	count := func(query string) (n int) {
		t.Helper()
		if err := h.AdminPool().QueryRow(context.Background(), query).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// Unassigned people and an unentitled emergency subject get no session.
	for subject, entitled := range map[string]any{"somebody-else": true, "break-glass-subject": false} {
		browser := open()
		if code := browser.signIn(provider, subject, entitled); code != http.StatusUnauthorized || browser.session(h, false, false)["authenticated"] != false {
			t.Fatalf("%s entitled=%v signed in: %d", subject, entitled, code)
		}
	}
	if count(`SELECT count(*) FROM users`) != 0 {
		t.Fatal("a refused sign-in created a user")
	}

	browser := open()
	if browser.session(h, false, false)["authenticated"] != false {
		t.Fatal("a new browser is signed in")
	}
	if code := browser.signIn(provider, "break-glass-subject", true); code != http.StatusSeeOther {
		t.Fatalf("first Owner sign-in = %d", code)
	}
	view := browser.session(h, true, true)
	owner := view["userId"]
	if view["authenticated"] != true || view["role"] != "owner" || owner == nil {
		t.Fatalf("first Owner session = %v", view)
	}
	// Read the first Owner back from storage: one active Owner bound to the
	// provider subject, with a live session and no other user.
	if count(`SELECT count(*) FROM users`) != 1 {
		t.Fatal("the first sign-in created other than exactly one user")
	}
	var bound int
	if err := h.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id JOIN oidc_identities i ON i.user_id = u.id WHERE u.id = $1 AND a.role = 'owner' AND u.state = 'active' AND i.subject = 'break-glass-subject'`, owner).Scan(&bound); err != nil || bound != 1 {
		t.Fatalf("first Owner is not stored as one active Owner bound to the provider subject: %d %v", bound, err)
	}
	var live int
	if err := h.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, owner).Scan(&live); err != nil || live != 1 {
		t.Fatalf("first Owner holds %d live sessions, want 1: %v", live, err)
	}
	if elevation := browser.api(http.MethodGet, "/api/v1/session/step-up"); elevation.Code != http.StatusOK || !strings.Contains(elevation.Body.String(), `"elevatedUntil":null,"method":"identity-provider"`) {
		t.Fatalf("elevation after sign-in = %d %s", elevation.Code, elevation.Body)
	}
	for _, tc := range []struct {
		name          string
		status        int
		relayEligible bool
	}{
		{"no CSRF header", http.StatusOK, false},
		{"matching CSRF header", http.StatusOK, true},
		{"matching CSRF header with bearer", http.StatusOK, false},
		{"mismatched CSRF header", http.StatusUnauthorized, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, oidcOnlyOrigin+"/api/v1/session", nil)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			for _, cookie := range browser.cookies {
				request.AddCookie(cookie)
			}
			switch tc.name {
			case "matching CSRF header", "matching CSRF header with bearer":
				request.Header.Set("X-CSRF-Token", browser.csrfToken())
				if tc.name == "matching CSRF header with bearer" {
					request.Header.Set("Authorization", "Bearer synthetic")
				}
			case "mismatched CSRF header":
				csrf := browser.csrfToken()
				mismatch := strings.Repeat("A", len(csrf))
				if mismatch == csrf {
					mismatch = "B" + mismatch[1:]
				}
				request.Header.Set("X-CSRF-Token", mismatch)
			}
			response := httptest.NewRecorder()
			console.ServeHTTP(response, request)
			var projection map[string]any
			if response.Code != tc.status || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &projection) != nil {
				t.Fatalf("expected no-store JSON with status %d, got status %d", tc.status, response.Code)
			}
			if tc.status == http.StatusUnauthorized {
				_, hasSessionView := projection["authenticated"]
				_, hasRelayHint := projection["protectedRelayWriteEligible"]
				_, hasLinuxHint := projection["linuxEnrolmentDisabled"]
				if projection["error"] != "unauthorized" || hasSessionView || hasRelayHint || hasLinuxHint || response.Header().Get("Set-Cookie") != "" {
					t.Fatal("a mismatched proof must return the existing authentication refusal without a session view or cookie changes")
				}
				return
			}
			assertOIDCOnlySessionMembers(t, h, projection, tc.relayEligible, true)
			if projection["authenticated"] != true || projection["userId"] != owner {
				t.Fatal("expected the current Owner's OIDC-only session projection")
			}
		})
	}
	refreshed := browser.api(http.MethodPost, "/api/v1/session/refresh")
	var envelope map[string]map[string]any
	if refreshed.Code != http.StatusOK || json.Unmarshal(refreshed.Body.Bytes(), &envelope) != nil || len(envelope) != 1 {
		t.Fatalf("unexpected refresh projection, status %d", refreshed.Code)
	}
	assertOIDCOnlySessionMembers(t, h, envelope["session"], true, true)
	if envelope["session"]["authenticated"] != true || envelope["session"]["userId"] != owner {
		t.Fatal("refresh did not preserve the signed-in Owner")
	}
	if connection := browser.api(http.MethodGet, "/api/v1/oidc/connection"); connection.Code != http.StatusOK {
		t.Fatalf("connection summary = %d %s", connection.Code, connection.Body)
	}
	stepUp := browser.api(http.MethodPost, "/api/v1/session/step-up/identity-provider/start")
	if stepUp.Code != http.StatusOK || !strings.Contains(stepUp.Body.String(), "authorizationUrl") {
		t.Fatalf("step-up start = %d %s", stepUp.Code, stepUp.Body)
	}
	revoked := &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
	for key, value := range browser.cookies {
		revoked.cookies[key] = value
	}
	if out := browser.api(http.MethodPost, "/api/v1/session/logout"); out.Code != http.StatusOK || browser.session(h, false, false)["authenticated"] != false {
		t.Fatalf("sign out = %d %s", out.Code, out.Body)
	}
	if revoked.session(h, false, false)["authenticated"] != false {
		t.Fatal("a revoked session remained authenticated")
	}
	if err := h.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, owner).Scan(&live); err != nil || live != 0 {
		t.Fatalf("sign out left %d live sessions: %v", live, err)
	}
	if again := browser.api(http.MethodGet, "/api/v1/session/step-up"); again.Code != http.StatusUnauthorized {
		t.Fatalf("a signed-out browser reads its session: %d", again.Code)
	}

	// The next start finds the validated binding, with the provider down, and
	// the same identity is the same actor.
	provider.down.Store(true)
	console = oidcOnlyConsole(t, h, provider)
	provider.down.Store(false)
	browser = open()
	if code := browser.signIn(provider, "break-glass-subject", true); code != http.StatusSeeOther || browser.session(h, true, true)["userId"] != owner {
		t.Fatalf("sign-in after a restart did not restore the eligible Owner, status %d", code)
	}

	if count(`SELECT count(*) FROM users`) != 1 {
		t.Error("sign-in created more than the first Owner")
	}
}

func TestStartupOIDCEnrolmentDeclarativeSyncAuthority(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	provider := newOIDCOnlyProvider(t)
	console := oidcOnlyConsole(t, h, provider)
	owner := &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
	if code := owner.signIn(provider, "break-glass-subject", true); code != http.StatusSeeOther {
		t.Fatalf("Owner sign-in = %d, want 303", code)
	}
	if elevation := owner.api(http.MethodGet, "/api/v1/session/step-up"); elevation.Code != http.StatusOK || !strings.Contains(elevation.Body.String(), `"elevatedUntil":null,"method":"identity-provider"`) {
		t.Fatalf("Owner did not start with an unelevated OIDC session, status %d", elevation.Code)
	}

	enrolment := uuid.New()
	const channel = "oidc-sync-device"
	oidcExec(t, h, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family)
		VALUES ($1, 'macOS', '26.0', 'macos', 'Mac')`, channel)
	oidcExec(t, h, `INSERT INTO mdm_enrolments (id, normalised_id, device_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised)
		VALUES ($1, $2, $2, 'device', 'com.example.oidc-sync', 'magic', 'aa', true, 1, true)`, enrolment, channel)
	oidcExec(t, h, `INSERT INTO mdm_issued_access_rights (enrolment_id, rights_mask) VALUES ($1, 8191)`, enrolment)
	if err := declarative.NewPostgresEngine(h.ApplicationPool(), false).Enable(t.Context(), enrolment, "fixture"); err != nil {
		t.Fatal(err)
	}

	path := "/api/v1/mdm/enrolments/" + enrolment.String()
	assertOffer := func(t *testing.T, browser *oidcOnlyBrowser, role string, want bool) {
		t.Helper()
		response := browser.api(http.MethodGet, path)
		var detail deviceread.EnrolmentDetail
		if err := json.Unmarshal(response.Body.Bytes(), &detail); response.Code != http.StatusOK || err != nil {
			t.Fatalf("%s enrolment read = %d, decode error = %v", role, response.Code, err)
		}
		for _, action := range detail.Actions {
			if action.Action == "declarative-sync" {
				if action.Available != want || (action.Reason == nil) != want {
					reason := "none"
					if action.Reason != nil {
						reason = *action.Reason
					}
					t.Errorf("%s declarative sync offer = %t (%s), want %t", role, action.Available, reason, want)
				}
				return
			}
		}
		t.Errorf("%s enrolment read did not include declarative sync availability", role)
	}
	sync := func(t *testing.T, browser *oidcOnlyBrowser, role string) *httptest.ResponseRecorder {
		t.Helper()
		return browser.send(http.MethodPost, path+"/declarative-management/sync", "same-origin", "cors", func(request *http.Request) {
			request.Header.Set("Idempotency-Key", "oidc-declarative-sync-"+role)
		})
	}
	ownerID, _ := owner.session(h, true, true)["userId"].(string)
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			browser := owner
			actor := ownerID
			if role != "owner" {
				actor = uuid.NewString()
				subject := "sync-" + role
				oidcExec(t, h, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, actor, role)
				oidcExec(t, h, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id)
					SELECT id, issuer, $2, $1 FROM oidc_connections WHERE state = 'active'`, actor, subject)
				browser = &oidcOnlyBrowser{t: t, console: console, cookies: map[string]*http.Cookie{}}
				if code := browser.signIn(provider, subject, nil); code != http.StatusSeeOther {
					t.Fatalf("sign-in = %d, want 303", code)
				}
				if view := browser.session(h, role == "admin", role == "admin"); view["role"] != role || view["userId"] != actor {
					t.Fatalf("session did not identify the %s actor", role)
				}
			}
			allowed := role != "auditor"
			assertOffer(t, browser, role, allowed)
			response := sync(t, browser, role)
			if !allowed {
				if response.Code != http.StatusForbidden {
					t.Fatalf("sync = %d, want 403", response.Code)
				}
				return
			}
			var receipt struct {
				CommandUUID string `json:"commandUuid"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); response.Code != http.StatusAccepted || err != nil || receipt.CommandUUID == "" {
				t.Fatalf("sync = %d, decode error = %v, want queued command receipt", response.Code, err)
			}
			var auditedActor string
			if err := h.ApplicationPool().QueryRow(t.Context(), `SELECT event.actor_user_id::text
				FROM mdm_enrolment_queue queue JOIN mdm_commands command ON command.id = queue.command_id
				JOIN audit_events event ON event.subject_id = queue.enrolment_id AND event.data->>'commandUuid' = command.command_uuid
				WHERE queue.enrolment_id = $1 AND queue.state = 'queued' AND command.request_type = 'DeclarativeManagement'
				AND command.command_uuid = $2 AND event.event_type = 'mdm.declarative.sync-requested'`, enrolment, receipt.CommandUUID).Scan(&auditedActor); err != nil || auditedActor != actor {
				t.Fatalf("receipt does not identify a queued sync audited to the signed-in actor, error = %v", err)
			}
		})
	}
}
