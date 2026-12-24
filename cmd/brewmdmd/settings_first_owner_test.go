package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/email"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/quota"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store/externaldevicemetadatadb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	cataloguelimits "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

const (
	firstOwnerOrigin   = "https://control.example.test"
	firstOwnerClient   = "brewmdm-console"
	firstOwnerSubject  = "first-owner-subject"
	firstOwnerRedirect = firstOwnerOrigin + "/api/v1/auth/oidc/callback"
	firstOwnerSecret   = "fixture-client-secret" // #nosec G101 -- synthetic fixture material.
)

// fixtureIdentityProvider is a real OIDC provider over TLS: discovery, signing
// keys and a token endpoint that checks the client, the code and its PKCE
// challenge, and signs the ID token.
type fixtureIdentityProvider struct {
	server            *httptest.Server
	key               *rsa.PrivateKey
	grants            sync.Map // code -> fixtureGrant
	redirectURI       string
	portalRedirectURI string
	browserSubject    string // Non-empty only for the compiled browser journey.
	refuseToken       func(http.ResponseWriter, *http.Request) bool
	// claims are the extra ID-token claims of a subject, set before it signs in.
	claims map[string]map[string]any
	// nowUnix is set only by a test that also advances the database clock.
	nowUnix atomic.Int64
}

type fixtureGrant struct{ subject, nonce, challenge, redirectURI string }

func newFixtureIdentityProvider(t *testing.T) *fixtureIdentityProvider {
	t.Helper()
	return startFixtureIdentityProvider(t, firstOwnerRedirect, "", nil)
}

func startFixtureIdentityProvider(t *testing.T, redirectURI, browserSubject string, claims map[string]map[string]any) *fixtureIdentityProvider {
	t.Helper()
	provider := &fixtureIdentityProvider{redirectURI: redirectURI, browserSubject: browserSubject, claims: claims}
	// The serving browser fixture can select a different loopback port. The
	// same client at that origin also has an exact portal redirect registered.
	if origin, ok := strings.CutSuffix(redirectURI, "/api/v1/auth/oidc/callback"); ok {
		provider.portalRedirectURI = origin + portalFixtureCallbackPath
	}
	return launchFixtureIdentityProvider(t, provider)
}

func startFixtureIdentityProviderWithTokenRefusal(t *testing.T, redirectURI, browserSubject string, refuseToken func(http.ResponseWriter, *http.Request) bool) *fixtureIdentityProvider {
	t.Helper()
	return launchFixtureIdentityProvider(t, &fixtureIdentityProvider{redirectURI: redirectURI, browserSubject: browserSubject, refuseToken: refuseToken})
}

func launchFixtureIdentityProvider(t *testing.T, provider *fixtureIdentityProvider) *fixtureIdentityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	provider.key = key
	provider.server = httptest.NewTLSServer(http.HandlerFunc(provider.serve))
	t.Cleanup(provider.server.Close)
	return provider
}

func (provider *fixtureIdentityProvider) serve(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "application/json")
	issuer := provider.server.URL
	switch request.URL.Path {
	case "/.well-known/openid-configuration":
		_ = json.NewEncoder(writer).Encode(oidc.DiscoveryDocument{
			Issuer: issuer, AuthorizationEndpoint: issuer + "/authorize", TokenEndpoint: issuer + "/token", JWKSURI: issuer + "/keys",
			ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"}, TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
		})
	case "/authorize":
		query := request.URL.Query()
		subject := provider.browserSubject
		if subject == "" {
			subject = request.Header.Get("X-Fixture-Subject")
		}
		// Select the registered destination without reflecting the request value.
		var redirectURI string
		switch query.Get("redirect_uri") {
		case provider.redirectURI:
			redirectURI = provider.redirectURI
		case provider.portalRedirectURI:
			redirectURI = provider.portalRedirectURI
		}
		if request.Method != http.MethodGet || subject == "" ||
			query.Get("client_id") != firstOwnerClient || redirectURI == "" ||
			query.Get("response_type") != "code" || query.Get("code_challenge_method") != "S256" ||
			query.Get("code_challenge") == "" || query.Get("nonce") == "" || query.Get("state") == "" {
			http.Error(writer, "invalid authorization request", http.StatusBadRequest)
			return
		}
		code := uuid.NewString()
		provider.grants.Store(code, fixtureGrant{subject: subject, nonce: query.Get("nonce"), challenge: query.Get("code_challenge"), redirectURI: redirectURI})
		redirect := url.Values{"state": {query.Get("state")}, "code": {code}}
		http.Redirect(writer, request, redirectURI+"?"+redirect.Encode(), http.StatusSeeOther)
	case "/keys":
		encode := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(writer).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "fixture", "use": "sig", "alg": "RS256",
			"n": encode(provider.key.N.Bytes()), "e": encode(big.NewInt(int64(provider.key.E)).Bytes()),
		}}})
	case "/token":
		if request.ParseForm() != nil {
			http.Error(writer, "invalid", http.StatusBadRequest)
			return
		}
		stored, found := provider.grants.LoadAndDelete(request.Form.Get("code"))
		clientID, secret, basic := request.BasicAuth()
		verifier := sha256.Sum256([]byte(request.Form.Get("code_verifier")))
		grant, _ := stored.(fixtureGrant)
		if !found || !basic || clientID != firstOwnerClient || secret != firstOwnerSecret ||
			request.Form.Get("redirect_uri") != grant.redirectURI || request.Form.Get("grant_type") != "authorization_code" ||
			base64.RawURLEncoding.EncodeToString(verifier[:]) != grant.challenge {
			http.Error(writer, "invalid grant", http.StatusBadRequest)
			return
		}
		if provider.refuseToken != nil && provider.refuseToken(writer, request) {
			return
		}
		token, err := provider.sign(grant)
		if err != nil {
			http.Error(writer, "unavailable", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(writer).Encode(map[string]any{"access_token": "fixture-access", "token_type": "Bearer", "id_token": token})
	default:
		http.NotFound(writer, request)
	}
}

func (provider *fixtureIdentityProvider) sign(grant fixtureGrant) (string, error) {
	now := provider.nowUnix.Load()
	if now == 0 {
		now = time.Now().Unix()
	}
	token := map[string]any{
		"iss": provider.server.URL, "aud": firstOwnerClient, "sub": grant.subject, "nonce": grant.nonce,
		"iat": now, "exp": now + 60, "auth_time": now,
	}
	maps.Copy(token, provider.claims[grant.subject])
	claims, err := json.Marshal(token)
	if err != nil {
		return "", err
	}
	encode := base64.RawURLEncoding.EncodeToString
	unsigned := encode([]byte(`{"alg":"RS256","kid":"fixture","typ":"JWT"}`)) + "." + encode(claims)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, provider.key, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return unsigned + "." + encode(signature), nil
}

// firstOwnerEnvironment models the old release. Its seed is used only to
// populate an isolated upgrade fixture and never by the candidate process.
func firstOwnerEnvironment(issuer string) map[string]string {
	values := absentOIDCTestConfiguration()
	values["BREWMDM_PUBLIC_ORIGIN"] = firstOwnerOrigin
	values["BREWMDM_OIDC_CLIENT_SECRET_REFERENCE"] = "secret://oidc/fixture"
	values["BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR"] = "version/1"
	values["BREWMDM_OIDC_CLIENT_SECRET_MATERIAL"] = base64.RawURLEncoding.EncodeToString([]byte(firstOwnerSecret))
	values["BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE"] = "attempt-key://oidc/fixture/version/1"
	values["BREWMDM_OIDC_ATTEMPT_KEY"] = base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", sha256.Size)))
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ENABLED"] = "true"
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_ISSUER"] = issuer
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_CLIENT_ID"] = firstOwnerClient
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_REDIRECT_URI"] = firstOwnerRedirect
	values["BREWMDM_NONPRODUCTION_OIDC_SEED_OWNER_SUBJECT"] = firstOwnerSubject
	return values
}

// firstOwnerConsole is one server process: main's own constructors for the
// sessions, the identity provider, runtime settings and the feature list, on
// main's router and HTTP server, over a pool of its own.
type firstOwnerConsole struct {
	t       *testing.T
	idp     *fixtureIdentityProvider
	handler http.Handler
	stop    func()
	// waveFour is the composed background work; nothing starts it.
	waveFour servingServices
}

func startFirstOwnerConsole(ctx context.Context, t *testing.T, harness *testdb.Harness, idp *fixtureIdentityProvider, environment map[string]string, configure ...func(*httpapi.RouterConfig)) *firstOwnerConsole {
	t.Helper()
	return startFirstOwnerConsoleWithPool(ctx, t, harness.ApplicationPool().Config().Copy(), idp, environment, configure...)
}

func startFirstOwnerConsoleWithPool(ctx context.Context, t *testing.T, poolConfig *pgxpool.Config, idp *fixtureIdentityProvider, environment map[string]string, configure ...func(*httpapi.RouterConfig)) *firstOwnerConsole {
	t.Helper()
	return startFirstOwnerConsoleWithMailSender(ctx, t, poolConfig, idp, environment, email.NewSender, configure...)
}

func startFirstOwnerConsoleWithMailSender(ctx context.Context, t *testing.T, poolConfig *pgxpool.Config, idp *fixtureIdentityProvider, environment map[string]string, newMailSender func(email.Config) (email.Sender, error), configure ...func(*httpapi.RouterConfig)) *firstOwnerConsole {
	t.Helper()
	process, startup, err := loadServingConfiguration(environmentLookup(environment))
	if err != nil {
		t.Fatalf("load the documented bootstrap environment: %v", err)
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	appender := audit.NewPostgresAppender()
	sessions := auth.NewStore(pool, appender)
	quotaMaintenance, err := quota.NewResolvedIdentityMaintenanceController(quota.CatalogueRequestPolicy{
		LocalUserMaximum: cataloguelimits.CatalogueV1RequestUserMaximum,
		LocalUserWindow:  time.Duration(cataloguelimits.CatalogueV1RequestUserWindowSeconds) * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	waveFour, err := newServingServices(ctx, pool, process, startup, sessions, appender, quotaMaintenance, idp.server.Client(), newMailSender)
	if err != nil {
		t.Fatalf("compose the server: %v", err)
	}
	portal, err := newUserEnrolmentRuntime(process, process.PublicOrigin, pool, waveFour.oidc, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	settings := runtimeSettingsSource(pool)
	installGeneralSessionLifetimes(settings)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	routes := httpapi.RouterConfig{
		ReleaseVersion: process.ReleaseVersion, Ready: readyStub{}, Logger: logger,
		BrowserSessions: sessions,
		UserEnrolment:   portal,
		ExternalDeviceMetadata: &httpapi.ExternalDeviceMetadataRoutesConfig{
			Sessions: sessions, Service: externaldevicemetadatadb.NewReadService(pool), ExpectedOrigin: process.PublicOrigin,
			ResponseBytes: 1 << 20,
		},
		RuntimeSettings: &httpapi.RuntimeSettingsRoutesConfig{
			Sessions: sessions, Service: settings, ExpectedOrigin: process.PublicOrigin, OutboundMail: waveFour.outboundMail, PackageStorage: waveFour.packageStorage,
			Intune:   waveFour.intuneRuntime.service,
			Features: runtimeFeatureStatus(process, settings, func(context.Context) (bool, error) { return false, nil }, nil),
		},
	}
	if process.MDM != nil {
		limits, err := adminapi.LimitsV1()
		if err != nil {
			t.Fatal(err)
		}
		routes.MDMDevices, _, err = newMDMDeviceRuntime(process, pool, sessions, limits)
		if err != nil {
			t.Fatal(err)
		}
		routes.MDMFileVaultReveal, err = newOIDCFileVaultRevealRuntime(process, pool, waveFour.mdmCustody)
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, option := range configure {
		option(&routes)
	}
	router, err := newServingRouter(routes, waveFour.oidcOnlyServices)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newHTTPServer(process, "", router, httpapi.DeviceHostGateObservability{Logger: routes.Logger, Observe: routes.Observe}, nil)
	if err != nil {
		t.Fatal(err)
	}
	stopped := sync.OnceFunc(func() {
		auth.UseGeneralSessionLifetimes(nil)
		pool.Close()
	})
	t.Cleanup(stopped)
	return &firstOwnerConsole{t: t, idp: idp, handler: server.Handler, stop: stopped, waveFour: waveFour}
}

// consoleAccount is a signed-in browser: its cookies and nothing else.
type consoleAccount struct{ session, csrf *http.Cookie }

func (console *firstOwnerConsole) navigate(path, site string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, firstOwnerOrigin+path, nil)
	request.Header.Set("Sec-Fetch-Site", site)
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	for _, cookie := range cookies {
		request.AddCookie(cookie)
	}
	recorder := httptest.NewRecorder()
	console.handler.ServeHTTP(recorder, request)
	return recorder
}

func fixtureCookie(t *testing.T, response *httptest.ResponseRecorder, name string) *http.Cookie {
	t.Helper()
	for _, cookie := range response.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	t.Fatalf("response %d set no %s cookie", response.Code, name)
	return nil
}

func (console *firstOwnerConsole) providerCallback(subject, authorization string, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	console.t.Helper()
	return console.navigate(console.providerCallbackPath(subject, authorization, firstOwnerRedirect), "cross-site", cookies...)
}

func (console *firstOwnerConsole) providerCallbackPath(subject, authorization, wantRedirect string) string {
	console.t.Helper()
	location, err := url.Parse(authorization)
	if err != nil || location.Scheme+"://"+location.Host != console.idp.server.URL || location.Path != "/authorize" {
		console.t.Fatal("the console did not redirect to the synthetic provider")
	}
	if redirects := location.Query()["redirect_uri"]; len(redirects) != 1 || redirects[0] != wantRedirect {
		console.t.Fatal("the authorisation request did not name the exact redirect for this ceremony")
	}
	request, err := http.NewRequestWithContext(console.t.Context(), http.MethodGet, location.String(), nil)
	if err != nil {
		console.t.Fatal("could not prepare provider authorization request")
	}
	request.Header.Set("X-Fixture-Subject", subject)
	client := *console.idp.server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := client.Do(request)
	if err != nil {
		console.t.Fatal("synthetic provider did not answer authorization")
	}
	defer func() { _ = response.Body.Close() }()
	callback, err := response.Location()
	if response.StatusCode != http.StatusSeeOther || err != nil || callback.Scheme+"://"+callback.Host+callback.Path != wantRedirect {
		console.t.Fatalf("synthetic provider did not return to the registered callback: %d", response.StatusCode)
	}
	return callback.RequestURI()
}

func (console *firstOwnerConsole) signInCallback(subject string) *httptest.ResponseRecorder {
	console.t.Helper()
	start := console.navigate("/api/v1/auth/oidc/start", "same-origin")
	if start.Code != http.StatusSeeOther {
		console.t.Fatalf("sign-in start = %d", start.Code)
	}
	return console.providerCallback(subject, start.Header().Get("Location"), fixtureCookie(console.t, start, "__Host-brewmdm-oidc-correlation"))
}

// signIn exercises authorization, callback, PKCE, token exchange and ID-token verification.
func (console *firstOwnerConsole) signIn(subject string) consoleAccount {
	console.t.Helper()
	callback := console.signInCallback(subject)
	if callback.Code != http.StatusSeeOther || callback.Header().Get("Location") != "/" {
		console.t.Fatalf("sign-in callback = %d, did not return to root", callback.Code)
	}
	return consoleAccount{session: fixtureCookie(console.t, callback, "__Host-brewmdm-session"), csrf: fixtureCookie(console.t, callback, "__Host-brewmdm-csrf")}
}

func (console *firstOwnerConsole) browserRequest(account consoleAccount, method, path, body string) *httptest.ResponseRecorder {
	console.t.Helper()
	var payload io.Reader = http.NoBody
	if body != "" {
		payload = strings.NewReader(body)
	}
	request := httptest.NewRequest(method, firstOwnerOrigin+path, payload)
	if method != http.MethodGet {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", firstOwnerOrigin)
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if account.csrf != nil {
		request.Header.Set("X-CSRF-Token", account.csrf.Value)
		request.AddCookie(account.csrf)
	}
	if account.session != nil {
		request.AddCookie(account.session)
	}
	return console.record(request)
}

func (console *firstOwnerConsole) record(request *http.Request) *httptest.ResponseRecorder {
	recorder := httptest.NewRecorder()
	console.handler.ServeHTTP(recorder, request)
	return recorder
}

func (console *firstOwnerConsole) call(account consoleAccount, method, path, body string, out any) int {
	console.t.Helper()
	recorder := console.browserRequest(account, method, path, body)
	if out != nil && recorder.Code == http.StatusOK {
		if err := json.Unmarshal(recorder.Body.Bytes(), out); err != nil {
			console.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return recorder.Code
}

type settingsAnswer struct {
	Settings       []runtimesettings.SettingView   `json:"settings"`
	Features       []runtimesettings.FeatureStatus `json:"features"`
	WriteAvailable bool                            `json:"writeAvailable"`
}

func (console *firstOwnerConsole) settings(account consoleAccount) settingsAnswer {
	console.t.Helper()
	var answer settingsAnswer
	if status := console.call(account, http.MethodGet, "/api/v1/settings/runtime", "", &answer); status != http.StatusOK {
		console.t.Fatalf("read settings = %d", status)
	}
	return answer
}

func (answer settingsAnswer) setting(t *testing.T, key string) runtimesettings.SettingView {
	t.Helper()
	for _, setting := range answer.Settings {
		if setting.Key == key {
			return setting
		}
	}
	t.Fatalf("no setting %s", key)
	return runtimesettings.SettingView{}
}

func (answer settingsAnswer) feature(t *testing.T, id string) runtimesettings.FeatureStatus {
	t.Helper()
	for _, feature := range answer.Features {
		if feature.ID == id {
			return feature
		}
	}
	t.Fatalf("no feature %s", id)
	return runtimesettings.FeatureStatus{}
}

func assertMountedMigrationHoldSetting(t *testing.T, console *firstOwnerConsole, owner consoleAccount) {
	t.Helper()
	const key = "mdm.ade.migrationHoldMinutes"
	const path = "/api/v1/settings/runtime/" + key
	before := console.settings(owner)
	setting := before.setting(t, key)
	if !before.WriteAvailable || !setting.FollowsDefault || setting.Revision != 0 || string(setting.Value) != "15" ||
		setting.Minimum == nil || *setting.Minimum != 1 || setting.Maximum == nil || *setting.Maximum != 120 {
		t.Fatalf("mounted migration hold default or bounds = %+v (write %t)", setting, before.WriteAvailable)
	}
	for _, test := range []struct {
		body, value string
		status      int
		revision    int64
	}{
		{`{"value":0,"expectedRevision":0}`, "15", http.StatusBadRequest, 0},
		{`{"value":1,"expectedRevision":0}`, "1", http.StatusOK, 1},
		{`{"value":121,"expectedRevision":1}`, "1", http.StatusBadRequest, 1},
		{`{"value":120,"expectedRevision":1}`, "120", http.StatusOK, 2},
	} {
		reply := console.browserRequest(owner, http.MethodPut, path, test.body)
		if reply.Code != test.status {
			t.Fatalf("save migration hold %s: status %d, want %d", test.body, reply.Code, test.status)
		}
		if reply.Code == http.StatusBadRequest {
			var problem struct {
				Error string `json:"error"`
			}
			if err := json.Unmarshal(reply.Body.Bytes(), &problem); err != nil || problem.Error != "invalid-value" {
				t.Fatalf("setting bounds refusal = %q: %v", problem.Error, err)
			}
		}
		if saved := console.settings(owner).setting(t, key); string(saved.Value) != test.value || saved.Revision != test.revision {
			t.Fatalf("migration hold after %s = %s at revision %d, want %s at %d", test.body, saved.Value, saved.Revision, test.value, test.revision)
		}
	}
}

// #1696 AC4: a server started with the documented bootstrap inputs alone has no
// stored setting. Its first Owner signs in through the identity provider, reads
// Settings, sets a value that was never set, and the session gate uses it on
// the next request. A new process over the same database reads the saved value
// and uses it, and a view-only account reads it and cannot change it.
func TestFirstOwnerSetsARuntimeValueThatSurvivesARestart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	idp := newFixtureIdentityProvider(t)
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })

	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	owner := console.signIn(oidcOnlySubject)
	key := runtimesettings.SessionIdleTimeoutSeconds.Key()
	before := console.settings(owner)
	if setting := before.setting(t, key); !before.WriteAvailable || setting.Revision != 0 || !setting.IsDefault || setting.UpdatedAt != nil || string(setting.Value) != "1800" {
		t.Fatalf("before anything was saved: write %v, %+v", before.WriteAvailable, setting)
	}
	assertMountedMigrationHoldSetting(t, console, owner)

	// The feature list names what is missing, and the connector it points at
	// answers with the connection the bootstrap inputs made.
	if sso := before.feature(t, "single-sign-on"); sso.State != runtimesettings.FeatureOn || sso.Connector == nil || *sso.Connector != runtimesettings.ConnectorIdentityProvider {
		t.Fatalf("single sign-on feature = %+v", sso)
	}
	var mail runtimesettings.OutboundMailView
	if status := console.call(owner, http.MethodGet, "/api/v1/settings/outbound-mail", "", &mail); status != http.StatusOK || mail.State != "unconfigured" {
		t.Fatalf("outbound mail: status %d, state %s", status, mail.State)
	}
	var connection struct {
		Connection *struct {
			Issuer string `json:"issuer"`
		} `json:"connection"`
	}
	if status := console.call(owner, http.MethodGet, "/api/v1/oidc/connection", "", &connection); status != http.StatusOK || connection.Connection == nil || connection.Connection.Issuer != idp.server.URL {
		t.Fatalf("identity provider connector = %d %+v", status, connection)
	}

	// idleFor is how long the gate lets this session stay idle from now.
	idleFor := func(console *firstOwnerConsole, account consoleAccount) time.Duration {
		t.Helper()
		var view struct {
			Authenticated bool      `json:"authenticated"`
			IdleExpiresAt time.Time `json:"idleExpiresAt"`
		}
		if status := console.call(account, http.MethodGet, "/api/v1/session", "", &view); status != http.StatusOK || !view.Authenticated {
			t.Fatalf("session = %d %+v", status, view)
		}
		return time.Until(view.IdleExpiresAt)
	}
	if got := idleFor(console, owner); got < 25*time.Minute {
		t.Fatalf("idle time at the shipped default = %s", got)
	}
	if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+key, `{"value":600,"expectedRevision":0}`, nil); status != http.StatusOK {
		t.Fatalf("save = %d", status)
	}
	if got := idleFor(console, owner); got > 10*time.Minute {
		t.Fatalf("idle time after saving ten minutes = %s", got)
	}
	if status := console.call(owner, http.MethodPut, "/api/v1/settings/runtime/"+key, `{"value":900,"expectedRevision":0}`, nil); status != http.StatusConflict {
		t.Fatalf("save of a stale revision = %d, want 409", status)
	}
	console.stop()

	// A new process: its own configuration, pool, sessions store and gate.
	restarted := startFirstOwnerConsole(ctx, t, harness, idp, servingEnvironment(idp.server.URL))
	if saved := restarted.settings(owner).setting(t, key); saved.Revision != 1 || saved.IsDefault || string(saved.Value) != "600" || saved.UpdatedBy == nil {
		t.Fatalf("after a restart: %+v", saved)
	}
	again := restarted.signIn(oidcOnlySubject)
	if got := idleFor(restarted, again); got > 10*time.Minute {
		t.Fatalf("idle time of a sign-in after the restart = %s", got)
	}

	// A view-only account, after startup has bound its provider.
	viewer := uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO users(id, role, state) VALUES ($1, 'auditor', 'active')", []any{viewer}},
		{"INSERT INTO oidc_identities(connection_id, issuer, subject, user_id, state) SELECT id, issuer, 'viewer-subject', $1, 'active' FROM oidc_connections WHERE state = 'active'", []any{viewer}},
	} {
		if _, err := harness.ApplicationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	view := restarted.signIn("viewer-subject")
	read := restarted.settings(view)
	if saved := read.setting(t, key); read.WriteAvailable || string(saved.Value) != "600" || saved.Scope == nil || saved.Applies == nil {
		t.Fatalf("view-only read: write %v, %+v", read.WriteAvailable, saved)
	}
	if status := restarted.call(view, http.MethodPut, "/api/v1/settings/runtime/"+key, `{"value":1200,"expectedRevision":1}`, nil); status != http.StatusForbidden {
		t.Fatalf("view-only idle save = %d, want 403", status)
	}
	absoluteKey := runtimesettings.SessionAbsoluteLifetimeSeconds.Key()
	if status := restarted.call(view, http.MethodPut, "/api/v1/settings/runtime/"+absoluteKey, `{"value":3600,"expectedRevision":0}`, nil); status != http.StatusForbidden {
		t.Fatalf("view-only absolute save = %d, want 403", status)
	}
	if status := restarted.call(view, http.MethodPut, "/api/v1/settings/outbound-mail", `{"expectedRevision":0,"connection":null}`, nil); status != http.StatusForbidden {
		t.Fatalf("view-only mail disconnect = %d, want 403", status)
	}

	// The gate, not only its description: idle for eleven minutes, the Owner's
	// session is refused.
	if _, err := harness.MigrationPool().Exec(ctx, `UPDATE sessions SET created_at = created_at - interval '11 minutes', fresh_at = fresh_at - interval '11 minutes',
	last_seen_at = last_seen_at - interval '11 minutes' WHERE user_id <> $1`, viewer); err != nil {
		t.Fatal(err)
	}
	if status := restarted.call(again, http.MethodGet, "/api/v1/settings/runtime", "", nil); status != http.StatusUnauthorized {
		t.Fatalf("a session idle for eleven minutes = %d, want 401", status)
	}
	if status := restarted.call(view, http.MethodGet, "/api/v1/settings/runtime", "", nil); status != http.StatusOK {
		t.Fatalf("an active session = %d, want 200", status)
	}
}

// Drive the served OIDC flow at exact fixture clock boundaries, without
// changing expiry columns or waiting for a session to age.
func TestServingOIDCCookiesAndSessionExpiryFollowOwnerPolicy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	admin := harness.AdminPool()
	if _, err := admin.Exec(ctx, `
CREATE SCHEMA fixture_clock;
CREATE TABLE fixture_clock.wall_time (instant timestamptz NOT NULL);
INSERT INTO fixture_clock.wall_time VALUES (date_trunc('second', pg_catalog.clock_timestamp()));
CREATE FUNCTION fixture_clock.clock_timestamp() RETURNS timestamptz LANGUAGE sql VOLATILE
AS 'SELECT instant FROM fixture_clock.wall_time';
GRANT USAGE ON SCHEMA fixture_clock TO PUBLIC;
GRANT SELECT ON fixture_clock.wall_time TO PUBLIC;`); err != nil {
		t.Fatal(err)
	}
	var start time.Time
	if err := admin.QueryRow(ctx, `SELECT instant FROM fixture_clock.wall_time`).Scan(&start); err != nil {
		t.Fatal(err)
	}
	idp := newFixtureIdentityProvider(t)
	idp.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	transport := http.DefaultTransport
	http.DefaultTransport = idp.server.Client().Transport
	t.Cleanup(func() { http.DefaultTransport = transport })
	advance := func(elapsed time.Duration) {
		t.Helper()
		now := start.Add(elapsed)
		if _, err := admin.Exec(ctx, `UPDATE fixture_clock.wall_time SET instant = $1`, now); err != nil {
			t.Fatal(err)
		}
		idp.nowUnix.Store(now.Unix())
	}
	advance(0)
	cfg := harness.ApplicationPool().Config().Copy()
	cfg.ConnConfig.RuntimeParams["search_path"] = "fixture_clock, pg_catalog, public"
	console := startFirstOwnerConsoleWithPool(ctx, t, cfg, idp, servingEnvironment(idp.server.URL))
	owner := console.signIn(oidcOnlySubject)
	change := func(account consoleAccount, key, body string) {
		t.Helper()
		if status := console.call(account, http.MethodPut, "/api/v1/settings/runtime/"+key, body, nil); status != http.StatusOK {
			t.Fatalf("save %s = %d, want 200", key, status)
		}
	}
	idleKey, absoluteKey := runtimesettings.SessionIdleTimeoutSeconds.Key(), runtimesettings.SessionAbsoluteLifetimeSeconds.Key()
	change(owner, idleKey, `{"value":2700,"expectedRevision":0}`)
	change(owner, absoluteKey, `{"value":3600,"expectedRevision":0}`)
	var before, after json.RawMessage
	if err := admin.QueryRow(ctx, `SELECT data->'before', data->'after' FROM audit_events
WHERE event_type = 'settings.runtime.changed' AND data->>'key' = $1`, absoluteKey).Scan(&before, &after); err != nil {
		t.Fatalf("read absolute lifetime audit: %v", err)
	}
	if string(before) != "43200" || string(after) != "3600" {
		t.Fatalf("absolute lifetime audit before/after = %s/%s, want 43200/3600", before, after)
	}
	active := console.signIn(oidcOnlySubject)
	idle := console.signIn(oidcOnlySubject)
	for _, cookie := range []*http.Cookie{active.session, active.csrf} {
		if !cookie.Expires.Equal(start.Add(time.Hour)) || cookie.MaxAge != 0 {
			t.Fatalf("%s cookie expiry = %s (max-age %d); want issued absolute end %s", cookie.Name, cookie.Expires, cookie.MaxAge, start.Add(time.Hour))
		}
	}

	refresh := console.browserRequest(active, http.MethodPost, "/api/v1/session/refresh", `{}`)
	if refresh.Code != http.StatusOK {
		t.Fatalf("refresh = %d", refresh.Code)
	}
	for _, name := range []string{active.session.Name, active.csrf.Name} {
		cookie := fixtureCookie(t, refresh, name)
		if !cookie.Expires.Equal(start.Add(time.Hour)) || cookie.MaxAge != 0 {
			t.Fatalf("refreshed %s cookie expiry = %s (max-age %d); want issued absolute end", name, cookie.Expires, cookie.MaxAge)
		}
	}
	advance(40 * time.Minute) // Past the old hard-coded 30-minute cookie age.
	if status := console.call(active, http.MethodGet, "/api/v1/settings/runtime", "", nil); status != http.StatusOK {
		t.Fatalf("read inside the longer idle window = %d, want 200", status)
	}
	checkEnded := func(account consoleAccount, want auth.SessionEndReason) {
		t.Helper()
		if status := console.call(account, http.MethodGet, "/api/v1/settings/runtime", "", nil); status != http.StatusUnauthorized {
			t.Fatalf("protected read after %s = %d, want 401", want, status)
		}
		var view struct {
			Authenticated bool                  `json:"authenticated"`
			EndReason     auth.SessionEndReason `json:"endReason"`
		}
		if status := console.call(account, http.MethodGet, "/api/v1/session", "", &view); status != http.StatusOK || view.Authenticated || view.EndReason != want {
			t.Fatalf("session after %s = %d %+v, want anonymous with that reason", want, status, view)
		}
	}
	advance(45 * time.Minute)
	checkEnded(idle, auth.SessionEndedIdleTimeout)
	change(active, absoluteKey, `{"value":7200,"expectedRevision":1}`)
	advance(59 * time.Minute)
	if status := console.call(active, http.MethodGet, "/api/v1/settings/runtime", "", nil); status != http.StatusOK {
		t.Fatalf("active read before issued absolute end = %d", status)
	}
	advance(time.Hour)
	checkEnded(active, auth.SessionEndedAbsoluteLifetime)
	// Expiry must not close the emergency Owner's sign-in and repair path.
	recovered := console.signIn(oidcOnlySubject)
	change(recovered, absoluteKey, `{"reset":true,"expectedRevision":2}`)
}

// A read that fails is unknown, never off, and says what the server does
// meanwhile. A deliberate off is off.
func TestFeatureStatusTellsAFailedReadFromADeliberateOff(t *testing.T) {
	ctx := context.Background()
	process := config.Config{MDM: &config.MDMConfig{}}
	stored := func(context.Context) (bool, error) { return true, nil }
	states := func(source runtimesettings.Source, adeTokenStored func(context.Context) (bool, error)) map[string]runtimesettings.FeatureStatus {
		out := map[string]runtimesettings.FeatureStatus{}
		for _, feature := range runtimeFeatureStatus(process, source, adeTokenStored, nil)(ctx) {
			if _, duplicate := out[feature.ID]; duplicate {
				t.Errorf("feature %s is listed twice", feature.ID)
			}
			out[feature.ID] = feature
		}
		return out
	}
	switches := []runtimesettings.Setting[bool]{runtimesettings.AdvisoryProvidersEnabled, runtimesettings.ADEAutomaticRelease, runtimesettings.AutomaticDeclarativeEnablement}
	off := runtimesettings.Static{}
	for _, setting := range switches {
		off[setting.Key()] = false
	}
	for id, want := range map[string]string{"advisory-providers": "contacts no public", "ade-automatic-release": "waits at Setup Assistant", "ddm-automatic-enablement": "no new channels are enabled automatically"} {
		if got := states(runtimesettings.Static{}, stored)[id]; got.State != runtimesettings.FeatureOn {
			t.Errorf("%s at its shipped default = %+v", id, got)
		}
		if got := states(off, stored)[id]; got.State != runtimesettings.FeatureOff {
			t.Errorf("%s turned off = %+v", id, got)
		}
		if got := states(unreadableSettings(t), stored)[id]; got.State != runtimesettings.FeatureUnknown || !strings.Contains(got.Detail, want) || got.SettingKey == nil {
			t.Errorf("%s unreadable = %+v", id, got)
		}
	}
	ade := func(read func(context.Context) (bool, error)) runtimesettings.FeatureStatus {
		return states(runtimesettings.Static{}, read)["ade-sync"]
	}
	if got := ade(stored); got.State != runtimesettings.FeatureOn || got.Prerequisite != nil {
		t.Errorf("ADE sync with a token = %+v", got)
	}
	if got := ade(func(context.Context) (bool, error) { return false, nil }); got.State != runtimesettings.FeatureNeedsSetup || got.Prerequisite == nil || got.Prerequisite.Kind != runtimesettings.PrerequisiteHost {
		t.Errorf("ADE sync without a token = %+v", got)
	}
	if got := ade(func(context.Context) (bool, error) { return true, errors.New("unreadable") }); got.State != runtimesettings.FeatureUnknown {
		t.Errorf("ADE sync with an unreadable token state = %+v", got)
	}
}

// The console's unit and browser tests read these files, so the feature list
// they show is the one this server sends.
func TestFeatureStatusWireMatchesTheConsoleFixtures(t *testing.T) {
	none := func(context.Context) (bool, error) { return false, nil }
	process, _, err := loadServingConfiguration(environmentLookup(fileVaultServingEnvironment("https://identity.example.test", "production")))
	if err != nil || process.MDM == nil {
		t.Fatalf("load managed production fixture: MDM present=%t, error=%v", process.MDM != nil, err)
	}
	// The managed fixture records MDM in a host that still needs OIDC setup.
	for name, fixture := range map[string]config.Config{"bootstrap": {}, "managed": {MDM: process.MDM}} {
		path := "../../internal/httpapi/testdata/runtime-features/" + name + ".json"
		want, err := os.ReadFile(path) // #nosec G304 -- a fixed fixture path.
		if err != nil {
			t.Fatal(err)
		}
		got, err := json.MarshalIndent(runtimeFeatureStatus(fixture, runtimesettings.Static{}, none, nil)(context.Background()), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if string(got)+"\n" != string(want) {
			t.Errorf("%s is not what the server sends now; write this to it:\n%s", path, got)
		}
	}
}

// Every feature that needs setup says what is missing in a form that resolves:
// a documented configuration key and guide section, or another listed feature.
func TestFeaturePrerequisitesResolve(t *testing.T) {
	guide, err := os.ReadFile("../../docs/operator-guide.md")
	if err != nil {
		t.Fatal(err)
	}
	anchors := map[string]bool{}
	for line := range strings.Lines(string(guide)) {
		if heading, ok := strings.CutPrefix(strings.TrimLeft(line, "#"), " "); ok && strings.HasPrefix(line, "#") {
			anchors[strings.ReplaceAll(strings.ToLower(strings.TrimSpace(heading)), " ", "-")] = true
		}
	}
	none := func(context.Context) (bool, error) { return false, nil }
	for name, process := range map[string]config.Config{"bootstrap only": {}, "with Apple device management": {MDM: &config.MDMConfig{}}} {
		features := runtimeFeatureStatus(process, runtimesettings.Static{}, none, nil)(context.Background())
		listed := map[string]bool{}
		for _, feature := range features {
			listed[feature.ID] = true
		}
		needs := 0
		for _, feature := range features {
			if (feature.State == runtimesettings.FeatureNeedsSetup) != (feature.Prerequisite != nil) {
				t.Errorf("%s: %s is %s with prerequisite %+v", name, feature.ID, feature.State, feature.Prerequisite)
			}
			if feature.State == runtimesettings.FeatureUnavailable && (feature.Detail == "" || feature.Issue == nil) {
				t.Errorf("%s: %s is unavailable without a reason", name, feature.ID)
			}
			if feature.Prerequisite == nil {
				continue
			}
			needs++
			prerequisite := *feature.Prerequisite
			if (prerequisite.Kind == runtimesettings.PrerequisiteFeature) != (prerequisite.Feature != nil) || prerequisite.Keys == nil ||
				(prerequisite.Kind == runtimesettings.PrerequisiteStartUp) != (len(prerequisite.Keys) > 0) {
				t.Errorf("%s: %s prerequisite = %+v", name, feature.ID, prerequisite)
			}
			if prerequisite.Feature != nil && (!listed[*prerequisite.Feature] || *prerequisite.Feature == feature.ID) {
				t.Errorf("%s: %s needs unlisted feature %s", name, feature.ID, *prerequisite.Feature)
			}
			for _, key := range prerequisite.Keys {
				if !strings.Contains(string(guide), "| `"+key+"` |") {
					t.Errorf("%s: %s names undocumented key %s", name, feature.ID, key)
				}
			}
			if prerequisite.Guide != nil && !anchors[*prerequisite.Guide] {
				t.Errorf("%s: %s points at missing guide section %s", name, feature.ID, *prerequisite.Guide)
			}
		}
		if needs == 0 {
			t.Errorf("%s: nothing needs setup", name)
		}
	}
}
