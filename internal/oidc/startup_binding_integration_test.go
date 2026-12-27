package oidc

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	authpkg "github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/scim"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Startup-bound OIDC and the configured emergency Owner (#1666). Every
// sign-in here runs the real start and callback routes against a fake
// identity provider that signs real ID tokens; the deployment preflight and
// apply run against the same database.

const (
	emergencyTestOrigin    = "https://control.example.test"
	emergencyTestClient    = "brewmdm-console"
	emergencyTestSubject   = "break-glass-subject"
	emergencyTestClaim     = "brewmdm_emergency"
	emergencyTestSecret    = "idp-client-secret-material" // #nosec G101 -- synthetic fixture material.
	emergencyTestRedirect  = emergencyTestOrigin + "/api/v1/auth/oidc/callback"
	emergencyTestAttemptID = "attempt-key://oidc/console/version/1"
)

type fakeIdentityProvider struct {
	server        *httptest.Server
	key           *rsa.PrivateKey
	clientSecrets sync.Map // client ID -> secret
	grants        sync.Map // code -> fakeGrant
	down          atomic.Bool
	discoveryHits atomic.Int64
	tokenHits     atomic.Int64
	jwksPath      atomic.Value
	issuerSuffix  atomic.Value
}

type fakeGrant struct {
	clientID, nonce, challenge string
	claims                     map[string]any
	// When set, this provider caps the fresh ID token at auth_time + max_age.
	reauthMaxAgeSeconds *int64
	// raw, when set, replaces the JSON payload, so a test can send members a
	// map cannot represent (a duplicated claim).
	raw func(base map[string]any) []byte
}

func newFakeIdentityProvider(t *testing.T) *fakeIdentityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &fakeIdentityProvider{key: key}
	idp.jwksPath.Store("/keys")
	idp.clientSecrets.Store(emergencyTestClient, emergencyTestSecret)
	idp.server = httptest.NewTLSServer(http.HandlerFunc(idp.serve(t)))
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *fakeIdentityProvider) issuer() string { return idp.server.URL }

func (idp *fakeIdentityProvider) serve(t *testing.T) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		if idp.down.Load() {
			http.Error(w, "provider unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		jwks := idp.jwksPath.Load().(string)
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			idp.discoveryHits.Add(1)
			_ = json.NewEncoder(w).Encode(DiscoveryDocument{
				Issuer: idp.issuer(), AuthorizationEndpoint: idp.issuer() + "/authorize", TokenEndpoint: idp.issuer() + "/token",
				JWKSURI: idp.issuer() + jwks, ResponseTypesSupported: []string{"code"}, CodeChallengeMethodsSupport: []string{"S256"},
				TokenEndpointAuthMethodsSupported: []string{"client_secret_basic"},
			})
		case jwks:
			_, _ = w.Write(testJWKS(idp.key.PublicKey))
		case "/token":
			idp.tokenHits.Add(1)
			if err := r.ParseForm(); err != nil {
				http.Error(w, "invalid", http.StatusBadRequest)
				return
			}
			stored, ok := idp.grants.LoadAndDelete(r.Form.Get("code"))
			clientID, secret, basic := r.BasicAuth()
			if !ok || !basic {
				http.Error(w, "invalid grant", http.StatusBadRequest)
				return
			}
			grant := stored.(fakeGrant)
			want, known := idp.clientSecrets.Load(clientID)
			if !known || want.(string) != secret || clientID != grant.clientID || oauthS256Challenge(r.Form.Get("code_verifier")) != grant.challenge {
				http.Error(w, "invalid client binding", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			issuer := idp.issuer()
			if suffix, ok := idp.issuerSuffix.Load().(string); ok {
				issuer += suffix
			}
			base := map[string]any{"iss": issuer, "aud": clientID, "nonce": grant.nonce, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "auth_time": now.Unix()}
			if grant.reauthMaxAgeSeconds != nil {
				base["exp"] = now.Unix() + *grant.reauthMaxAgeSeconds
			}
			for name, value := range grant.claims {
				if value == nil {
					delete(base, name)
					continue
				}
				base[name] = value
			}
			var token string
			if grant.raw != nil {
				token = signRawTestIDToken(t, idp.key, grant.raw(base))
			} else {
				token = signTestIDToken(t, idp.key, base)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "provider-access", "token_type": "Bearer", "id_token": token})
		default:
			http.NotFound(w, r)
		}
	}
}

func signRawTestIDToken(t *testing.T, key *rsa.PrivateKey, payload []byte) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"test-key","typ":"JWT"}`))
	unsigned := header + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// startupEnvironment supplies the required OIDC startup keys, with every
// secret given as synthetic canonical base64url material.
func startupEnvironment(idp *fakeIdentityProvider, overrides map[string]string) config.LookupEnv {
	values := map[string]string{ // #nosec G101 -- synthetic fixture environment.
		"BREWMDM_OIDC_ISSUER":                        idp.issuer(),
		"BREWMDM_OIDC_CLIENT_ID":                     emergencyTestClient,
		"BREWMDM_OIDC_REDIRECT_URI":                  emergencyTestRedirect,
		"BREWMDM_OIDC_BREAK_GLASS_SUBJECT":           emergencyTestSubject,
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":             emergencyTestClaim,
		"BREWMDM_OIDC_CLIENT_SECRET_REFERENCE":       "secret://oidc/console",
		"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR": "version/1",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL":        base64.RawURLEncoding.EncodeToString([]byte(emergencyTestSecret)),
		"BREWMDM_OIDC_ATTEMPT_KEY_REFERENCE":         emergencyTestAttemptID,
		"BREWMDM_OIDC_ATTEMPT_KEY":                   base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("k", 32))),
	}
	for key, value := range overrides {
		values[key] = value
	}
	return func(key string) (string, bool) {
		value, ok := values[key]
		return value, ok
	}
}

func startupTrustFor(t *testing.T, idp *fakeIdentityProvider, overrides map[string]string) StartupTrust {
	t.Helper()
	process, err := config.LoadOIDCStartupTrust(startupEnvironment(idp, overrides))
	if err != nil {
		t.Fatalf("load startup trust: %v", err)
	}
	trust, err := NewStartupTrust(process)
	if err != nil {
		t.Fatalf("validate startup trust: %v", err)
	}
	return trust
}

type emergencyHarness struct {
	t       *testing.T
	ctx     context.Context
	db      *testdb.Harness
	idp     *fakeIdentityProvider
	binding *StartupBinding
	factory *StartupBoundAuthenticationFactory
	router  chi.Router
}

func newEmergencyHarness(t *testing.T) *emergencyHarness {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	t.Cleanup(cancel)
	return &emergencyHarness{t: t, ctx: ctx, db: startOIDCSchema(t), idp: newFakeIdentityProvider(t)}
}

// boot runs the startup binding and mounts the prospective composition's
// real OIDC routes.
func (h *emergencyHarness) boot(trust StartupTrust) error {
	h.t.Helper()
	binding, err := InitializeStartupBinding(h.ctx, h.db.ApplicationPool(), trust, h.idp.server.Client(), audit.NewPostgresAppender())
	if err != nil {
		return err
	}
	h.binding = binding
	factory, err := NewStartupBoundAuthenticationFactory(binding, h.db.ApplicationPool(), rand.Reader, h.idp.server.Client(),
		NewAuthGeneralSessionMinter(rand.Reader), audit.NewPostgresAppender(), allowAuthorizationStart{})
	if err != nil {
		h.t.Fatalf("startup-bound factory: %v", err)
	}
	h.factory = factory
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPRoutesConfig{
		Sessions: authpkg.NewStore(h.db.ApplicationPool()), Configuration: unavailableOIDCRoutesMarker,
		Authentication: factory, ExpectedOrigin: emergencyTestOrigin,
	}); err != nil {
		h.t.Fatalf("mount OIDC routes: %v", err)
	}
	h.router = router
	return nil
}

type pendingSignIn struct {
	state, correlation, nonce, challenge, scope string
}

func (h *emergencyHarness) begin() (pendingSignIn, int) {
	h.t.Helper()
	request := httptest.NewRequest(http.MethodGet, emergencyTestOrigin+"/api/v1/auth/oidc/start", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	recorder := httptest.NewRecorder()
	h.router.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusSeeOther {
		return pendingSignIn{}, recorder.Code
	}
	location, err := url.Parse(recorder.Header().Get("Location"))
	if err != nil {
		h.t.Fatal(err)
	}
	query := location.Query()
	pending := pendingSignIn{state: query.Get("state"), nonce: query.Get("nonce"), challenge: query.Get("code_challenge"), scope: query.Get("scope")}
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-oidc-correlation" {
			pending.correlation = cookie.Value
		}
	}
	if pending.state == "" || pending.correlation == "" {
		h.t.Fatal("start did not return a state and correlation")
	}
	return pending, recorder.Code
}

// complete answers the pending attempt at the provider with the given
// subject and claims, then drives the real callback.
func (h *emergencyHarness) complete(pending pendingSignIn, clientID string, claims map[string]any, raw func(map[string]any) []byte) *httptest.ResponseRecorder {
	code := uuid.NewString()
	h.idp.grants.Store(code, fakeGrant{clientID: clientID, nonce: pending.nonce, challenge: pending.challenge, claims: claims, raw: raw})
	request := httptest.NewRequest(http.MethodGet, emergencyTestOrigin+"/api/v1/auth/oidc/callback?state="+url.QueryEscape(pending.state)+"&code="+code, nil)
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-oidc-correlation", Value: pending.correlation, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
	recorder := httptest.NewRecorder()
	h.router.ServeHTTP(recorder, request)
	return recorder
}

func (h *emergencyHarness) signIn(claims map[string]any) *httptest.ResponseRecorder {
	h.t.Helper()
	pending, code := h.begin()
	if code != http.StatusSeeOther {
		h.t.Fatalf("start = %d", code)
	}
	return h.complete(pending, emergencyTestClient, claims, nil)
}

func emergencyClaims(subject string, entitlement any) map[string]any {
	claims := map[string]any{"sub": subject}
	if entitlement != nil {
		claims[emergencyTestClaim] = entitlement
	}
	return claims
}

func sessionCookie(recorder *httptest.ResponseRecorder) string {
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-session" {
			return cookie.Value
		}
	}
	return ""
}

func (h *emergencyHarness) count(query string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.db.AdminPool().QueryRow(h.ctx, query, args...).Scan(&n); err != nil {
		h.t.Fatalf("count %q: %v", query, err)
	}
	return n
}

func (h *emergencyHarness) selector() persistedSelector {
	h.t.Helper()
	var s persistedSelector
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT connection_id, subject, claim_name, generation, protected_user_id, protected_identity_id FROM oidc_emergency_selectors`).Scan(
		&s.connectionID, &s.subject, &s.claim, &s.generation, &s.protectedUserID, &s.protectedIdentityID); err != nil {
		h.t.Fatalf("read selector: %v", err)
	}
	return s
}

func (h *emergencyHarness) liveSessions(user uuid.UUID) int {
	return h.count(`SELECT count(*) FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, user)
}

func (h *emergencyHarness) auditCount(event string) int {
	return h.count(`SELECT count(*) FROM audit_events WHERE event_type = $1`, event)
}

// assertRedactedAudit proves no emergency audit fact or its outbox wakeup
// carries the subject, the claim name, the client secret or a token.
func (h *emergencyHarness) assertRedactedAudit() {
	h.t.Helper()
	for _, secretish := range []string{emergencyTestSubject, emergencyTestClaim, emergencyTestSecret, "provider-access"} {
		if leaked := h.count(`SELECT count(*) FROM audit_events WHERE data::text LIKE '%' || $1 || '%'`, secretish) +
			h.count(`SELECT count(*) FROM outbox_events WHERE payload::text LIKE '%' || $1 || '%'`, secretish); leaked != 0 {
			h.t.Fatalf("audit or outbox carries %q", secretish)
		}
	}
}

// AC1: the server validates every startup input before it
// publishes anything; an unchanged binding restarts with the provider down;
// a changed or invalid trust root fails closed.
func TestStartupBindingRestartsDuringOutageAndRefusesChangedTrust(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, nil)
	if err := h.boot(trust); err != nil {
		t.Fatalf("first start on an empty database: %v", err)
	}
	if hits := h.idp.discoveryHits.Load(); hits != 1 {
		t.Fatalf("first start discovery requests = %d, want 1", hits)
	}
	if h.count(`SELECT count(*) FROM oidc_connections WHERE state = 'active' AND NOT jit_enabled AND trust_digest IS NOT NULL`) != 1 ||
		h.count(`SELECT count(*) FROM oidc_emergency_selectors WHERE generation = 1 AND protected_user_id IS NULL`) != 1 ||
		h.count(`SELECT count(*) FROM users`) != 0 || h.auditCount("oidc.binding.replaced") != 1 {
		t.Fatal("first start did not create exactly the JIT-off binding, an unclaimed selector and its audit, with no user")
	}

	h.idp.down.Store(true)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatalf("restart with the provider down: %v", err)
	}
	if hits := h.idp.discoveryHits.Load(); hits != 1 {
		t.Fatalf("restart contacted the provider: discovery requests = %d", hits)
	}
	// The restarted process can still start a sign-in from persisted metadata.
	if _, code := h.begin(); code != http.StatusSeeOther {
		t.Fatalf("start during outage = %d", code)
	}
	h.idp.down.Store(false)

	for name, overrides := range map[string]map[string]string{
		"redirect":          {"BREWMDM_OIDC_REDIRECT_URI": emergencyTestOrigin + "/api/v1/auth/oidc/other"},
		"client":            {"BREWMDM_OIDC_CLIENT_ID": "another-client"},
		"secret version":    {"BREWMDM_OIDC_CLIENT_SECRET_VERSION_LOCATOR": "version/2"},
		"secret material":   {"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL": base64.RawURLEncoding.EncodeToString([]byte("rotated-without-new-version"))},
		"attempt key":       {"BREWMDM_OIDC_ATTEMPT_KEY": base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("j", 32)))},
		"emergency subject": {"BREWMDM_OIDC_BREAK_GLASS_SUBJECT": "another-subject"},
		"emergency claim":   {"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_other"},
	} {
		if err := h.boot(startupTrustFor(t, h.idp, overrides)); !errors.Is(err, ErrStartupBindingMismatch) {
			t.Fatalf("%s change at restart = %v, want ErrStartupBindingMismatch", name, err)
		}
	}
	if hits := h.idp.discoveryHits.Load(); hits != 1 {
		t.Fatalf("refused restarts contacted the provider: %d", hits)
	}
	for name, overrides := range map[string]map[string]string{
		"reserved claim": {"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "Email"},
		"plain issuer":   {"BREWMDM_OIDC_ISSUER": strings.Replace(h.idp.issuer(), "https://", "http://", 1)},
		"padded subject": {"BREWMDM_OIDC_BREAK_GLASS_SUBJECT": " " + emergencyTestSubject},
		"missing claim":  {"BREWMDM_OIDC_BREAK_GLASS_CLAIM": ""},
	} {
		if _, err := config.LoadOIDCStartupTrust(startupEnvironment(h.idp, overrides)); err == nil {
			t.Fatalf("%s accepted by the startup loader", name)
		}
	}
}

// AC1/AC5: the empty-install shortcut never applies to a populated database,
// and a legacy Owner-route connection is never served until applied.
func TestStartupBindingRefusesPopulatedDatabaseWithoutApply(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if _, err := h.db.AdminPool().Exec(h.ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`); err != nil {
		t.Fatal(err)
	}
	if err := h.boot(startupTrustFor(t, h.idp, nil)); !errors.Is(err, ErrStartupBindingRequiresApply) {
		t.Fatalf("populated start = %v, want ErrStartupBindingRequiresApply", err)
	}
	if h.idp.discoveryHits.Load() != 0 || h.count(`SELECT count(*) FROM oidc_connections`) != 0 {
		t.Fatal("populated start acquired discovery or wrote a binding")
	}
	legacy := testConnectionConfig(t, ClientBinding{Issuer: h.idp.issuer(), ClientID: emergencyTestClient, RedirectURI: emergencyTestRedirect},
		h.idp.issuer()+"/authorize", h.idp.issuer()+"/token", h.idp.issuer()+"/keys", true)
	if _, err := NewConnectionConfigStore(h.db.ApplicationPool()).Create(h.ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if err := h.boot(startupTrustFor(t, h.idp, nil)); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("legacy binding start = %v, want ErrStartupBindingMismatch", err)
	}
}

func (h *emergencyHarness) protectedOwner() uuid.UUID {
	h.t.Helper()
	selector := h.selector()
	if selector.protectedUserID == nil {
		h.t.Fatal("no protected Owner")
	}
	return *selector.protectedUserID
}

func (h *emergencyHarness) mintToken(user uuid.UUID) uuid.UUID {
	h.t.Helper()
	id := uuid.New()
	digest := sha256.Sum256([]byte(id.String()))
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO api_tokens (id, name, token_digest, created_by_user_id, created_at, expires_at) VALUES ($1, 'automation', $2, $3, clock_timestamp(), clock_timestamp() + interval '1 day')`, id, digest[:], user); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO api_token_scopes (token_id, scope) VALUES ($1, 'fleet-config:export')`, id); err != nil {
		h.t.Fatal(err)
	}
	return id
}

func (h *emergencyHarness) tokenRevoked(id uuid.UUID) bool {
	return h.count(`SELECT count(*) FROM api_tokens WHERE id = $1 AND revoked_at IS NOT NULL`, id) == 1
}

// ordinaryUser binds an explicitly assigned ordinary user to the active
// connection, as a later Access or SCIM assignment will.
func (h *emergencyHarness) ordinaryUser(subject, role string) uuid.UUID {
	h.t.Helper()
	var user uuid.UUID
	if err := h.db.AdminPool().QueryRow(h.ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,$1,false FROM person RETURNING user_id`, role).Scan(&user); err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) SELECT id, issuer, $1, $2 FROM oidc_connections WHERE state = 'active'`, subject, user); err != nil {
		h.t.Fatal(err)
	}
	return user
}

func (h *emergencyHarness) assertNotElevated(recorder *httptest.ResponseRecorder) {
	h.t.Helper()
	var csrf string
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.Name == "__Host-brewmdm-csrf" {
			csrf = cookie.Value
		}
	}
	token, tokenErr := base64.RawURLEncoding.DecodeString(sessionCookie(recorder))
	csrfToken, csrfErr := base64.RawURLEncoding.DecodeString(csrf)
	if tokenErr != nil || csrfErr != nil {
		h.t.Fatal("session cookies are not canonical")
	}
	elevation, err := authpkg.NewStore(h.db.ApplicationPool()).SessionElevation(h.ctx, token, csrfToken)
	if err != nil {
		h.t.Fatalf("read session elevation: %v", err)
	}
	if elevation.ElevatedUntil != nil || elevation.Method != authpkg.StepUpMethodIdentityProvider {
		h.t.Fatalf("sign-in session elevation = %+v, want an identity-provider session with no elevated window", elevation)
	}
}

// AC2: the normal callback, driven by a fake provider, admits exactly the
// configured issuer, subject and boolean claim; it creates one protected
// Owner with no local secret and an ordinary session with no elevation; a
// verified assertion of the reserved subject without the entitlement is
// refused and ends the emergency sessions and grants.
func TestEmergencyOwnerBootstrapsThroughTheCallback(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	refused := func(name string, recorder *httptest.ResponseRecorder) {
		t.Helper()
		if recorder.Code != http.StatusUnauthorized || sessionCookie(recorder) != "" {
			t.Fatalf("%s: callback = %d with session %t, want 401 and no session", name, recorder.Code, sessionCookie(recorder) != "")
		}
	}
	refused("other subject with the entitlement", h.signIn(emergencyClaims("someone-else", true)))
	h.idp.issuerSuffix.Store("/impostor")
	refused("reserved subject from another issuer", h.signIn(emergencyClaims(emergencyTestSubject, true)))
	h.idp.issuerSuffix.Store("")
	if h.auditCount("oidc.emergency.denied") != 0 || h.selector().generation != 1 {
		t.Fatal("an unverified assertion produced an attributable emergency fact or changed the generation")
	}
	refused("entitlement false", h.signIn(emergencyClaims(emergencyTestSubject, false)))
	refused("entitlement missing", h.signIn(emergencyClaims(emergencyTestSubject, nil)))
	if got := h.selector().generation; got != 3 || h.auditCount("oidc.emergency.denied") != 2 {
		t.Fatalf("verified negatives: generation %d, denials %d; want 3 and 2", got, h.auditCount("oidc.emergency.denied"))
	}
	refused("entitlement as a string", h.signIn(emergencyClaims(emergencyTestSubject, "true")))
	pending, _ := h.begin()
	refused("duplicated entitlement member", h.complete(pending, emergencyTestClient, nil, func(base map[string]any) []byte {
		base["sub"] = emergencyTestSubject
		encoded, _ := json.Marshal(base)
		return []byte(strings.TrimSuffix(string(encoded), "}") + `,"brewmdm_emergency":false,"brewmdm_emergency":true}`)
	}))
	if h.selector().generation != 3 || h.count(`SELECT count(*) FROM users`) != 0 || h.count(`SELECT count(*) FROM oidc_identities`) != 0 {
		t.Fatal("an ambiguous entitlement changed the generation or provisioned anything")
	}

	first := h.signIn(emergencyClaims(emergencyTestSubject, true))
	if first.Code != http.StatusSeeOther || sessionCookie(first) == "" {
		t.Fatalf("qualifying first sign-in = %d", first.Code)
	}
	owner := h.protectedOwner()
	if h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND a.role='owner' AND a.role_source='emergency' AND u.state='active'`, owner) != 1 ||
		h.count(`SELECT count(*) FROM users`) != 1 || h.count(`SELECT count(*) FROM oidc_identities WHERE user_id = $1 AND subject = $2`, owner, emergencyTestSubject) != 1 {
		t.Fatal("first qualifying sign-in did not create exactly one protected Owner and identity")
	}
	h.assertNotElevated(first)
	// The client secret is nowhere in the binding rows.
	if h.count(`SELECT count(*) FROM oidc_connections c WHERE row_to_json(c)::text LIKE '%' || $1 || '%'`, emergencyTestSecret) != 0 {
		t.Fatal("emergency bootstrap left local secret material")
	}
	if h.auditCount("oidc.emergency.bootstrapped") != 1 || h.auditCount("oidc.emergency.signed-in") != 1 ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type LIKE 'oidc.emergency.%' AND event_type <> 'oidc.emergency.denied' AND (actor_user_id <> $1 OR subject_id <> $1)`, owner) != 0 {
		t.Fatal("bootstrap and sign-in are not attributed to the protected Owner")
	}

	second := h.signIn(emergencyClaims(emergencyTestSubject, true))
	if second.Code != http.StatusSeeOther || h.protectedOwner() != owner || h.liveSessions(owner) != 2 || h.auditCount("oidc.emergency.bootstrapped") != 1 {
		t.Fatal("a later qualifying sign-in did not reuse the protected Owner with a new session")
	}

	// An ordinary explicitly assigned user signs in with an ordinary session.
	h.ordinaryUser("assigned-subject", "auditor")
	ordinary := h.signIn(map[string]any{"sub": "assigned-subject"})
	if ordinary.Code != http.StatusSeeOther {
		t.Fatalf("ordinary assigned sign-in = %d", ordinary.Code)
	}
	h.assertNotElevated(ordinary)

	token := h.mintToken(owner)
	refused("entitlement removed at the provider", h.signIn(emergencyClaims(emergencyTestSubject, false)))
	if h.liveSessions(owner) != 0 || !h.tokenRevoked(token) || h.selector().generation != 4 {
		t.Fatal("a verified missing entitlement did not end the emergency sessions and grants and advance the generation")
	}
	if h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.denied' AND actor_user_id = $1 AND data->>'outcome' = 'entitlement-missing'`, owner) != 1 ||
		h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND u.state='active' AND a.role='owner' AND NOT a.limited`, owner) != 1 {
		t.Fatal("the attributable denial or the protected actor itself is wrong")
	}
	if again := h.signIn(emergencyClaims(emergencyTestSubject, true)); again.Code != http.StatusSeeOther || h.protectedOwner() != owner {
		t.Fatal("a restored entitlement does not admit the same protected Owner")
	}
	h.assertRedactedAudit()
}

// AC2: concurrent first use creates exactly one protected Owner; each
// completed valid attempt gets its own session.
func TestEmergencyOwnerConcurrentFirstUseCreatesOneOwner(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	const attempts = 4
	pending := make([]pendingSignIn, attempts)
	for index := range pending {
		pending[index], _ = h.begin()
	}
	codes := make([]int, attempts)
	var ready, done sync.WaitGroup
	start := make(chan struct{})
	for index := range pending {
		ready.Add(1)
		done.Add(1)
		go func(index int) {
			defer done.Done()
			ready.Done()
			<-start
			codes[index] = h.complete(pending[index], emergencyTestClient, emergencyClaims(emergencyTestSubject, true), nil).Code
		}(index)
	}
	ready.Wait()
	close(start)
	done.Wait()
	for index, code := range codes {
		if code != http.StatusSeeOther {
			t.Fatalf("concurrent first use %d = %d", index, code)
		}
	}
	owner := h.protectedOwner()
	if h.count(`SELECT count(*) FROM users`) != 1 || h.count(`SELECT count(*) FROM oidc_identities`) != 1 ||
		h.liveSessions(owner) != attempts || h.auditCount("oidc.emergency.bootstrapped") != 1 || h.auditCount("oidc.emergency.signed-in") != attempts {
		t.Fatal("concurrent first use did not create exactly one Owner with one session per attempt")
	}
}

// AC3: a stale positive callback racing an authoritative negative cannot
// reinstate anything, and an obsolete negative cannot revoke current grants.
func TestEmergencyStaleCallbacksNeitherGrantNorRevoke(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("bootstrap")
	}
	owner := h.protectedOwner()
	positive, _ := h.begin()
	negative, _ := h.begin()
	if code := h.complete(negative, emergencyTestClient, emergencyClaims(emergencyTestSubject, false), nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("authoritative negative = %d", code)
	}
	generation := h.selector().generation
	if code := h.complete(positive, emergencyTestClient, emergencyClaims(emergencyTestSubject, true), nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("stale positive after a negative = %d, want 401", code)
	}
	if h.liveSessions(owner) != 0 || h.selector().generation != generation ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.denied' AND data->>'outcome' = 'stale-generation'`) != 1 {
		t.Fatal("a stale positive reinstated a session or changed the generation")
	}

	obsolete, _ := h.begin()
	if h.signIn(emergencyClaims(emergencyTestSubject, nil)).Code != http.StatusUnauthorized {
		t.Fatal("second authoritative negative")
	}
	current := h.signIn(emergencyClaims(emergencyTestSubject, true))
	if current.Code != http.StatusSeeOther {
		t.Fatal("current qualifying sign-in")
	}
	generation = h.selector().generation
	if code := h.complete(obsolete, emergencyTestClient, emergencyClaims(emergencyTestSubject, false), nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("obsolete negative = %d", code)
	}
	if h.liveSessions(owner) != 1 || h.selector().generation != generation {
		t.Fatal("an obsolete negative revoked current grants or advanced the generation")
	}
}

// AC3: no ordinary writer can provision, re-role, disable or link the
// reserved subject or the protected Owner: not just-in-time admission or a
// composition without the emergency selector, not SCIM, not the Access
// lifecycle.
func TestEmergencyReservedSubjectRefusesOrdinaryWriters(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, nil)
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	app := h.db.ApplicationPool()
	connection := h.selector().connectionID
	refusedWrite := func(name, query string, args ...any) {
		t.Helper()
		_, err := app.Exec(h.ctx, query, args...)
		var refusal *pgconn.PgError
		if !errors.As(err, &refusal) || refusal.Code != "23514" || refusal.ConstraintName != "oidc_emergency_identity_protected" {
			t.Fatalf("%s was not refused by the reservation: %v", name, err)
		}
	}
	// What just-in-time admission writes for an unknown subject.
	var jitUser uuid.UUID
	if err := app.QueryRow(h.ctx, `INSERT INTO users DEFAULT VALUES RETURNING id`).Scan(&jitUser); err != nil {
		t.Fatal(err)
	}
	refusedWrite("a just-in-time identity for the reserved subject",
		`INSERT INTO oidc_identities (connection_id, issuer, subject, user_id) VALUES ($1, $2, $3, $4)`, connection, h.idp.issuer(), emergencyTestSubject, jitUser)

	// The legacy composition (no startup binding) never resolves the reserved
	// subject, even with a valid entitlement.
	legacy, err := NewActiveConnectionAuthenticationFactory(app, trust.AttemptKeyReference, trust.attemptKeys, rand.Reader, h.idp.server.Client(),
		trust.secretResolver, NewAuthGeneralSessionMinter(rand.Reader), audit.NewPostgresAppender(), allowAuthorizationStart{}).Active(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	start, err := legacy.BeginAuthorization(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(start.URL)
	h.idp.grants.Store("legacy-code", fakeGrant{clientID: emergencyTestClient, nonce: parsed.Query().Get("nonce"), challenge: parsed.Query().Get("code_challenge"), claims: emergencyClaims(emergencyTestSubject, true)})
	if _, err := legacy.CompleteAuthorization(h.ctx, parsed.Query().Get("state"), "legacy-code", start.BrowserCorrelation); err == nil {
		t.Fatal("a composition without the emergency selector admitted the reserved subject")
	}
	if h.count(`SELECT count(*) FROM oidc_identities`)+h.count(`SELECT count(*) FROM sessions`) != 0 {
		t.Fatal("the refused legacy sign-in provisioned or minted something")
	}

	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("bootstrap")
	}
	owner := h.protectedOwner()
	identity := *h.selector().protectedIdentityID
	// SCIM's deactivation, role recompute and correlation writes.
	refusedWrite("SCIM deactivation", `UPDATE users SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, owner)
	// The assignment trigger raises its own check violation without a constraint name.
	_, err = app.Exec(h.ctx, `UPDATE access_assignments SET role='admin',custom_role_id=NULL WHERE user_id=$1`, owner)
	var refusal *pgconn.PgError
	if !errors.As(err, &refusal) || refusal.Code != "23514" || refusal.Message != "protected emergency assignment" {
		t.Fatalf("SCIM role recompute was not refused by the assignment reservation: %v", err)
	}
	refusedWrite("SCIM identity deactivation", `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identity)
	refusedWrite("SCIM correlation", `INSERT INTO scim_identities (id, external_id, user_name, user_id, oidc_identity_id, active, created_at, updated_at) VALUES ($1, $2, 'directory-user', $3, $4, true, clock_timestamp(), clock_timestamp())`, uuid.New(), emergencyTestSubject, owner, identity)

	// The Access lifecycle, used by another fresh Owner.
	other := h.ordinaryUser("second-owner", "owner")
	var otherIdentity uuid.UUID
	if err := app.QueryRow(h.ctx, `SELECT id FROM oidc_identities WHERE user_id = $1`, other).Scan(&otherIdentity); err != nil {
		t.Fatal(err)
	}
	var minted authpkg.OIDCGeneralSessionV1
	if err := pgx.BeginFunc(h.ctx, app, func(tx pgx.Tx) error {
		var err error
		minted, err = authpkg.MintOIDCGeneralSessionV1(h.ctx, tx, other, otherIdentity, rand.Reader)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	session, err := authpkg.NewStore(app).AuthorizeSession(h.ctx, minted.Credentials.SessionToken, minted.Credentials.CSRFToken, authpkg.GeneralSession)
	if err != nil {
		t.Fatal(err)
	}
	lifecycle := access.NewService(app, audit.NewPostgresAppender())
	for _, action := range []string{"disable", "remove"} {
		if err := lifecycle.ChangeLifecycle(h.ctx, session, owner.String(), action); err == nil {
			t.Fatalf("Access %v of the protected Owner succeeded", action)
		}
	}
	if err := changePreset(h.ctx, app, lifecycle, session, owner.String(), authz.Admin); err == nil {
		t.Fatal("Access role change of the protected Owner succeeded")
	}
	if h.count(`SELECT count(*) FROM users u JOIN access_assignments a ON a.user_id=u.id WHERE u.id=$1 AND a.role='owner' AND a.role_source='emergency' AND u.state='active'`, owner) != 1 ||
		h.count(`SELECT count(*) FROM oidc_identities WHERE id = $1 AND state = 'active'`, identity) != 1 {
		t.Fatal("an ordinary writer changed the protected Owner")
	}
	// Control: the same Access lifecycle still changes an ordinary user.
	ordinary := h.ordinaryUser("ordinary-subject", "auditor")
	if err := lifecycle.ChangeLifecycle(h.ctx, session, ordinary.String(), "disable"); err != nil {
		t.Fatalf("Access disable of an ordinary user: %v", err)
	}
}

// AC3 and AC5: serialized changes to the emergency selector and the issuer
// or client, through preflight and apply on a populated database.
func TestEmergencySelectorAndNamespaceChangesThroughApply(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	app := h.db.ApplicationPool()
	auditor := audit.NewPostgresAppender()
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("bootstrap")
	}
	first := h.protectedOwner()
	firstToken := h.mintToken(first)
	generation := h.selector().generation
	// A service this process obtained before the change, mid sign-in for an
	// ordinary member: only the in-transaction stale-binding check stops it,
	// because a selector-only change leaves the attempt's revision current.
	early := h.ordinaryUser("early-member", "auditor")
	held, err := h.factory.Active(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	heldStart, err := held.BeginAuthorization(h.ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Claim rename: same actor; its sessions and grants end; generation advances.
	renamed := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2"})
	if planned, err := PreflightStartupBinding(h.ctx, app, renamed, h.idp.server.Client()); err != nil || planned.Change != audit.OIDCBindingSelector {
		t.Fatalf("claim rename preflight = %+v, %v", planned, err)
	}
	inflight, _ := h.begin()
	applied, err := ApplyStartupBinding(h.ctx, app, renamed, auditor)
	if err != nil || applied.Change != audit.OIDCBindingSelector || applied.Generation != generation+1 {
		t.Fatalf("claim rename apply = %+v, %v", applied, err)
	}
	if h.protectedOwner() != first || h.liveSessions(first) != 0 || !h.tokenRevoked(firstToken) {
		t.Fatal("claim rename did not keep the actor and end its sessions and grants")
	}
	heldURL, _ := url.Parse(heldStart.URL)
	h.idp.grants.Store("held-code", fakeGrant{clientID: emergencyTestClient, nonce: heldURL.Query().Get("nonce"), challenge: heldURL.Query().Get("code_challenge"), claims: map[string]any{"sub": "early-member"}})
	if _, err := held.CompleteAuthorization(h.ctx, heldURL.Query().Get("state"), "held-code", heldStart.BrowserCorrelation); err == nil || h.liveSessions(early) != 0 {
		t.Fatalf("a service obtained before the change signed in on the stale binding: %v", err)
	}
	// The process still running on the old binding refuses (stale binding).
	if code := h.complete(inflight, emergencyTestClient, emergencyClaims(emergencyTestSubject, true), nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("callback on a stale binding = %d", code)
	}
	if _, code := h.begin(); code != http.StatusServiceUnavailable {
		t.Fatalf("start on a stale binding = %d, want 503", code)
	}
	if err := h.boot(startupTrustFor(t, h.idp, nil)); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("restart with the replaced claim = %v", err)
	}
	if err := h.boot(renamed); err != nil {
		t.Fatal(err)
	}
	if h.signIn(map[string]any{"sub": emergencyTestSubject, "brewmdm_emergency_v2": true}).Code != http.StatusSeeOther || h.protectedOwner() != first {
		t.Fatal("the renamed claim does not admit the same protected Owner")
	}

	// Subject change colliding with an ordinary identity is refused at
	// preflight; one claimed after preflight is refused at apply with the
	// active binding intact.
	h.ordinaryUser("ordinary-subject", "auditor")
	collides := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2", "BREWMDM_OIDC_BREAK_GLASS_SUBJECT": "ordinary-subject"})
	if _, err := PreflightStartupBinding(h.ctx, app, collides, h.idp.server.Client()); !errors.Is(err, ErrBindingSubjectCollision) {
		t.Fatalf("colliding preflight = %v", err)
	}
	raced := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2", "BREWMDM_OIDC_BREAK_GLASS_SUBJECT": "raced-subject"})
	if _, err := PreflightStartupBinding(h.ctx, app, raced, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	h.ordinaryUser("raced-subject", "auditor")
	before := h.selector()
	if _, err := ApplyStartupBinding(h.ctx, app, raced, auditor); !errors.Is(err, ErrBindingSubjectCollision) {
		t.Fatalf("apply after a provisioning race = %v", err)
	}
	if after := h.selector(); after.generation != before.generation || after.subject != emergencyTestSubject || h.liveSessions(first) != 1 {
		t.Fatal("a refused apply changed the active binding or revoked authority")
	}
	if err := h.boot(renamed); err != nil {
		t.Fatalf("the old binding no longer serves after a refused apply: %v", err)
	}

	// A clean subject change disables the former emergency actor.
	moved := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2", "BREWMDM_OIDC_BREAK_GLASS_SUBJECT": "replacement-subject"})
	if _, err := PreflightStartupBinding(h.ctx, app, moved, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	if applied, err := ApplyStartupBinding(h.ctx, app, moved, auditor); err != nil || applied.Change != audit.OIDCBindingSelector {
		t.Fatalf("subject change apply = %+v, %v", applied, err)
	}
	if h.selector().protectedUserID != nil || h.liveSessions(first) != 0 ||
		h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled'`, first) != 1 {
		t.Fatal("subject change did not disable the former emergency actor")
	}
	if err := h.boot(moved); err != nil {
		t.Fatal(err)
	}
	if h.signIn(map[string]any{"sub": "replacement-subject", "brewmdm_emergency_v2": true}).Code != http.StatusSeeOther {
		t.Fatal("replacement subject first sign-in")
	}
	second := h.protectedOwner()
	if second == first {
		t.Fatal("the replacement subject reused the former actor")
	}

	// Issuer/client swap reusing the same subject: a new namespace and a new
	// protected Owner; the old namespace's sessions, grants and SCIM bearer end.
	secondToken := h.mintToken(second)
	member := h.ordinaryUser("namespace-member", "auditor")
	if h.signIn(map[string]any{"sub": "namespace-member"}).Code != http.StatusSeeOther {
		t.Fatal("ordinary sign-in before the swap")
	}
	if _, err := h.db.AdminPool().Exec(h.ctx, `INSERT INTO scim_bearer_credentials (id, token_digest, state, created_at) VALUES ($1, $2, 'active', clock_timestamp())`, uuid.New(), make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	oldConnection := h.selector().connectionID
	h.idp.clientSecrets.Store("brewmdm-console-b", emergencyTestSecret)
	swapped := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_CLIENT_ID": "brewmdm-console-b", "BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2", "BREWMDM_OIDC_BREAK_GLASS_SUBJECT": "replacement-subject"})
	if _, err := PreflightStartupBinding(h.ctx, app, swapped, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	applied, err = ApplyStartupBinding(h.ctx, app, swapped, auditor)
	if err != nil || applied.Change != audit.OIDCBindingNamespace || applied.ConnectionID == oldConnection || applied.Revision != 1 {
		t.Fatalf("namespace apply = %+v, %v", applied, err)
	}
	if h.count(`SELECT count(*) FROM oidc_connections WHERE id = $1 AND state = 'disabled'`, oldConnection) != 1 ||
		h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled'`, second) != 1 ||
		!h.tokenRevoked(secondToken) || h.liveSessions(member) != 0 ||
		h.count(`SELECT count(*) FROM scim_bearer_credentials WHERE state = 'active'`) != 0 {
		t.Fatal("namespace replacement did not retire the old namespace's authority")
	}
	if err := h.boot(swapped); err != nil {
		t.Fatal(err)
	}
	pending, _ := h.begin()
	if code := h.complete(pending, "brewmdm-console-b", map[string]any{"sub": "replacement-subject", "brewmdm_emergency_v2": true}, nil).Code; code != http.StatusSeeOther {
		t.Fatalf("same subject under the new client = %d", code)
	}
	third := h.protectedOwner()
	if third == second || h.count(`SELECT count(*) FROM oidc_identities WHERE user_id = $1 AND connection_id = $2`, third, applied.ConnectionID) != 1 {
		t.Fatal("the same subject under a new client reused the old namespace's actor")
	}
	pending, _ = h.begin()
	if code := h.complete(pending, "brewmdm-console-b", map[string]any{"sub": "namespace-member"}, nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("an old-namespace identity signed in under the new namespace: %d", code)
	}
	if h.auditCount("oidc.binding.replaced") != 4 {
		t.Fatalf("binding replacement audit = %d, want 4 (initialised, two selector changes, namespace)", h.auditCount("oidc.binding.replaced"))
	}
	h.assertRedactedAudit()
}

// A selector change that also rotates the client secret under unchanged
// reference and version coordinates is not selector-only: custody changed, so
// the configuration revision advances and an ordinary sign-in attempt started
// before the rotation cannot complete with the new secret after the restart.
// Control: a selector-only change keeps the revision, and an attempt started
// before it still completes.
func TestSelectorApplyWithRotatedCustodyAdvancesTheRevision(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	app := h.db.ApplicationPool()
	auditor := audit.NewPostgresAppender()
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	member := h.ordinaryUser("attempt-member", "auditor")
	revision := func() int {
		return h.count(`SELECT config_revision FROM oidc_connections WHERE state = 'active'`)
	}
	apply := func(trust StartupTrust) BindingChange {
		t.Helper()
		if planned, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client()); err != nil || planned.Change != audit.OIDCBindingSelector {
			t.Fatalf("preflight = %+v, %v", planned, err)
		}
		applied, err := ApplyStartupBinding(h.ctx, app, trust, auditor)
		if err != nil || applied.Change != audit.OIDCBindingSelector {
			t.Fatalf("apply = %+v, %v", applied, err)
		}
		if err := h.boot(trust); err != nil {
			t.Fatalf("restart on the applied binding: %v", err)
		}
		return applied
	}

	// Control: a selector-only change keeps the revision current.
	before := revision()
	pending, _ := h.begin()
	renamed := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_emergency_v2"})
	if applied := apply(renamed); applied.Revision != int64(before) || revision() != before {
		t.Fatalf("selector-only apply revision = %d (row %d), want %d", applied.Revision, revision(), before)
	}
	if code := h.complete(pending, emergencyTestClient, map[string]any{"sub": "attempt-member"}, nil).Code; code != http.StatusSeeOther || h.liveSessions(member) != 1 {
		t.Fatalf("an attempt started before a selector-only change = %d, want it to complete", code)
	}

	// The selector moves again and the client secret rotates under the same
	// reference and version locator; the provider now accepts only the new one.
	const rotatedSecret = "rotated-under-the-same-version" // #nosec G101 -- synthetic fixture material.
	pending, _ = h.begin()
	h.idp.clientSecrets.Store(emergencyTestClient, rotatedSecret)
	rotated := startupTrustFor(t, h.idp, map[string]string{
		"BREWMDM_OIDC_BREAK_GLASS_CLAIM":      "brewmdm_emergency_v3",
		"BREWMDM_OIDC_CLIENT_SECRET_MATERIAL": base64.RawURLEncoding.EncodeToString([]byte(rotatedSecret)),
	})
	if rotated.ClientSecret != renamed.ClientSecret {
		t.Fatal("fixture: the rotation must keep the secret reference and version locator")
	}
	applied := apply(rotated)
	sessions := h.liveSessions(member)
	code := h.complete(pending, emergencyTestClient, map[string]any{"sub": "attempt-member"}, nil).Code
	if applied.Revision != int64(before+1) || revision() != before+1 || code == http.StatusSeeOther || h.liveSessions(member) != sessions {
		t.Fatalf("selector change with rotated custody: revision %d (row %d), want %d; pre-rotation attempt = %d, want refused",
			applied.Revision, revision(), before+1, code)
	}
	// A fresh attempt on the rotated binding signs in with the new secret.
	if code := h.signIn(map[string]any{"sub": "attempt-member"}).Code; code != http.StatusSeeOther || h.liveSessions(member) != sessions+1 {
		t.Fatalf("fresh sign-in on the rotated binding = %d", code)
	}
}

// AC5: a stopped-process upgrade of a populated database with a legacy
// Owner-route connection, a bad candidate, a discovery refresh and an
// idempotent repeat, all through the existing configuration and discovery
// components.
func TestDeploymentApplyUpgradesAPopulatedDatabase(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	app := h.db.ApplicationPool()
	auditor := audit.NewPostgresAppender()
	legacy := testConnectionConfig(t, ClientBinding{Issuer: h.idp.issuer(), ClientID: emergencyTestClient, RedirectURI: emergencyTestRedirect},
		h.idp.issuer()+"/authorize", h.idp.issuer()+"/token", h.idp.issuer()+"/keys", true)
	created, err := NewConnectionConfigStore(app).Create(h.ctx, legacy)
	if err != nil {
		t.Fatal(err)
	}
	var legacyID uuid.UUID
	if err := app.QueryRow(h.ctx, `SELECT id FROM oidc_connections`).Scan(&legacyID); err != nil {
		t.Fatal(err)
	}
	member := h.ordinaryUser("existing-member", "admin")
	var memberIdentity uuid.UUID
	if err := app.QueryRow(h.ctx, `SELECT id FROM oidc_identities WHERE user_id = $1`, member).Scan(&memberIdentity); err != nil {
		t.Fatal(err)
	}
	if err := pgx.BeginFunc(h.ctx, app, func(tx pgx.Tx) error {
		_, err := authpkg.MintOIDCGeneralSessionV1(h.ctx, tx, member, memberIdentity, rand.Reader)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var nativeOwner uuid.UUID
	if err := app.QueryRow(h.ctx, `WITH person AS (INSERT INTO users DEFAULT VALUES RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person RETURNING user_id`).Scan(&nativeOwner); err != nil {
		t.Fatal(err)
	}
	nativeToken := h.mintToken(nativeOwner)
	trust := startupTrustFor(t, h.idp, nil)

	if err := h.boot(trust); !errors.Is(err, ErrStartupBindingMismatch) {
		t.Fatalf("legacy start = %v", err)
	}
	if _, err := ApplyStartupBinding(h.ctx, app, trust, auditor); !errors.Is(err, ErrBindingCandidateMissing) {
		t.Fatalf("apply without preflight = %v", err)
	}
	h.idp.down.Store(true)
	if _, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client()); err == nil || h.count(`SELECT count(*) FROM oidc_binding_candidates`) != 0 {
		t.Fatalf("preflight with the provider down = %v", err)
	}
	h.idp.down.Store(false)
	planned, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client())
	if err != nil || planned.Change != audit.OIDCBindingAdopted {
		t.Fatalf("legacy preflight = %+v, %v", planned, err)
	}
	unchanged := func(name string) {
		t.Helper()
		if h.count(`SELECT count(*) FROM oidc_connections WHERE id = $1 AND state = 'active' AND trust_digest IS NULL AND config_revision = $2 AND jit_enabled`, legacyID, created.ConfigRevision) != 1 ||
			h.count(`SELECT count(*) FROM oidc_emergency_selectors`) != 0 || h.liveSessions(member) != 1 {
			t.Fatalf("%s changed the legacy binding", name)
		}
	}
	if _, err := ApplyStartupBinding(h.ctx, app, startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_BREAK_GLASS_CLAIM": "brewmdm_other"}), auditor); !errors.Is(err, ErrBindingCandidateMismatch) {
		t.Fatalf("apply with different inputs = %v", err)
	}
	unchanged("a mismatched apply")
	if _, err := h.db.AdminPool().Exec(h.ctx, `UPDATE oidc_binding_candidates SET staged_at = staged_at - interval '1 day', expires_at = expires_at - interval '1 day'`); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyStartupBinding(h.ctx, app, trust, auditor); !errors.Is(err, ErrBindingCandidateExpired) {
		t.Fatalf("expired apply = %v", err)
	}
	unchanged("an expired apply")
	if _, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	rotated := nextTestConnectionConfig(t, created, func(changed *Connection) { changed.ClientSecretVersionLocator = "version/9" })
	if _, err := NewConnectionConfigStore(app).Rotate(h.ctx, created.ConfigRevision, rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := ApplyStartupBinding(h.ctx, app, trust, auditor); !errors.Is(err, ErrBindingExpectedMismatch) {
		t.Fatalf("apply after the active binding changed = %v", err)
	}
	if _, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	applied, err := ApplyStartupBinding(h.ctx, app, trust, auditor)
	if err != nil || applied.Change != audit.OIDCBindingAdopted || applied.ConnectionID != legacyID || applied.Revision != rotated.ConfigRevision+1 {
		t.Fatalf("adoption = %+v, %v", applied, err)
	}
	if h.count(`SELECT count(*) FROM oidc_connections WHERE id = $1 AND state = 'active' AND NOT jit_enabled AND trust_digest IS NOT NULL`, legacyID) != 1 ||
		h.liveSessions(member) != 0 || h.count(`SELECT count(*) FROM users WHERE id IN ($1, $2) AND state = 'active'`, member, nativeOwner) != 2 ||
		h.count(`SELECT count(*) FROM oidc_identities WHERE id = $1 AND state = 'active'`, memberIdentity) != 1 ||
		h.tokenRevoked(nativeToken) || h.count(`SELECT count(*) FROM oidc_binding_candidates`) != 0 {
		t.Fatal("adoption did not keep the namespace, users, identities and unrelated grants while ending inherited sessions")
	}
	audits := h.auditCount("oidc.binding.replaced")
	again, err := ApplyStartupBinding(h.ctx, app, trust, auditor)
	if err != nil || !again.AlreadyApplied || h.auditCount("oidc.binding.replaced") != audits {
		t.Fatalf("repeated apply = %+v, %v", again, err)
	}

	// The upgraded database restarts with the provider down, and the first
	// qualifying emergency sign-in creates the protected Owner beside the
	// existing users.
	h.idp.down.Store(true)
	if err := h.boot(trust); err != nil {
		t.Fatalf("restart after apply with the provider down: %v", err)
	}
	h.idp.down.Store(false)
	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("first emergency sign-in on the upgraded database")
	}
	owner := h.protectedOwner()
	if h.signIn(map[string]any{"sub": "existing-member"}).Code != http.StatusSeeOther {
		t.Fatal("an existing admitted member cannot sign in after the upgrade")
	}

	// Discovery refresh under the same issuer: new trust revision, attempts
	// started before it are refused, sessions survive.
	inflight, _ := h.begin()
	h.idp.jwksPath.Store("/keys-rotated")
	if planned, err := PreflightStartupBinding(h.ctx, app, trust, h.idp.server.Client()); err != nil || planned.Change != audit.OIDCBindingTrust {
		t.Fatalf("refresh preflight = %+v, %v", planned, err)
	}
	refreshed, err := ApplyStartupBinding(h.ctx, app, trust, auditor)
	if err != nil || refreshed.Change != audit.OIDCBindingTrust || refreshed.Revision != applied.Revision+1 || refreshed.Generation != h.selector().generation {
		t.Fatalf("refresh apply = %+v, %v", refreshed, err)
	}
	if h.liveSessions(owner) != 1 || h.liveSessions(member) != 1 {
		t.Fatal("a discovery refresh ended sessions")
	}
	if code := h.complete(inflight, emergencyTestClient, emergencyClaims(emergencyTestSubject, true), nil).Code; code != http.StatusUnauthorized {
		t.Fatalf("attempt from before the refresh = %d", code)
	}
	if err := h.boot(trust); err != nil {
		t.Fatalf("restart after the refresh: %v", err)
	}
	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("sign-in after the refresh")
	}
}

func TestEmergencyStepUpAcceptsProviderExpiryBoundedByRequestedMaxAge(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	claims := emergencyClaims(emergencyTestSubject, true)
	signIn := h.signIn(claims)
	if signIn.Code != http.StatusSeeOther {
		t.Fatalf("Owner sign-in = %d", signIn.Code)
	}
	h.assertNotElevated(signIn)
	owner := h.protectedOwner()
	var sessionID uuid.UUID
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL`, owner).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	before := h.count(`SELECT count(*) FROM sessions`)
	service, err := h.factory.Active(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	request, err := service.BeginStepUp(h.ctx, owner, sessionID)
	if err != nil {
		t.Fatalf("begin step-up: %v", err)
	}
	parsed, err := url.Parse(request.URL)
	if err != nil {
		t.Fatal("invalid step-up authorization URL")
	}
	query := parsed.Query()
	// Accept zero here so the base request reaches the ID token verifier.
	maxAge, err := strconv.ParseInt(query.Get("max_age"), 10, 64)
	if err != nil || maxAge < 0 {
		t.Fatal("step-up did not request a non-negative max_age")
	}
	code := uuid.NewString()
	h.idp.grants.Store(code, fakeGrant{
		clientID: emergencyTestClient, nonce: query.Get("nonce"), challenge: query.Get("code_challenge"),
		claims: claims, reauthMaxAgeSeconds: &maxAge,
	})
	logContext, causes := captureAuthenticationCauses(t)
	ctx := obs.WithLogger(h.ctx, obs.Logger(logContext))
	if err := service.CompleteStepUp(ctx, sessionID, query.Get("state"), code, request.BrowserCorrelation); err != nil {
		t.Fatalf("complete step-up with provider-bounded expiry (max_age=%d): %v; causes=%v", maxAge, err, causes())
	}
	if err := requireFreshSession(h.ctx, h.db, owner, sessionID); err != nil {
		t.Fatalf("step-up did not refresh the original Owner session: %v", err)
	}
	if outcome := readStepUpOutcome(h.ctx, t, h.db, request.AttemptRef); outcome != "completed" {
		t.Fatalf("step-up outcome = %q, want completed", outcome)
	}
	if after := h.count(`SELECT count(*) FROM sessions`); after != before {
		t.Fatalf("step-up changed the session count from %d to %d", before, after)
	}
}

// AC2/AC4: the emergency Owner's in-place step-up proves the entitlement
// again; a verified negative at step-up ends its authority.
func TestEmergencyStepUpProvesTheEntitlementAgain(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	if h.signIn(emergencyClaims(emergencyTestSubject, true)).Code != http.StatusSeeOther {
		t.Fatal("bootstrap")
	}
	owner := h.protectedOwner()
	var sessionID uuid.UUID
	if err := h.db.AdminPool().QueryRow(h.ctx, `SELECT id FROM sessions WHERE user_id = $1`, owner).Scan(&sessionID); err != nil {
		t.Fatal(err)
	}
	service, err := h.factory.Active(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	stepUp := func(claims map[string]any) (uuid.UUID, error) {
		t.Helper()
		request, err := service.BeginStepUp(h.ctx, owner, sessionID)
		if err != nil {
			t.Fatalf("begin step-up: %v", err)
		}
		parsed, _ := url.Parse(request.URL)
		if parsed.Query().Get("prompt") != "login" || parsed.Query().Get("max_age") != strconv.FormatInt(int64(authz.FreshnessWindow/time.Second), 10) {
			t.Fatal("step-up does not require re-authentication")
		}
		code := uuid.NewString()
		h.idp.grants.Store(code, fakeGrant{clientID: emergencyTestClient, nonce: parsed.Query().Get("nonce"), challenge: parsed.Query().Get("code_challenge"), claims: claims})
		return request.AttemptRef, service.CompleteStepUp(h.ctx, sessionID, parsed.Query().Get("state"), code, request.BrowserCorrelation)
	}
	if _, err := stepUp(emergencyClaims(emergencyTestSubject, true)); err != nil {
		t.Fatalf("qualifying step-up: %v", err)
	}
	if h.count(`SELECT count(*) FROM sessions WHERE id = $1 AND revoked_at IS NULL AND fresh_at > clock_timestamp() - interval '1 minute'`, sessionID) != 1 ||
		h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.elevated' AND actor_user_id = $1`, owner) != 1 {
		t.Fatal("a qualifying step-up did not elevate the same session with an attributable fact")
	}
	token := h.mintToken(owner)
	generation := h.selector().generation
	ref, err := stepUp(emergencyClaims(emergencyTestSubject, false))
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("step-up without the entitlement = %v, want refusal", err)
	}
	assertNegativeCommitted := func() {
		t.Helper()
		if outcome := readStepUpOutcome(h.ctx, t, h.db, ref); outcome != "completed" {
			t.Fatalf("verified negative outcome = %q, want completed", outcome)
		}
		if h.liveSessions(owner) != 0 || !h.tokenRevoked(token) || h.selector().generation != generation+1 ||
			h.auditCount("oidc.emergency.elevated") != 1 ||
			h.count(`SELECT count(*) FROM audit_events WHERE event_type = 'oidc.emergency.denied' AND actor_user_id = $1 AND data->>'outcome' = 'entitlement-missing'`, owner) != 1 {
			t.Fatal("the verified negative did not commit its normal denial, generation change and revocation")
		}
	}
	assertNegativeCommitted()
	if _, err := service.CancelStepUp(h.ctx, owner, sessionID, ref); !errors.Is(err, errStepUpAttemptUnavailable) {
		t.Fatalf("cancel with a revoked session = %v, want refusal", err)
	}
	assertNegativeCommitted()
}

// AC2: a reserved first Owner whose provider sends display claims signs in
// with JIT off; optional display handling never decides its admission, and
// the projection is stored for the new protected Owner when it is usable.
func TestEmergencyFirstOwnerWithDisplayClaimsAndJITOff(t *testing.T) {
	t.Parallel()
	f := newDisplayFixture(t)
	f.initializeCipher(t)
	f.service.fixtureDisplayCipher = f.factory
	app := f.harness.ApplicationPool()
	current, err := NewConnectionConfigStore(app).Get(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	jitOff := nextTestConnectionConfig(t, current, func(changed *Connection) { changed.JITEnabled = false })
	if err := updateTestConnectionConfig(f.ctx, app, jitOff); err != nil {
		t.Fatal(err)
	}
	trustDigest := sha256.Sum256([]byte("display fixture trust"))
	if _, err := app.Exec(f.ctx, `UPDATE oidc_connections SET trust_digest = $2 WHERE id = $1`, f.connectionID, trustDigest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := app.Exec(f.ctx, `INSERT INTO oidc_emergency_selectors (connection_id, subject, claim_name, generation, updated_at) VALUES ($1, 'fixture-emergency', $2, 1, clock_timestamp())`, f.connectionID, emergencyTestClaim); err != nil {
		t.Fatal(err)
	}
	display := map[string]any{"name": fixtureDisplayName, "email": fixtureDisplayEmail, "email_verified": true, emergencyTestClaim: true}

	// Without the startup-bound composition the reserved subject is refused
	// before display handling, and nothing is provisioned.
	if _, err := f.signIn(t, "fixture-emergency", display); err == nil {
		t.Fatal("the reserved subject signed in without the startup-bound composition")
	}
	f.service.startupBinding = &StartupBinding{
		connectionID: f.connectionID, trustDigest: trustDigest,
		trust: StartupTrust{EmergencySubject: "fixture-emergency", EmergencyClaim: emergencyTestClaim},
	}
	session, err := f.signIn(t, "fixture-emergency", display)
	if err != nil {
		t.Fatalf("emergency first sign-in with display claims and JIT off: %v", err)
	}
	var role string
	if err := app.QueryRow(f.ctx, `SELECT a.role FROM access_assignments a JOIN oidc_emergency_selectors s ON s.protected_user_id=a.user_id WHERE a.user_id=$1 AND a.role_source='emergency' AND NOT a.limited`, session.UserID).Scan(&role); err != nil || role != "owner" {
		t.Fatalf("protected Owner = %q, %v", role, err)
	}
	f.assertDisplay(t, session, `{"name":"Synthetic Display","email":"Display@fixture.example.test","emailVerified":true}`)

	// An unusable optional projection (the envelope changed after sealing)
	// yields no new projection and still signs the Owner in.
	var before []byte
	if err := app.QueryRow(f.ctx, `SELECT ciphertext FROM oidc_display_snapshots WHERE user_id = $1`, session.UserID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	f.beforeFinalEnvelopeLock(t, func() {
		f.execFixture(t, `UPDATE instance_dek_envelopes SET tag = set_byte(tag, 0, get_byte(tag, 0) # 1)`)
	})
	again, err := f.signIn(t, "fixture-emergency", map[string]any{"name": "Changed Name", emergencyTestClaim: true})
	if err != nil || again.UserID != session.UserID {
		t.Fatalf("emergency sign-in with an unusable display projection = %v", err)
	}
	var after []byte
	if err := app.QueryRow(f.ctx, `SELECT ciphertext FROM oidc_display_snapshots WHERE user_id = $1`, session.UserID).Scan(&after); err != nil || !bytes.Equal(before, after) {
		t.Fatal("an unusable display projection replaced the stored one")
	}
}

// AC3: a composition without the startup binding (today's serving process)
// never signs in the protected Owner, whichever layer sees the reservation
// first: the pre-transaction locator or the guard under the connection lock.
func TestOrdinaryCompositionNeverSignsInTheProtectedOwner(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	trust := startupTrustFor(t, h.idp, nil)
	if err := h.boot(trust); err != nil {
		t.Fatal(err)
	}
	owner, identity := uuid.New(), uuid.New()
	if err := pgx.BeginFunc(h.ctx, h.db.ApplicationPool(), func(tx pgx.Tx) error {
		return withEmergencyWriter(h.ctx, tx, func() error {
			if _, err := tx.Exec(h.ctx, `WITH person AS (INSERT INTO users(id) VALUES($1) RETURNING id)
INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, owner); err != nil {
				return err
			}
			if _, err := tx.Exec(h.ctx, `INSERT INTO oidc_identities (id, connection_id, issuer, subject, user_id) SELECT $1, id, issuer, $2, $3 FROM oidc_connections WHERE state = 'active'`, identity, emergencyTestSubject, owner); err != nil {
				return err
			}
			_, err := tx.Exec(h.ctx, `UPDATE oidc_emergency_selectors SET protected_user_id = $1, protected_identity_id = $2`, owner, identity)
			return err
		})
	}); err != nil {
		t.Fatal(err)
	}
	legacy, err := NewActiveConnectionAuthenticationFactory(h.db.ApplicationPool(), trust.AttemptKeyReference, trust.attemptKeys, rand.Reader, h.idp.server.Client(),
		trust.secretResolver, NewAuthGeneralSessionMinter(rand.Reader), audit.NewPostgresAppender(), allowAuthorizationStart{}).Active(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	start, err := legacy.BeginAuthorization(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(start.URL)
	h.idp.grants.Store("legacy-owner", fakeGrant{clientID: emergencyTestClient, nonce: parsed.Query().Get("nonce"), challenge: parsed.Query().Get("code_challenge"), claims: emergencyClaims(emergencyTestSubject, true)})
	if _, err := legacy.CompleteAuthorization(h.ctx, parsed.Query().Get("state"), "legacy-owner", start.BrowserCorrelation); err == nil || h.liveSessions(owner) != 0 {
		t.Fatalf("the ordinary composition signed in the protected Owner: %v", err)
	}
}

// Review finding (#1666): after a deployment replaces the client namespace,
// SCIM provisioning and deprovisioning act in the active namespace only.
func TestSCIMFollowsTheActiveNamespaceAfterApply(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	app := h.db.ApplicationPool()
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	retiredUser := h.ordinaryUser("directory-member", "auditor")
	oldCredential := uuid.New()
	if _, err := app.Exec(h.ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,sha256('previous-directory'),'active',clock_timestamp())`, oldCredential); err != nil {
		t.Fatal(err)
	}
	oldService, err := scim.NewService(app)
	if err != nil {
		t.Fatal(err)
	}
	oldActor := scim.Actor{CredentialID: oldCredential.String()}
	oldMember, err := oldService.UpsertUser(h.ctx, oldActor, scim.User{ExternalID: "directory-member", UserName: "member@example.test", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{"auditor", "operator"} {
		if _, err := app.Exec(h.ctx, `INSERT INTO scim_group_role_mappings(connection_id,external_group_id,role,configured_by_user_id,created_at,updated_at) SELECT id,$1,$1,$2,clock_timestamp(),clock_timestamp() FROM oidc_connections WHERE state='active'`, role, retiredUser); err != nil {
			t.Fatal(err)
		}
		if _, err := oldService.ReplaceGroup(h.ctx, oldActor, scim.Group{ID: role, DisplayName: role, Members: []string{oldMember.ID}}); err != nil {
			t.Fatal(err)
		}
	}
	if h.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1 AND role_source='scim'`, retiredUser) != 2 {
		t.Fatal("expected two previous directory roles")
	}
	h.idp.clientSecrets.Store("brewmdm-console-b", emergencyTestSecret)
	swapped := startupTrustFor(t, h.idp, map[string]string{"BREWMDM_OIDC_CLIENT_ID": "brewmdm-console-b"})
	if _, err := PreflightStartupBinding(h.ctx, app, swapped, h.idp.server.Client()); err != nil {
		t.Fatal(err)
	}
	if applied, err := ApplyStartupBinding(h.ctx, app, swapped, audit.NewPostgresAppender()); err != nil || applied.Change != audit.OIDCBindingNamespace {
		t.Fatalf("namespace apply = %+v, %v", applied, err)
	}
	if h.count(`SELECT count(*) FROM access_assignments WHERE user_id=$1`, retiredUser) != 0 {
		t.Fatal("retired namespace retained directory authority")
	}
	currentUser := h.ordinaryUser("directory-member", "auditor")
	credential := uuid.New()
	digest := sha256.Sum256([]byte("namespace-scim-bearer"))
	if _, err := app.Exec(h.ctx, `INSERT INTO scim_bearer_credentials(id,token_digest,state,created_at) VALUES($1,$2,'active',clock_timestamp())`, credential, digest[:]); err != nil {
		t.Fatal(err)
	}
	directory, err := scim.NewService(app)
	if err != nil {
		t.Fatal(err)
	}
	actor := scim.Actor{CredentialID: credential.String()}
	saved, err := directory.UpsertUser(h.ctx, actor, scim.User{ExternalID: "directory-member", UserName: "member@example.test", Active: true})
	if err != nil {
		t.Fatalf("SCIM upsert in the new namespace: %v", err)
	}
	if h.count(`SELECT count(*) FROM scim_identities WHERE id = $1 AND user_id = $2`, saved.ID, currentUser) != 1 {
		t.Fatal("SCIM correlated a retired namespace's identity")
	}
	if err := directory.DeactivateUser(h.ctx, actor, saved.ID); err != nil {
		t.Fatalf("SCIM deactivation in the new namespace: %v", err)
	}
	if h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'disabled'`, currentUser) != 1 ||
		h.count(`SELECT count(*) FROM users WHERE id = $1 AND state = 'active'`, retiredUser) != 1 {
		t.Fatal("SCIM deactivation did not act on the active namespace's user")
	}
}

// Review finding (#1666): the Owner-route rotation cannot rewrite the
// issuer, client or endpoints of a startup-bound connection in place.
func TestOwnerRouteRotationRefusesAStartupBoundConnection(t *testing.T) {
	t.Parallel()
	h := newEmergencyHarness(t)
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatal(err)
	}
	store := NewConnectionConfigStore(h.db.ApplicationPool())
	current, err := store.Get(h.ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := nextTestConnectionConfig(t, current, func(changed *Connection) { changed.ClientID = "rotated-client" })
	if _, err := store.Rotate(h.ctx, current.ConfigRevision, next); err == nil {
		t.Fatal("the Owner-route rotation rewrote a startup-bound connection")
	}
	if h.count(`SELECT count(*) FROM oidc_connections WHERE state = 'active' AND client_id = $1 AND config_revision = $2`, emergencyTestClient, current.ConfigRevision) != 1 {
		t.Fatal("the bound connection changed")
	}
	if err := h.boot(startupTrustFor(t, h.idp, nil)); err != nil {
		t.Fatalf("restart after a refused rotation: %v", err)
	}
}
