package httpapi

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- synthetic verification of the fixed ADE OAuth1 HMAC-SHA1 wire contract.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const adeValidateRefusalBody = "{\"error\":\"upload-invalid\"}\n"

type adeWireService struct {
	calls int
	err   error
}

func (s *adeWireService) Status(context.Context, auth.Session) (ade.OnboardingStatus, error) {
	s.calls++
	return ade.OnboardingStatus{State: "not-configured"}, s.err
}
func (s *adeWireService) Start(context.Context, auth.Session, ade.OnboardingStartRequest, string) (ade.OnboardingStartResult, error) {
	s.calls++
	return ade.OnboardingStartResult{}, s.err
}
func (s *adeWireService) Recover(context.Context, auth.Session) (ade.OnboardingStartResult, error) {
	s.calls++
	return ade.OnboardingStartResult{}, s.err
}
func (s *adeWireService) Validate(context.Context, auth.Session, string, []byte, string) (ade.OnboardingPreview, error) {
	s.calls++
	return ade.OnboardingPreview{}, s.err
}
func (s *adeWireService) Activate(context.Context, auth.Session, string, ade.OnboardingActivateRequest, string) error {
	s.calls++
	return s.err
}
func (s *adeWireService) Abandon(context.Context, auth.Session, string, ade.OnboardingAbandonRequest, string) error {
	s.calls++
	return s.err
}

// Wire-only checks do not stand in for real Owner/service/PostgreSQL/browser
// qualification. Root composition must exercise the actual integrated path.
func TestADEOnboardingWireDefaultOff(t *testing.T) {
	router := chi.NewRouter()
	if err := MountMDMADEOnboardingRoutes(router, MDMADEOnboardingRoutesConfig{}); err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest("GET", "/api/v1/mdm/ade/onboarding", nil))
	if response.Code != 404 {
		t.Fatal("default-off mounted route")
	}
}
func TestADEOnboardingWireStrictIngressBeforeDispatch(t *testing.T) {
	service := &adeWireService{}
	for _, body := range []string{`{"mode":"initial","mode":"renew"}`, `{"mode":"initial","unknown":true}`, `{"mode":null}`, `{} {}`, `{"mode":42}`} {
		response := httptest.NewRecorder()
		request := httptest.NewRequest("POST", "https://instance.example/api/v1/mdm/ade/onboarding/start", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://instance.example")
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", "constructed-operation-key")
		routes := mdmADEOnboardingRoutes{config: MDMADEOnboardingRoutesConfig{ExpectedOrigin: "https://instance.example", Service: service}}
		routes.limits, _ = ade.OnboardingLimitsV1()
		routes.start(response, request)
		if response.Code != 400 || strings.TrimSpace(response.Body.String()) != `{"error":"invalid-request"}` || response.Header().Get("Cache-Control") != "no-store" || service.calls != 0 {
			t.Fatal("strict body admission drifted")
		}
	}
}
func TestADEOnboardingWireClosedErrors(t *testing.T) {
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{{ade.ErrOnboardingUploadInvalid, 400, "upload-invalid"}, {ade.ErrOnboardingPending, 409, "pending"}, {ade.ErrServerChanged, 409, "server-change"}, {ade.ErrOnboardingAcknowledgment, 409, "acknowledgment-required"}, {ade.ErrOnboardingProviderUnavailable, 503, "provider-unavailable"}, {ade.ErrCustodyUnavailable, 503, "custody-unavailable"}, {ade.ErrOnboardingRateLimited, 429, "rate-limited"}, {ade.ErrOnboardingForbidden, 403, "forbidden"}} {
		w := httptest.NewRecorder()
		adeRouteError(w, test.err)
		var body map[string]string
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || w.Code != test.status || len(body) != 1 || body["error"] != test.code || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("closed error envelope drifted")
		}
	}
}
func TestADEOnboardingProductionRoutes(t *testing.T) {
	mounted := walkFullRouter(t)
	for _, route := range []string{
		"GET /api/v1/mdm/ade/onboarding",
		"POST /api/v1/mdm/ade/onboarding/start",
		"POST /api/v1/mdm/ade/onboarding/recover",
		"POST /api/v1/mdm/ade/onboarding/{id}/validate",
		"POST /api/v1/mdm/ade/onboarding/{id}/activate",
		"POST /api/v1/mdm/ade/onboarding/{id}/abandon",
	} {
		if !mounted[route] {
			t.Errorf("production router missing %s", route)
		}
	}
}

// The common agent overlay runs after the browser contract is built. Inspect
// the served OIDC document rather than testing the fragment in isolation.
func TestADEOnboardingServedOpenAPIAuthority(t *testing.T) {
	doc := servedOpenAPI(t, composeFullManifestRouter(t, oidcOnlyManifestConfig(t)))
	paths := doc["paths"].(map[string]any)
	schemes := doc["components"].(map[string]any)["securitySchemes"].(map[string]any)
	bearer, _ := schemes["APITokenBearer"].(map[string]any)
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" {
		t.Fatal("missing HTTP bearer scheme")
	}
	wantSecurity := []any{
		map[string]any{"BrowserSessionCookie": []any{}, "BrowserCSRFCookie": []any{}},
		map[string]any{"APITokenBearer": []any{}},
	}
	for _, tc := range []struct {
		method, suffix          string
		idempotent, sessionPath bool
	}{
		{"get", "", false, false},
		{"post", "/start", true, false},
		{"post", "/recover", false, false},
		{"post", "/{id}/validate", true, true},
		{"post", "/{id}/activate", true, true},
		{"post", "/{id}/abandon", true, true},
	} {
		path := "/api/v1/mdm/ade/onboarding" + tc.suffix
		item, _ := paths[path].(map[string]any)
		op, _ := item[tc.method].(map[string]any)
		if !reflect.DeepEqual(op["security"], wantSecurity) || op["x-agent-credential-capability"] != "mdm.ade.manage" {
			t.Fatalf("%s: expected browser or Owner agent authentication, got %v", path, op["security"])
		}
		// True denotes browser-only; path and idempotency parameters are
		// mandatory for both transports whenever the operation declares them.
		want := map[string]bool{"header X-CSRF-Token": true}
		if tc.method == "post" {
			for _, name := range []string{"Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
				want["header "+name] = true
			}
		}
		if tc.idempotent {
			want["header Idempotency-Key"] = false
		}
		if tc.sessionPath {
			want["path id"] = false
		}
		params, _ := op["parameters"].([]any)
		for _, raw := range params {
			param := raw.(map[string]any)
			key := param["in"].(string) + " " + param["name"].(string)
			browserOnly, ok := want[key]
			if !ok || param["required"] != !browserOnly || (param["x-required-with-browser-session"] == true) != browserOnly {
				t.Fatalf("%s: wrong transport requirement for %s", path, key)
			}
			delete(want, key)
		}
		if len(want) != 0 {
			t.Fatalf("%s: missing parameters %v", path, want)
		}
	}
}

func TestADEOnboardingOpenAPIExactRoutes(t *testing.T) {
	doc := map[string]any{"paths": map[string]any{}, "components": map[string]any{"securitySchemes": map[string]any{}, "schemas": map[string]any{}}}
	addMDMADEOnboardingOpenAPI(doc)
	paths := doc["paths"].(map[string]any)
	if len(paths) != 6 {
		t.Fatal("onboarding route contract drifted")
	}
	for _, path := range []string{"", "/start", "/recover", "/{id}/validate", "/{id}/activate", "/{id}/abandon"} {
		if _, ok := paths["/api/v1/mdm/ade/onboarding"+path]; !ok {
			t.Fatal("route missing from contract")
		}
	}
	if _, err := json.Marshal(doc); err != nil {
		t.Fatal(err)
	}
}

// The device protocol alone must not expose an admin service without custody.
func TestADEOnboardingRequiresService(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		var mdmConfig *MDMRoutesConfig
		if enabled {
			protocolOnly := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
			mdmConfig = &MDMRoutesConfig{CheckIn: protocolOnly, Connect: protocolOnly, SCEP: protocolOnly}
		}
		router, err := NewRouter(RouterConfig{ReleaseVersion: "dark-ade-test", Ready: manifestReady{}, MDM: mdmConfig})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewTLSServer(router)
		client := server.Client()
		client.Timeout = 5 * time.Second
		for _, suffix := range []string{"", "/start", "/recover", "/11111111-1111-4111-8111-111111111111/validate", "/11111111-1111-4111-8111-111111111111/activate", "/11111111-1111-4111-8111-111111111111/abandon"} {
			method := http.MethodPost
			if suffix == "" {
				method = http.MethodGet
			}
			req, e := http.NewRequestWithContext(t.Context(), method, server.URL+"/api/v1/mdm/ade/onboarding"+suffix, nil)
			if e != nil {
				t.Fatal(e)
			}
			resp, e := client.Do(req)
			if e != nil {
				t.Fatal(e)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("production MDM enabled=%v exposed %s: %d", enabled, suffix, resp.StatusCode)
			}
		}
		resp, err := client.Get(server.URL + "/api/v1/openapi.json")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		server.Close()
		if err != nil || resp.StatusCode != 200 || bytes.Contains(raw, []byte("/api/v1/mdm/ade/onboarding")) {
			t.Fatal("production OpenAPI advertises uncommissioned onboarding")
		}
	}
}

type adeLocalTransport func(*http.Request) (*http.Response, error)

func (f adeLocalTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Construct only the frozen RSA/AES DER profile from a public certificate.
// This is synthetic local runtime proof, not an Apple-file compatibility witness.
func adeHTTPUpload(t *testing.T, certificate string, token []byte) []byte {
	t.Helper()
	block, rest := pem.Decode([]byte(certificate))
	if block == nil || len(rest) != 0 || block.Type != "CERTIFICATE" {
		t.Fatal("certificate export shape")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 16)
	if _, err = rand.Read(key); err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	iv := bytes.Repeat([]byte{7}, aes.BlockSize)
	padding := aes.BlockSize - len(token)%aes.BlockSize
	plain := append(append([]byte(nil), token...), bytes.Repeat([]byte{byte(padding)}, padding)...)
	defer clear(plain)
	aesKey, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext := make([]byte, len(plain))
	cipher.NewCBCEncrypter(aesKey, iv).CryptBlocks(ciphertext, plain)
	public, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		t.Fatal("RSA public certificate required")
	}
	//nolint:staticcheck // SA1019: synthetic public-key fixture for the frozen ADE RSA-v1.5 profile, not production encryption.
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, public, key)
	if err != nil {
		t.Fatal(err)
	}
	ivDER, err := asn1.Marshal(iv)
	if err != nil {
		t.Fatal(err)
	}
	type recipient struct {
		Version      int
		IssuerSerial struct {
			Issuer asn1.RawValue
			Serial asn1.RawValue
		}
		Algorithm pkix.AlgorithmIdentifier
		Key       []byte
	}
	serial, err := asn1.Marshal(cert.SerialNumber)
	if err != nil {
		t.Fatal(err)
	}
	r := recipient{Algorithm: pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}, Parameters: asn1.RawValue{FullBytes: []byte{5, 0}}}, Key: encrypted}
	r.IssuerSerial.Issuer.FullBytes = cert.RawIssuer
	r.IssuerSerial.Serial.FullBytes = serial
	type content struct {
		Type       asn1.ObjectIdentifier
		Algorithm  pkix.AlgorithmIdentifier
		Ciphertext asn1.RawValue
	}
	envelope, err := asn1.Marshal(struct {
		Version    int
		Recipients []recipient `asn1:"set"`
		Content    content
	}{Recipients: []recipient{r}, Content: content{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}, Parameters: asn1.RawValue{FullBytes: ivDER}}, asn1.RawValue{Class: 2, Tag: 0, Bytes: ciphertext}}})
	if err != nil {
		t.Fatal(err)
	}
	upload, err := asn1.Marshal(struct {
		Type     asn1.ObjectIdentifier
		Envelope asn1.RawValue
	}{asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 3}, asn1.RawValue{Class: 2, Tag: 0, IsCompound: true, Bytes: envelope}})
	if err != nil {
		t.Fatal(err)
	}
	return upload
}

// Explicit test-only mount: no production RouterConfig field or main registration
// is added. Real TLS/cookies/CSRF -> Store -> service -> envelope/Postgres -> client.
func TestADEOnboardingRealHTTPServiceClientLifecycle(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"oidc", "agent"} {
		t.Run(mode, func(t *testing.T) { adeMountedLifecycle(t, mode) })
	}
}

func adeMountedLifecycle(t *testing.T, mode string) {
	files := fstest.MapFS{}
	fragments, err := filepath.Glob("../../db/schema/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range fragments {
		raw, e := os.ReadFile(name) // #nosec G304 -- fixed canonical schema fixture glob.
		if e != nil {
			t.Fatal(e)
		}
		files[filepath.Base(name)] = &fstest.MapFile{Data: raw}
	}
	schema, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, schema)
	var instance string
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance); err != nil {
		t.Fatal(err)
	}
	wrapping := sha256.Sum256([]byte("synthetic HTTP ADE wrapping key"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(h.ApplicationPool()), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Prepare(t.Context()); err != nil {
		t.Fatal(err)
	}
	user := uuid.NewString()
	if _, err = h.ApplicationPool().Exec(t.Context(), `WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, user); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	identity := testdb.EnsureIdentity(ctx, t, h.ApplicationPool(), user)
	var minted auth.OIDCGeneralSessionV1
	if err = store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var e error
		minted, e = auth.MintOIDCGeneralSessionV1(ctx, tx, uuid.MustParse(user), identity, rand.Reader)
		return e
	}); err != nil {
		t.Fatal(err)
	}
	sid, sessionToken, csrfToken := minted.Session.ID, minted.Credentials.SessionToken, minted.Credentials.CSRFToken
	confirm := func() {
		t.Helper()
		if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			generation, now, e := auth.LockLiveIdentityProviderSessionTx(ctx, tx, uuid.MustParse(user), uuid.MustParse(sid), identity)
			if e != nil {
				return e
			}
			return auth.RecordIdentityProviderStepUpTx(ctx, tx, uuid.MustParse(user), uuid.MustParse(sid), identity, generation, now)
		}); err != nil {
			t.Fatal(err)
		}
	}
	confirm()
	tokens, err := apitoken.NewServiceWithRateLimit(h.ApplicationPool(), apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	tokens.EnableReadScopes()
	var agent apitoken.Minted
	var bearer string
	exchanges := 0
	accountJSON := `{"server_uuid":"opaque-server","server_name":"synthetic server","admin_id":"synthetic account"}`
	revokeAt := 0
	guards := 0
	expectedOAuth := map[string]string{"consumer_key": "synthetic-consumer-marker", "consumer_secret": "synthetic-secret-marker", "access_token": "synthetic-access-marker", "access_secret": "synthetic-access-secret-marker"}
	verifier := ade.NewOnboardingAccountVerifier(ade.ClientConfig{UserAgent: "BrewMDM local HTTP qualification", Transport: adeLocalTransport(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme != "https" || r.URL.Host != "mdmenrollment.apple.com" || r.Method != http.MethodGet || r.URL.RawQuery != "" {
			return nil, io.ErrUnexpectedEOF
		}
		exchanges++
		body := accountJSON
		if r.URL.Path == "/session" {
			// Verify all four candidate OAuth parts independently at the actual
			// transport. A cached active token cannot satisfy a renewal's signature.
			if !adeHTTPValidOAuth(r.Header.Get("Authorization"), expectedOAuth) {
				return nil, io.ErrUnexpectedEOF
			}
			body = `{"auth_session_token":"CONSTRUCTED-HTTP-SESSION"}`
		} else if r.URL.Path != "/account" || r.Header.Get("X-ADM-Auth-Session") != "CONSTRUCTED-HTTP-SESSION" {
			return nil, io.ErrUnexpectedEOF
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}, func(c ade.ClientConfig, guard func(context.Context) error) ade.ClientConfig {
		c.BeforeExchange = func(ctx context.Context) error {
			guards++
			if revokeAt == guards {
				if mode == "agent" {
					_, e := h.ApplicationPool().Exec(ctx, `UPDATE api_tokens SET revoked_at=clock_timestamp(), revoked_by_user_id=created_by_user_id WHERE id=$1`, agent.Token.ID)
					if e != nil {
						return e
					}
				} else if _, e := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, sid); e != nil {
					return e
				}
			}
			return guard(ctx)
		}
		return c
	})
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(h.ApplicationPool(), factory, instance)
	if err != nil {
		t.Fatal(err)
	}
	service, err := ade.NewOnboardingService(ade.OnboardingConfig{Enabled: true, Pool: h.ApplicationPool(), Preparation: preparation, VerifyCandidateAccount: verifier})
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(nil)
	defer server.Close()
	server.Config.Handler, err = NewRouter(RouterConfig{
		ReleaseVersion: "ade-test", Ready: manifestReady{}, OIDCSessionAuthority: true,
		APITokens:     &APITokenRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: tokens, ExpectedOrigin: "https://" + server.Listener.Addr().String()},
		ADEOnboarding: &MDMADEOnboardingRoutesConfig{Enabled: true, Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: "https://" + server.Listener.Addr().String()},
	})
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	client := server.Client()
	client.Timeout = 10 * time.Second
	call := func(method, suffix, body, idem string, csrf bool) (int, []byte) {
		t.Helper()
		req, e := http.NewRequestWithContext(t.Context(), method, server.URL+"/api/v1/mdm/ade/onboarding"+suffix, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		req.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: base64.RawURLEncoding.EncodeToString(csrfToken), Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		if csrf {
			req.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(csrfToken))
		}
		if method == http.MethodPost {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", server.URL)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			if idem != "" {
				req.Header.Set("Idempotency-Key", idem)
			}
		}
		if bearer != "" {
			for _, name := range []string{"Cookie", "X-CSRF-Token", "Origin", "Sec-Fetch-Site", "Sec-Fetch-Mode"} {
				req.Header.Del(name)
			}
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, e := client.Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		if resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("onboarding response cacheable")
		}
		if bearer != "" && bytes.Contains(raw, []byte(bearer)) {
			t.Fatal("credential escaped response")
		}
		for _, marker := range []string{"synthetic-consumer-marker", "synthetic-secret-marker", "synthetic-access-marker", "synthetic-access-secret-marker", "CONSTRUCTED-HTTP-SESSION", "PRIVATE KEY"} {
			if bytes.Contains(raw, []byte(marker)) {
				t.Fatal("private material escaped response")
			}
		}
		return resp.StatusCode, raw
	}
	resp, err := client.Get(server.URL + "/api/v1/openapi.json")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Operations map[string]string                     `json:"x-agent-credential-operations"`
	}
	err = json.NewDecoder(resp.Body).Decode(&document)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 {
		t.Fatal("production OpenAPI unavailable")
	}
	for _, suffix := range []string{"", "/start", "/recover", "/{id}/validate", "/{id}/activate", "/{id}/abandon"} {
		method := "post"
		if suffix == "" {
			method = "get"
		}
		path := "/api/v1/mdm/ade/onboarding" + suffix
		if document.Paths[path][method] == nil {
			t.Fatalf("production OpenAPI missing %s %s", method, suffix)
		}
		if document.Operations[strings.ToUpper(method)+" "+path] != string(authz.ManageADECredential) {
			t.Fatalf("production OpenAPI missing agent authority for %s", path)
		}
	}
	if code, _ := call("GET", "", "", "", false); code != 401 {
		t.Fatal("GET without CSRF admitted")
	}
	for _, role := range []string{"operator", "auditor"} {
		if _, err = h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, user, role); err != nil {
			t.Fatal(err)
		}
		if code, _ := call("POST", "/start", `{"mode":"initial"}`, uuid.NewString(), true); code != 403 {
			t.Fatalf("%s custody privilege admitted: %d", role, code)
		}
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='admin' WHERE user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("GET", "", "", "", true); code != 200 {
		t.Fatalf("Admin ADE status=%d, want 200", code)
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, sid); err != nil {
		t.Fatal(err)
	}
	if code, body := call("GET", "", "", "", true); code != 403 || !bytes.Contains(body, []byte(`"step-up-required"`)) {
		t.Fatalf("aged proof did not request in-place step-up: status=%d", code)
	}
	confirm()
	if mode == "agent" {
		agent, err = tokens.Mint(ctx, minted.Session, apitoken.MintInput{Name: "ade-onboarding-fixture", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if err != nil {
			t.Fatal(err)
		}
		narrow, mintErr := tokens.Mint(ctx, minted.Session, apitoken.MintInput{Name: "ade-read-fixture", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
		if mintErr != nil {
			t.Fatal(mintErr)
		}
		bearer = narrow.Secret
		if code, _ := call("GET", "", "", "", false); code != http.StatusForbidden {
			t.Fatalf("narrow agent read ADE custody: status=%d", code)
		}
		bearer = agent.Secret
		if code, _ := call("GET", "", "", "", false); code != 200 {
			t.Fatalf("ADE Owner agent status=%d, want 200", code)
		}
	}
	code, body := call("POST", "/start", `{"mode":"initial"}`, uuid.NewString(), true)
	var start ade.OnboardingStartResult
	if code != 200 || json.Unmarshal(body, &start) != nil || start.SessionID == "" {
		t.Fatalf("real start failed: status=%d", code)
	}
	code, body = call("POST", "/recover", `{}`, "", true)
	var recovered ade.OnboardingStartResult
	if code != 200 || json.Unmarshal(body, &recovered) != nil || recovered != start {
		t.Fatal("HTTP Recover changed certificate/session")
	}
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second).Add(123456789 * time.Nanosecond)
	initialToken := map[string]string{}
	for k, v := range expectedOAuth {
		initialToken[k] = v
	}
	initialToken["access_token_expiry"] = expiry.Format(time.RFC3339Nano)
	token, err := json.Marshal(initialToken)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(token)
	upload := adeHTTPUpload(t, start.CertificatePEM, token)
	defer clear(upload)
	input, err := json.Marshal(map[string]string{"p7m": base64.StdEncoding.EncodeToString(upload)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(input)
	validationKey := uuid.NewString()
	if mode == "oidc" {
		if code, _ := call("GET", "", "", "", true); code != 200 {
			t.Fatal("fresh status refused")
		}
		if _, err = h.MigrationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day' WHERE id=$1`, sid); err != nil {
			t.Fatal(err)
		}
		if code, body = call("POST", "/"+start.SessionID+"/validate", string(input), validationKey, true); code != 403 || !bytes.Contains(body, []byte(`"step-up-required"`)) || exchanges != 0 {
			t.Fatalf("Check token after status: got %d, want 403 step-up-required", code)
		}
		var debits int
		if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_attempts WHERE attempt_kind='validate'`).Scan(&debits); err != nil || debits != 0 {
			t.Fatal("stale proof consumed validation admission")
		}
		confirm()
	}
	// Invalid authoritative admin_id must not fall back to a valid facilitator.
	accountJSON = `{"server_uuid":"opaque-server","server_name":"synthetic server","admin_id":false,"facilitator_id":"valid fallback"}`
	if code, body = call("POST", "/"+start.SessionID+"/validate", string(input), uuid.NewString(), true); code != http.StatusBadRequest || string(body) != adeValidateRefusalBody {
		t.Fatal("invalid admin fell back")
	}
	var refused int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events e LEFT JOIN api_agent_domain_events l ON l.event_id=e.id LEFT JOIN api_token_audit_events u ON u.id=l.use_event_id WHERE e.event_type='mdm.ade.onboarding.refused' AND e.actor_user_id=$1 AND e.data=jsonb_build_object('sessionId',$2::text,'recordId',e.subject_id::text,'reason','upload-invalid') AND (($3::boolean AND u.actor_token_id::text=$4 AND u.request_operation='POST /api/v1/mdm/ade/onboarding/{id}/validate') OR (NOT $3 AND l.event_id IS NULL))`, user, start.SessionID, mode == "agent", agent.Token.ID).Scan(&refused); err != nil || refused != 1 {
		t.Fatalf("expected one attributed, uniform validation refusal: count=%d err=%v", refused, err)
	}
	accountJSON = `{"server_uuid":"opaque-server","server_name":"synthetic server","facilitator_id":"synthetic account"}`
	code, body = call("POST", "/"+start.SessionID+"/validate", string(input), validationKey, true)
	var preview ade.OnboardingPreview
	if code != 200 || json.Unmarshal(body, &preview) != nil || preview.ServerUUID != "opaque-server" || !preview.ExpiresAt.Equal(expiry) {
		t.Fatalf("real candidate validation failed: %d", code)
	}
	before := exchanges
	code, body = call("POST", "/"+start.SessionID+"/validate", string(input), validationKey, true)
	var replay ade.OnboardingPreview
	if code != 200 || json.Unmarshal(body, &replay) != nil || replay != preview || exchanges != before {
		t.Fatal("validation replay changed deadline/provider work")
	}
	request, _ := json.Marshal(ade.OnboardingActivateRequest{CandidateID: preview.CandidateID, ExpectedServerUUID: preview.ServerUUID})
	activationKey := uuid.NewString()
	if code, body = call("POST", "/"+start.SessionID+"/activate", string(request), activationKey, true); code != 204 || len(body) != 0 {
		t.Fatalf("real activation failed: %d", code)
	}
	before = exchanges
	if code, _ = call("POST", "/"+start.SessionID+"/activate", string(request), activationKey, true); code != 204 || exchanges != before {
		t.Fatal("HTTP completion replay dispatched")
	}
	code, body = call("GET", "", "", "", true)
	var status ade.OnboardingStatus
	if code != 200 || json.Unmarshal(body, &status) != nil || status.State != "configured" || status.ExpiresAt == nil || !status.ExpiresAt.Equal(expiry) {
		t.Fatal("authenticated HTTP status missing installed exact facts")
	}
	var completed int
	if err = h.MigrationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events WHERE event_type='mdm.ade.onboarding.completed' AND actor_user_id=$1 AND data->>'sessionId'=$2 AND data->>'reason'='accepted' AND data - 'sessionId' - 'recordId' - 'reason' = '{}'::jsonb`, user, start.SessionID).Scan(&completed); err != nil || completed != 1 {
		t.Fatal("activation did not record exactly one attributed, closed audit entry")
	}
	code, body = call("POST", "/start", `{"mode":"renew"}`, uuid.NewString(), true)
	var stopped ade.OnboardingStartResult
	if code != 200 || json.Unmarshal(body, &stopped) != nil || stopped.BaseVersion == nil {
		t.Fatal("could not start cancellable renewal")
	}
	stopPath := "/" + stopped.SessionID + "/abandon"
	if code, _ = call("POST", stopPath, `{"expectedBaseVersion":null,"acknowledgePortalMayHaveChanged":false}`, uuid.NewString(), true); code != 400 {
		t.Fatal("abandoned without acknowledgement")
	}
	stop, err := json.Marshal(ade.OnboardingAbandonRequest{ExpectedBaseVersion: stopped.BaseVersion, AcknowledgePortalMayHaveChanged: true})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ = call("POST", stopPath, string(stop), uuid.NewString(), true); code != 204 {
		t.Fatalf("acknowledged abandon status=%d", code)
	}
	if mode == "agent" {
		var linked int
		if err = h.MigrationPool().QueryRow(ctx, `SELECT count(DISTINCT e.event_type) FROM audit_events e JOIN api_agent_domain_events l ON l.event_id=e.id JOIN api_token_audit_events u ON u.id=l.use_event_id WHERE e.event_type IN ('mdm.ade.onboarding.started','mdm.ade.onboarding.candidate-validated','mdm.ade.onboarding.completed','mdm.ade.onboarding.abandoned') AND e.actor_user_id=$1 AND u.actor_token_id=$2 AND u.actor_user_id=e.actor_user_id`, user, agent.Token.ID).Scan(&linked); err != nil || linked != 4 {
			t.Fatal("missing agent use links on ADE actions")
		}
	}
	// Actual route revocation after session but before account prevents dispatch/staging.
	code, body = call("POST", "/start", `{"mode":"renew"}`, uuid.NewString(), true)
	if code != 200 || json.Unmarshal(body, &start) != nil {
		t.Fatal("renew HTTP start")
	}
	// Different OAuth key/token/secrets while the old active version exists:
	// actual validation and activation must use the candidate, not active cache.
	for k, v := range expectedOAuth {
		expectedOAuth[k] = v + "-renewal"
	}
	renewalToken := map[string]string{}
	for k, v := range expectedOAuth {
		renewalToken[k] = v
	}
	renewalToken["access_token_expiry"] = expiry.Add(time.Hour).Format(time.RFC3339Nano)
	renewalRaw, err := json.Marshal(renewalToken)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(renewalRaw)
	renewalUpload := adeHTTPUpload(t, start.CertificatePEM, renewalRaw)
	defer clear(renewalUpload)
	renewalInput, err := json.Marshal(map[string]string{"p7m": base64.StdEncoding.EncodeToString(renewalUpload)})
	if err != nil {
		t.Fatal(err)
	}
	defer clear(renewalInput)
	code, body = call("POST", "/"+start.SessionID+"/validate", string(renewalInput), uuid.NewString(), true)
	var next ade.OnboardingPreview
	if code != 200 || json.Unmarshal(body, &next) != nil {
		t.Fatal("renewal did not verify exact candidate OAuth bytes")
	}
	renewalRequest, err := json.Marshal(ade.OnboardingActivateRequest{CandidateID: next.CandidateID, ExpectedServerUUID: next.ServerUUID})
	if err != nil {
		t.Fatal(err)
	}
	if code, _ = call("POST", "/"+start.SessionID+"/activate", string(renewalRequest), uuid.NewString(), true); code != 204 {
		t.Fatal("activation used stale active OAuth bytes")
	}
	code, body = call("POST", "/start", `{"mode":"renew"}`, uuid.NewString(), true)
	if code != 200 || json.Unmarshal(body, &start) != nil {
		t.Fatal("second renew HTTP start")
	}
	revokeAt = guards + 2
	before = exchanges
	if code, body = call("POST", "/"+start.SessionID+"/validate", string(renewalInput), uuid.NewString(), true); code != http.StatusBadRequest || string(body) != adeValidateRefusalBody || exchanges != before+1 {
		t.Fatal("HTTP revocation did not stop next actual exchange")
	}
	var candidates int
	if err = h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_ade_onboarding_candidates`).Scan(&candidates); err != nil || candidates != 2 {
		t.Fatal("revoked validate staged custody")
	}
}

func adeHTTPValidOAuth(header string, expected map[string]string) bool {
	if !strings.HasPrefix(header, "OAuth ") {
		return false
	}
	fields := map[string]string{}
	for _, pair := range strings.Split(strings.TrimPrefix(header, "OAuth "), ", ") {
		key, value, ok := strings.Cut(pair, "=")
		if !ok || len(value) < 2 || value[0] != '"' || value[len(value)-1] != '"' {
			return false
		}
		decoded, err := url.QueryUnescape(value[1 : len(value)-1])
		if err != nil {
			return false
		}
		if _, exists := fields[key]; exists {
			return false
		}
		fields[key] = decoded
	}
	if len(fields) != 7 || fields["oauth_consumer_key"] != expected["consumer_key"] || fields["oauth_token"] != expected["access_token"] || fields["oauth_signature_method"] != "HMAC-SHA1" || fields["oauth_version"] != "1.0" {
		return false
	}
	percent := func(s string) string { return strings.ReplaceAll(url.QueryEscape(s), "+", "%20") }
	keys := []string{"oauth_consumer_key", "oauth_nonce", "oauth_signature_method", "oauth_timestamp", "oauth_token", "oauth_version"}
	sort.Strings(keys)
	pairs := make([]string, 0, len(keys))
	for _, k := range keys {
		pairs = append(pairs, percent(k)+"="+percent(fields[k]))
	}
	base := "GET&" + percent("https://mdmenrollment.apple.com/session") + "&" + percent(strings.Join(pairs, "&"))
	mac := hmac.New(sha1.New, []byte(percent(expected["consumer_secret"])+"&"+percent(expected["access_secret"])))
	_, _ = mac.Write([]byte(base))
	actual, err := base64.StdEncoding.DecodeString(fields["oauth_signature"])
	return err == nil && hmac.Equal(actual, mac.Sum(nil))
}

type adeWireSessions struct{ session auth.Session }

func (s adeWireSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return s.session, nil
}

func TestADEOnboardingValidateWireRefusalEnvelope(t *testing.T) {
	const (
		origin = "https://instance.example"
		path   = "/api/v1/mdm/ade/onboarding/11111111-1111-4111-8111-111111111111/validate"
		body   = `{"p7m":"Zml4dHVyZQ=="}` // base64 of plain text; no CMS or ciphertext
	)
	service := &adeWireService{}
	router := chi.NewRouter()
	sessions := adeWireSessions{auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}}
	if err := MountMDMADEOnboardingRoutes(router, MDMADEOnboardingRoutesConfig{Enabled: true, Sessions: sessions, Service: service, ExpectedOrigin: origin}); err != nil {
		t.Fatal(err)
	}
	limits, err := ade.OnboardingLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	sessionToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrfToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	call := func(path, body string, csrf bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(body))
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: sessionToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfToken, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		if csrf {
			request.Header.Set("X-CSRF-Token", csrfToken)
		}
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", "constructed-operation-key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}

	wantHeaders := http.Header{"Cache-Control": {"no-store"}, "Content-Type": {"application/json"}}
	for _, refusal := range []struct {
		name string
		err  error
	}{
		{"upload", ade.ErrOnboardingUploadInvalid},
		{"stale", ade.ErrOnboardingStale},
		{"admission", ade.ErrOnboardingRateLimited},
		{"custody", ade.ErrCustodyUnavailable},
		{"verifier", ade.ErrOnboardingProviderUnavailable},
		{"service-authority", ade.ErrOnboardingForbidden},
		{"unclassified", errors.New("synthetic unexpected refusal")},
	} {
		t.Run(refusal.name, func(t *testing.T) {
			service.err = refusal.err
			before := service.calls
			response := call(path, body, true)
			if service.calls != before+1 {
				t.Fatal("valid framing and session did not reach Validate")
			}
			if response.Code != http.StatusBadRequest || response.Body.String() != adeValidateRefusalBody || !reflect.DeepEqual(response.Header(), wantHeaders) {
				t.Fatalf("refusal envelope: status=%d headers=%v body=%q", response.Code, response.Header(), response.Body.String())
			}
		})
	}

	t.Run("authentication", func(t *testing.T) {
		before := service.calls
		response := call(path, body, false)
		if response.Code != http.StatusUnauthorized || response.Header().Get("Cache-Control") != "no-store" || service.calls != before {
			t.Fatalf("missing CSRF: status=%d Validate calls=%d", response.Code, service.calls-before)
		}
	})
	for _, framing := range []struct{ name, path, body string }{
		{"duplicate-field", path, `{"p7m":"","p7m":""}`},
		{"body-bound", path, body + strings.Repeat(" ", limits.BodyBytes)},
		{"invalid-id", "/api/v1/mdm/ade/onboarding/not-a-uuid/validate", body},
	} {
		t.Run(framing.name, func(t *testing.T) {
			before := service.calls
			response := call(framing.path, framing.body, true)
			if response.Code != http.StatusBadRequest || response.Body.String() != "{\"error\":\"invalid-request\"}\n" || !reflect.DeepEqual(response.Header(), wantHeaders) || service.calls != before {
				t.Fatalf("framing: status=%d body=%q Validate calls=%d", response.Code, response.Body.String(), service.calls-before)
			}
		})
	}

	t.Run("success", func(t *testing.T) {
		service.err = nil
		before := service.calls
		response := call(path, body, true)
		if response.Code != http.StatusOK || service.calls != before+1 {
			t.Fatalf("success: status=%d Validate calls=%d", response.Code, service.calls-before)
		}
	})
}

// BMC-0340: activation's token write locks the ADE enrolment rows NOWAIT and
// refuses with ade.ErrStaleImport when another transaction holds one. That
// refusal is the same retryable stale outcome as a changed base: 409 stale,
// never 503 custody-unavailable.
func TestADEOnboardingActivateRouteMapsStaleImportToStale(t *testing.T) {
	const origin = "https://instance.example"
	for _, cause := range []error{ade.ErrStaleImport, fmt.Errorf("token write: %w", ade.ErrStaleImport), ade.ErrOnboardingStale} {
		service := &adeWireService{err: cause}
		router := chi.NewRouter()
		sessions := adeWireSessions{auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: auth.GeneralSession}}
		if err := MountMDMADEOnboardingRoutes(router, MDMADEOnboardingRoutesConfig{Enabled: true, Sessions: sessions, Service: service, ExpectedOrigin: origin}); err != nil {
			t.Fatal(err)
		}
		body, err := json.Marshal(ade.OnboardingActivateRequest{CandidateID: uuid.NewString(), ExpectedServerUUID: "opaque-server"})
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest("POST", origin+"/api/v1/mdm/ade/onboarding/"+uuid.NewString()+"/activate", bytes.NewReader(body))
		sessionToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
		csrfToken := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: sessionToken, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfToken, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
		request.Header.Set("X-CSRF-Token", csrfToken)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", origin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", uuid.NewString())
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if service.calls != 1 {
			t.Fatalf("activation not dispatched for %v: calls=%d status=%d", cause, service.calls, response.Code)
		}
		if response.Code != 409 || strings.TrimSpace(response.Body.String()) != `{"error":"stale"}` || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%v: status=%d body=%s, want 409 stale", cause, response.Code, response.Body.String())
		}
	}
}
