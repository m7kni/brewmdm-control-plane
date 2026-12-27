//go:build brewmdm_ade_fixture

package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/accountdriven"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/oidc"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"go.opentelemetry.io/otel/trace"
)

const (
	accountDrivenOrigin    = "https://devices.example.test"
	accountDrivenDiscovery = "/.well-known/com.apple.remotemanagement"
	accountDrivenEnroll    = "/mdm/v1/account-driven/enrol"
	accountDrivenCallback  = "/mdm/v1/account-driven/employee/callback"
	accountDrivenAccount   = "fixture-person@directory.example"
	accountDrivenUnknown   = "fixture-unknown@directory.example"
	accountDrivenState     = "synthetic-oidc-state"
	accountDrivenCode      = "synthetic-oidc-code"
)

type accountDrivenFixtureProvider struct {
	pool      *pgxpool.Pool
	identity  oidc.EnrolmentIdentity
	stateByID map[uuid.UUID]string
}

func (*accountDrivenFixtureProvider) Ready(context.Context) bool { return true }

func (p *accountDrivenFixtureProvider) Begin(_ context.Context, id uuid.UUID, _ string) (oidc.AuthorizationRequest, error) {
	browser := make([]byte, 32)
	if _, err := rand.Read(browser); err != nil {
		return oidc.AuthorizationRequest{}, err
	}
	correlation := base64.RawURLEncoding.EncodeToString(browser)
	p.stateByID[id] = correlation
	return oidc.AuthorizationRequest{URL: "https://issuer.example.test/authorize?state=" + accountDrivenState, BrowserCorrelation: correlation}, nil
}

func (p *accountDrivenFixtureProvider) Complete(ctx context.Context, id uuid.UUID, state, code, correlation string, settle func(pgx.Tx, oidc.EnrolmentIdentity) error) error {
	if code != accountDrivenCode {
		return errors.New("fixture provider rejected authorization code")
	}
	if err := p.Cancel(ctx, id, state, correlation); err != nil {
		return err
	}
	return store.WithTx(ctx, p.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return settle(tx, p.identity)
	})
}

func (p *accountDrivenFixtureProvider) Cancel(_ context.Context, id uuid.UUID, state, correlation string) error {
	if state != accountDrivenState || correlation == "" || p.stateByID[id] != correlation {
		return errors.New("fixture provider rejected browser state")
	}
	delete(p.stateByID, id)
	return nil
}

func (p *accountDrivenFixtureProvider) Recheck(_ context.Context, _ pgx.Tx, identityID, userID uuid.UUID) error {
	if identityID != p.identity.IdentityID || userID != p.identity.UserID {
		return errors.New("fixture provider rejected identity")
	}
	return nil
}

type accountDrivenSigningIdentity struct {
	cert *x509.Certificate
	key  *rsa.PrivateKey
}

func newAccountDrivenSigningIdentity(t *testing.T, serial int64, parent accountDrivenSigningIdentity, ca bool) accountDrivenSigningIdentity {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "Account-driven fixture", ExtraNames: []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: "com.apple.mgmt.fixture"}}},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if ca {
		template.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent.cert == nil {
		parent = accountDrivenSigningIdentity{template, key}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent.cert, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return accountDrivenSigningIdentity{cert, key}
}

func (s accountDrivenSigningIdentity) Sign(_ context.Context, payload []byte) ([]byte, error) {
	signed, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := signed.AddSigner(s.cert, s.key, pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return signed.Finish()
}

func (s accountDrivenSigningIdentity) machineInfo(t *testing.T, product, build string) []byte {
	t.Helper()
	body, err := plist.Marshal(map[string]string{"LANGUAGE": "en-US", "PRODUCT": product, "VERSION": build})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := s.Sign(t.Context(), body)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

type accountDrivenObserver struct {
	mu    sync.Mutex
	paths []string
}

func (o *accountDrivenObserver) RequestStarted(ctx context.Context, _ obs.Method, path, _ string) (context.Context, trace.Span) {
	o.mu.Lock()
	o.paths = append(o.paths, path)
	o.mu.Unlock()
	return ctx, trace.SpanFromContext(ctx)
}

func (*accountDrivenObserver) RequestCompleted(context.Context, obs.RequestEvent) {}

type accountDrivenFixture struct {
	pool       *pgxpool.Pool
	router     http.Handler
	profileCA  *x509.Certificate
	machine    accountDrivenSigningIdentity
	user, scim uuid.UUID
	logs       *bytes.Buffer
	observer   *accountDrivenObserver
}

func newMountedAccountDrivenFixture(t *testing.T, offer accountdriven.Offer) *accountDrivenFixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	pool := testdb.StartWithSchema(t, source).ApplicationPool()
	user, identity, scim := seedAccountDrivenIdentity(t, pool)
	provider := &accountDrivenFixtureProvider{pool: pool, identity: oidc.EnrolmentIdentity{UserID: user, IdentityID: identity}, stateByID: make(map[uuid.UUID]string)}
	machineCA := newAccountDrivenSigningIdentity(t, 1, accountDrivenSigningIdentity{}, true)
	machine := newAccountDrivenSigningIdentity(t, 2, machineCA, false)
	verifier, err := machineinfo.NewFixtureVerifier(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: machineCA.cert.Raw}))
	if err != nil {
		t.Fatal(err)
	}
	profileSigner := newAccountDrivenSigningIdentity(t, 3, accountDrivenSigningIdentity{}, true)
	endpoint := func(path string) *url.URL {
		return &url.URL{Scheme: "https", Host: "devices.example.test", Path: path}
	}
	account, err := accountdriven.NewHandler(accountdriven.Config{
		Pool: pool, Origin: accountDrivenOrigin, Provider: provider, Verifier: verifier,
		Offer: func(context.Context) (accountdriven.Offer, error) {
			return offer, nil
		},
		Issuer: enrol.AccountDrivenIssuer{
			Profile: enrol.Config{Identifier: enrol.ProfileIdentifier, CheckInURL: endpoint("/mdm/v1/checkin"), ServerURL: endpoint("/mdm/v1/connect"), SCEPURL: endpoint("/mdm/v1/scep"),
				PushCertificate: profileSigner.cert, SigningChain: []*x509.Certificate{profileSigner.cert}},
			Signer: profileSigner, Organization: func(context.Context) string { return "Fixture Organisation" },
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, nil))
	observer := new(accountDrivenObserver)
	observation := DeviceHostGateObservability{Logger: logger, Observe: observer}
	unrelated := http.NotFoundHandler()
	router, err := NewRouter(RouterConfig{ReleaseVersion: "test", Ready: mdmRouterReadiness{}, Logger: logger, Observe: observer,
		MDM: &MDMRoutesConfig{AccountDriven: account, CheckIn: unrelated, Connect: unrelated, SCEP: unrelated},
	})
	if err != nil {
		t.Fatal(err)
	}
	router, err = ObserveHTTPRoutes(router, observation)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := ComposeDeviceHostGate(router, accountDrivenOrigin, "", observation)
	if err != nil {
		t.Fatal(err)
	}
	return &accountDrivenFixture{pool: pool, router: gate, profileCA: profileSigner.cert, machine: machine, user: user, scim: scim, logs: &logs, observer: observer}
}

func seedAccountDrivenIdentity(t *testing.T, pool *pgxpool.Pool) (uuid.UUID, uuid.UUID, uuid.UUID) {
	t.Helper()
	ctx := t.Context()
	user, connection, identity, scim := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	discovery, config := sha256.Sum256([]byte("fixture discovery")), sha256.Sum256([]byte("fixture configuration"))
	if _, err := pool.Exec(ctx, `INSERT INTO users (id,state,created_at) VALUES ($1,'active',clock_timestamp())`, user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_connections (singleton,id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,jit_enabled,config_revision,config_digest,trust_digest,state,created_at,updated_at)
		VALUES (true,$1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',$2,'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',false,1,$3,$3,'active',clock_timestamp(),clock_timestamp())`, connection, discovery[:], config[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO oidc_identities (id,connection_id,issuer,subject,user_id,state,created_at) VALUES ($1,$2,'https://issuer.example.test','fixture-subject',$3,'active',clock_timestamp())`, identity, connection, user); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scim_identities (id,external_id,user_name,user_id,oidc_identity_id,connection_id,oidc_issuer,oidc_subject,active,created_at,updated_at) VALUES ($1,'fixture-subject',$2,$3,$4,$5,'https://issuer.example.test','fixture-subject',true,clock_timestamp(),clock_timestamp())`, scim, strings.ToUpper(accountDrivenAccount), user, identity, connection); err != nil {
		t.Fatal(err)
	}
	return user, identity, scim
}

func (f *accountDrivenFixture) request(t *testing.T, method, path string, body []byte, bearer string, cookies []*http.Cookie, status int) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), method, accountDrivenOrigin+path, bytes.NewReader(body))
	if body != nil {
		r.Header.Set("Content-Type", "application/pkcs7-mime")
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	for _, cookie := range cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, r)
	if status != 0 && w.Code != status {
		t.Fatalf("account-driven %s returned %d, want %d", method, w.Code, status)
	}
	return w
}

func (f *accountDrivenFixture) count(t *testing.T, query string, args ...any) int {
	t.Helper()
	var count int
	if err := f.pool.QueryRow(t.Context(), query, args...).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (f *accountDrivenFixture) start(t *testing.T, machine []byte, account string) ([]*http.Cookie, string) {
	t.Helper()
	challenge := f.request(t, http.MethodPost, accountDrivenEnroll, machine, "", nil, http.StatusUnauthorized)
	authenticate, ok := strings.CutPrefix(challenge.Header().Get("WWW-Authenticate"), `Bearer method="apple-as-web", url="`)
	authenticate, quoted := strings.CutSuffix(authenticate, `"`)
	path, sameOrigin := strings.CutPrefix(authenticate, accountDrivenOrigin)
	if !ok || !quoted || !sameOrigin || !strings.HasPrefix(path, "/mdm/v1/account-driven/authenticate/") || challenge.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("initial request did not return the Apple challenge on the device origin")
	}
	start := f.request(t, http.MethodGet, path+"?"+url.Values{"user-identifier": {account}}.Encode(), nil, "", nil, http.StatusSeeOther)
	cookies := (&http.Response{Header: start.Header()}).Cookies()
	if len(cookies) == 0 || !strings.HasPrefix(start.Header().Get("Location"), "https://issuer.example.test/authorize?") {
		t.Fatal("start did not bind the browser and redirect to the identity provider")
	}
	for _, cookie := range cookies {
		if !cookie.Secure || !cookie.HttpOnly || cookie.Domain != "" {
			t.Fatal("browser cookie is missing its host-only or security attributes")
		}
	}
	return cookies, strings.TrimPrefix(path, "/mdm/v1/account-driven/authenticate/")
}

func (f *accountDrivenFixture) callback(t *testing.T, cookies []*http.Cookie, status int) string {
	t.Helper()
	w := f.request(t, http.MethodGet, accountDrivenCallback+"?"+url.Values{"state": {accountDrivenState}, "code": {accountDrivenCode}}.Encode(), nil, "", cookies, status)
	if status != http.StatusPermanentRedirect {
		if w.Header().Get("Location") != "" {
			t.Fatal("refused callback returned a redirect")
		}
		return ""
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil || location.Scheme != "apple-remotemanagement-user-login" || location.Host != "authentication-results" ||
		w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("callback did not return the Apple authentication result")
	}
	token := location.Query().Get("access-token")
	if token == "" || w.Body.Len() != 0 {
		t.Fatal("authentication result did not return a bearer in its Location only")
	}
	return token
}

func (f *accountDrivenFixture) assertProfile(t *testing.T, w *httptest.ResponseRecorder, mode string) {
	t.Helper()
	if w.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatal("successful enrolment did not return a configuration profile")
	}
	signed, err := pkcs7.Parse(w.Body.Bytes())
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: w.Body.Bytes(), Payload: signed.Content}, []*x509.Certificate{f.profileCA}, time.Now()) {
		t.Fatal("returned profile did not verify against the fixture profile CA")
	}
	var profile struct {
		PayloadContent []struct {
			PayloadType            string `plist:"PayloadType"`
			EnrollmentMode         string `plist:"EnrollmentMode"`
			AssignedManagedAppleID string `plist:"AssignedManagedAppleID"`
			AccessRights           int64  `plist:"AccessRights"`
			PayloadContent         struct {
				Challenge string `plist:"Challenge"`
			} `plist:"PayloadContent"`
		} `plist:"PayloadContent"`
	}
	if err := plist.Unmarshal(signed.Content, &profile); err != nil {
		t.Fatal("signed profile did not decode")
	}

	rightsKind, rights := "declared-mask", int64(8191)
	if mode == "BYOD" {
		rightsKind, rights = "fixed-user-enrollment", 0
		if bytes.Contains(signed.Content, []byte("<key>AccessRights</key>")) {
			t.Fatal("User Enrolment profile declared AccessRights")
		}
	}
	var challenge string
	var mdmFound bool
	for _, item := range profile.PayloadContent {
		switch item.PayloadType {
		case "com.apple.mdm":
			if item.EnrollmentMode != mode || item.AssignedManagedAppleID != accountDrivenAccount || item.AccessRights != rights {
				t.Fatal("profile selected the wrong mode, account or rights")
			}
			mdmFound = true
		case "com.apple.security.scep":
			challenge = item.PayloadContent.Challenge
		}
	}
	if !mdmFound || challenge == "" {
		t.Fatal("profile omitted MDM or the one-time SCEP challenge")
	}
	digest := sha256.Sum256([]byte(challenge))
	const committed = `SELECT count(*) FROM mdm_account_driven_issuances iss
		JOIN mdm_account_driven_ceremonies c ON c.id=iss.ceremony_id AND c.challenge_sha256=iss.challenge_sha256
		JOIN mdm_issued_profile_rights rights ON rights.challenge_sha256=iss.challenge_sha256 AND rights.rights_kind=iss.rights_kind AND rights.rights_mask=iss.rights_mask
		JOIN mdm_scep_challenges scep ON scep.digest=iss.challenge_sha256
		WHERE iss.challenge_sha256=$1 AND iss.mode=$2 AND iss.account=$3 AND iss.user_id=$4
		  AND iss.rights_kind=$5 AND iss.rights_mask=$6 AND c.state='redeemed' AND scep.expires_at>clock_timestamp()
		  AND EXISTS(SELECT 1 FROM audit_events a WHERE a.event_type='mdm.account-driven.authenticated' AND a.subject_id=c.id AND a.actor_user_id=iss.user_id)
		  AND EXISTS(SELECT 1 FROM audit_events a WHERE a.event_type='mdm.account-driven.profile-issued' AND a.subject_id=c.id AND a.actor_user_id=iss.user_id)`
	if f.count(t, committed, digest[:], mode, accountDrivenAccount, f.user, rightsKind, rights) != 1 {
		t.Fatal("profile, rights, one-time SCEP reservation and audit did not commit together")
	}
}

func TestMountedAccountDrivenEnrolment(t *testing.T) {
	t.Parallel()
	f := newMountedAccountDrivenFixture(t, accountdriven.Offer{Mac: accountdriven.ModeADDE, IPhone: accountdriven.ModeBYOD, IPad: accountdriven.ModeBYOD})
	untrusted := newAccountDrivenSigningIdentity(t, 4, accountDrivenSigningIdentity{}, false)
	f.request(t, http.MethodPost, accountDrivenEnroll, untrusted.machineInfo(t, "Mac15,3", "24A300"), "", nil, http.StatusBadRequest)
	if f.count(t, "SELECT count(*) FROM mdm_account_driven_ceremonies") != 0 {
		t.Fatal("untrusted machine request started an enrolment ceremony")
	}
	f.request(t, http.MethodGet, "/api/v1/openapi.json", nil, "", nil, http.StatusNotFound)
	f.request(t, http.MethodPost, accountDrivenDiscovery, nil, "", nil, http.StatusNotFound)
	console := httptest.NewRecorder()
	f.router.ServeHTTP(console, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://console.example.test"+accountDrivenDiscovery+"?model-family=Mac", nil))
	if console.Code != http.StatusNotFound {
		t.Fatal("account-driven discovery responded on the console origin")
	}

	secrets := f.enrolFamilies(t, "ADDE", "BYOD", true)
	t.Run("unmatched directory account", func(t *testing.T) {
		machine := f.machine.machineInfo(t, "iPhone17,2", "24A302")
		cookies, reference := f.start(t, machine, accountDrivenUnknown)
		secrets = append(secrets, reference)
		f.callback(t, cookies, http.StatusForbidden)
		if f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.account-driven.refused' AND data->>'stage'='callback' AND data->>'reason'='account-mismatch'`) != 1 {
			t.Fatal("unmatched account refusal was not audited")
		}
	})
	t.Run("expired grant", func(t *testing.T) {
		machine := f.machine.machineInfo(t, "iPad14,1", "24A303")
		_, reference := f.start(t, machine, accountDrivenAccount)
		token := f.expiredBearer(t, machine)
		secrets = append(secrets, reference, token)
		const refusals = `SELECT count(*) FROM audit_events WHERE event_type='mdm.account-driven.refused' AND data->>'stage'='issuance' AND data->>'reason'='expired'`
		before := f.count(t, refusals)
		f.assertInvalidBearer(t, machine, token)
		if f.count(t, refusals) != before+1 {
			t.Fatal("expired grant refusal was not audited")
		}
	})
	t.Run("directory admission revoked before issuance", func(t *testing.T) {
		machine := f.machine.machineInfo(t, "Mac15,3", "24A304")
		cookies, reference := f.start(t, machine, accountDrivenAccount)
		token := f.callback(t, cookies, http.StatusPermanentRedirect)
		secrets = append(secrets, reference, token)
		if _, err := f.pool.Exec(t.Context(), `UPDATE scim_identities SET active=false, deactivated_at=clock_timestamp() WHERE id=$1`, f.scim); err != nil {
			t.Fatal(err)
		}
		f.assertInvalidBearer(t, machine, token)
	})
	if f.count(t, "SELECT count(*) FROM mdm_account_driven_issuances") != 3 || f.count(t, "SELECT count(*) FROM mdm_scep_challenges") != 3 {
		t.Fatal("refused requests minted a profile or SCEP challenge")
	}
	if f.count(t, "SELECT count(*) FROM users u WHERE NOT EXISTS (SELECT FROM access_assignments a WHERE a.user_id=u.id)") != 1 || f.count(t, "SELECT count(*) FROM users") != 1 ||
		f.count(t, "SELECT count(*) FROM oidc_identities") != 1 || f.count(t, "SELECT count(*) FROM sessions") != 0 {
		t.Fatal("MDM browser authentication changed console identity or session state")
	}
	const redacted = "/mdm/v1/account-driven/authenticate/{reference}"
	routes := strings.Join(f.observer.paths, "\n")
	if !strings.Contains(f.logs.String(), redacted) || !strings.Contains(routes, redacted) {
		t.Fatal("account-driven starts were not attributed to the closed route template")
	}
	for _, secret := range append(secrets, accountDrivenAccount, accountDrivenUnknown, accountDrivenState, accountDrivenCode) {
		if strings.Contains(f.logs.String(), secret) || strings.Contains(f.logs.String(), url.QueryEscape(secret)) ||
			strings.Contains(routes, secret) ||
			f.count(t, "SELECT count(*) FROM audit_events WHERE strpos(data::text, $1) > 0", secret) != 0 {
			t.Fatal("account-driven request material escaped into logs, route telemetry or audit")
		}
	}
}

// Apple's signed request carries no nonce, so the same bytes can be sent again.
// That spends the sender's own allowance and nothing that another client needs.
func TestMountedAccountDrivenRepeatedRequestCostsOnlyItsSender(t *testing.T) {
	t.Parallel()
	f := newMountedAccountDrivenFixture(t, accountdriven.Offer{Mac: accountdriven.ModeADDE, IPhone: accountdriven.ModeBYOD, IPad: accountdriven.ModeBYOD})
	repeated := f.machine.machineInfo(t, "Mac15,3", "24A300")
	send := func(peer string, body []byte) int {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, accountDrivenOrigin+accountDrivenEnroll, bytes.NewReader(body))
		r.RemoteAddr = peer
		w := httptest.NewRecorder()
		f.router.ServeHTTP(w, r)
		return w.Code
	}
	const sender = "198.51.100.7:4000"
	for i := range 60 {
		if code := send(sender, repeated); code != http.StatusUnauthorized {
			t.Fatalf("request %d = %d, want a challenge", i+1, code)
		}
	}
	const rows = "SELECT (SELECT count(*) FROM mdm_account_driven_ceremonies)+(SELECT count(*) FROM audit_events)"
	before := f.count(t, rows)
	for range 20 {
		if code := send(sender, repeated); code != http.StatusTooManyRequests {
			t.Fatalf("request over the allowance = %d, want 429", code)
		}
	}
	if after := f.count(t, rows); after != before {
		t.Fatalf("refused requests wrote %d rows", after-before)
	}
	// Another client completes an enrolment meanwhile.
	machine := f.machine.machineInfo(t, "iPhone17,2", "24A302")
	cookies, _ := f.start(t, machine, accountDrivenAccount)
	token := f.callback(t, cookies, http.StatusPermanentRedirect)
	f.assertProfile(t, f.request(t, http.MethodPost, accountDrivenEnroll, machine, token, nil, http.StatusOK), "BYOD")
}

// The whole server has a much larger allowance, counted in the database.
func TestMountedAccountDrivenServerAllowance(t *testing.T) {
	t.Parallel()
	f := newMountedAccountDrivenFixture(t, accountdriven.Offer{Mac: accountdriven.ModeADDE, IPhone: accountdriven.ModeBYOD, IPad: accountdriven.ModeBYOD})
	machine := f.machine.machineInfo(t, "Mac15,3", "24A300")
	waiting := func(from, to int) {
		t.Helper()
		if _, err := f.pool.Exec(t.Context(), `INSERT INTO mdm_account_driven_ceremonies
			(state,mode,model_family,request_sha256,signer_sha256,anchor_sha256,start_sha256,expires_at)
			SELECT 'challenged','ADDE','Mac',sha256('request'),sha256('signer'),sha256('anchor'),sha256(n::text::bytea),clock_timestamp()+interval '9 minutes'
			FROM generate_series($1::int,$2::int) AS n`, from, to); err != nil {
			t.Fatal(err)
		}
	}
	waiting(1, 2999)
	f.request(t, http.MethodPost, accountDrivenEnroll, machine, "", nil, http.StatusUnauthorized)
	f.request(t, http.MethodPost, accountDrivenEnroll, machine, "", nil, http.StatusTooManyRequests)
}

func TestMountedAccountDrivenAlternateModes(t *testing.T) {
	t.Parallel()
	f := newMountedAccountDrivenFixture(t, accountdriven.Offer{Mac: accountdriven.ModeBYOD, IPhone: accountdriven.ModeADDE, IPad: accountdriven.ModeADDE})
	f.enrolFamilies(t, "BYOD", "ADDE", false)
	if f.count(t, "SELECT count(*) FROM mdm_account_driven_issuances") != 3 {
		t.Fatal("alternate modes did not produce three distinct profile issuances")
	}
}

func (f *accountDrivenFixture) enrolFamilies(t *testing.T, macMode, mobileMode string, checkRefusals bool) []string {
	t.Helper()
	var secrets []string
	for _, device := range []struct{ family, product, mode string }{
		{"Mac", "Mac15,3", macMode},
		{"iPhone", "iPhone17,2", mobileMode},
		{"iPad", "iPad14,1", mobileMode},
	} {
		t.Run(device.family, func(t *testing.T) {
			discover := f.request(t, http.MethodGet, accountDrivenDiscovery+"?"+url.Values{"model-family": {device.family}, "user-identifier": {accountDrivenAccount}}.Encode(), nil, "", nil, http.StatusOK)
			var doc struct {
				Servers []struct{ Version, BaseURL string }
			}
			if err := json.Unmarshal(discover.Body.Bytes(), &doc); err != nil || len(doc.Servers) != 1 ||
				doc.Servers[0].Version != "mdm-"+strings.ToLower(device.mode) || doc.Servers[0].BaseURL != accountDrivenOrigin+accountDrivenEnroll ||
				bytes.Contains(discover.Body.Bytes(), []byte(accountDrivenAccount)) {
				t.Fatal("discovery did not return the enrolled device family's mode and canonical BaseURL")
			}
			machine := f.machine.machineInfo(t, device.product, "24A300")
			cookies, reference := f.start(t, machine, accountDrivenAccount)
			if checkRefusals && device.family == "Mac" {
				f.callback(t, nil, http.StatusForbidden)
			}
			token := f.callback(t, cookies, http.StatusPermanentRedirect)
			secrets = append(secrets, reference, token)
			if checkRefusals {
				changed := f.machine.machineInfo(t, device.product, "24A301")
				f.assertInvalidBearer(t, changed, token)
			}
			if checkRefusals && device.family == "Mac" {
				f.redeemConcurrently(t, machine, token, device.mode)
			} else {
				f.assertProfile(t, f.request(t, http.MethodPost, accountDrivenEnroll, machine, token, nil, http.StatusOK), device.mode)
			}
			if checkRefusals {
				f.assertInvalidBearer(t, machine, token)
			}
		})
	}
	return secrets
}

func (f *accountDrivenFixture) redeemConcurrently(t *testing.T, machine []byte, token, mode string) {
	t.Helper()
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, 2)
	before := f.count(t, "SELECT count(*) FROM audit_events WHERE event_type='mdm.account-driven.profile-issued'")
	for range 2 {
		go func() {
			<-start
			responses <- f.request(t, http.MethodPost, accountDrivenEnroll, machine, token, nil, 0)
		}()
	}
	close(start)
	a, b := <-responses, <-responses
	if b.Code == http.StatusOK {
		a, b = b, a
	}
	if a.Code != http.StatusOK || b.Code != http.StatusUnauthorized || b.Body.Len() != 0 || b.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("concurrent redemption returned %d and %d, want one profile and one bare 401", a.Code, b.Code)
	}
	f.assertProfile(t, a, mode)
	if f.count(t, "SELECT count(*) FROM audit_events WHERE event_type='mdm.account-driven.profile-issued'") != before+1 {
		t.Fatal("concurrent redemption recorded more than one profile-issued audit")
	}
}

func (f *accountDrivenFixture) assertInvalidBearer(t *testing.T, body []byte, token string) {
	t.Helper()
	response := f.request(t, http.MethodPost, accountDrivenEnroll, body, token, nil, http.StatusUnauthorized)
	if response.Header().Get("WWW-Authenticate") != "" || response.Header().Get("Location") != "" || response.Body.Len() != 0 {
		t.Fatal("refused bearer yielded a new challenge, redirect or response body")
	}
}

func (f *accountDrivenFixture) expiredBearer(t *testing.T, machine []byte) string {
	t.Helper()
	// Mint a short-lived fixture grant through the normal SQL transition, then
	// wait for the database clock. The mount and all redemption guards stay real.
	clearToken := make([]byte, 32)
	if _, err := rand.Read(clearToken); err != nil {
		t.Fatal(err)
	}
	digest, body := sha256.Sum256(clearToken), sha256.Sum256(machine)
	var expiry time.Time
	err := f.pool.QueryRow(t.Context(), `UPDATE mdm_account_driven_ceremonies
	    SET state='authenticated', token_sha256=$1, token_expires_at=clock_timestamp()+interval '1 second',
	        scim_identity_id=s.id, oidc_identity_id=s.oidc_identity_id, user_id=s.user_id
	    FROM scim_identities s WHERE s.id=$2 AND request_sha256=$3 AND state='started'
	    RETURNING token_expires_at`, digest[:], f.scim, body[:]).Scan(&expiry)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(t.Context(), `SELECT pg_sleep_until($1::timestamptz)`, expiry.Add(time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(clearToken)
}
