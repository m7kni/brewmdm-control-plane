//go:build brewmdm_ade_fixture

package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/tools/adefixture"
	"github.com/smallstep/pkcs7"
)

// platformSSOMachineInfo signs MachineInfo documents for the fixture device
// under one fresh synthetic chain, each with the extra keys given, so a test
// can present the first (capable) and second (continuation) Setup Assistant
// requests from the same device to one verifier.
func platformSSOMachineInfo(t *testing.T) (*machineinfo.Verifier, func(extra string) []byte) {
	t.Helper()
	verifier, sign := machineInfoForSerial(t)
	return verifier, func(extra string) []byte { return sign(adefixture.Serial, extra) }
}

func machineInfoForSerial(t *testing.T) (*machineinfo.Verifier, func(string, string) []byte) {
	t.Helper()
	now := time.Now()
	root, rootKey := certificateAuthority(t, now, now.Add(24*time.Hour))
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: adefixture.LeafName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, root, &key.PublicKey, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	if leaf, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	v, err := machineinfo.NewFixtureVerifier(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw}))
	if err != nil {
		t.Fatal(err)
	}
	return v, func(serial, extra string) []byte {
		t.Helper()
		body := adefixture.Plist(serial, adefixture.UDID, adefixture.Product, "27.0")
		body = bytes.Replace(body, []byte("</dict>"), []byte(extra+"</dict>"), 1)
		data, err := pkcs7.NewSignedData(body)
		if err != nil {
			t.Fatal(err)
		}
		data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
		if err := data.AddSigner(leaf, key, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		raw, err := data.Finish()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
}

// fixturePlatformSSOAuthenticator stands in for an identity provider: it
// records each started attempt and, when told to, authenticates at once.
type fixturePlatformSSOAuthenticator struct {
	gate         *ADEPlatformSSO
	authenticate bool
	attempts     []uuid.UUID
}

func (a *fixturePlatformSSOAuthenticator) StartPlatformSSO(ctx context.Context, w http.ResponseWriter, attempt uuid.UUID) {
	a.attempts = append(a.attempts, attempt)
	if !a.authenticate {
		w.WriteHeader(http.StatusOK)
		return
	}
	// The provider's callback comes back from the same browser, carrying the
	// binding cookie the start response set.
	callback := httptest.NewRequestWithContext(ctx, http.MethodGet, "/mdm/v1/ade/psso/callback", nil)
	for _, c := range (&http.Response{Header: w.Header()}).Cookies() {
		callback.AddCookie(c)
	}
	a.gate.CompletePlatformSSO(w, callback, attempt)
}

const (
	platformSSOCapable  = "<key>MDM_CAN_REQUEST_PSSO_CONFIG</key><true/>"
	platformSSODeclined = "<key>MDM_CAN_REQUEST_PSSO_CONFIG</key><false/>"
)

func platformSSOFixturePolicy() PlatformSSOPolicy {
	return PlatformSSOPolicy{Profiles: []string{"profile", "profile-two"}, ProfileURL: "https://sso.example.invalid/psso.mobileconfig", ManifestURL: "https://sso.example.invalid/psso-app.plist"}
}

type platformSSOFixture struct {
	*issuerFixture
	minimum   *ADEMinimumOS
	signCalls int
	failSign  bool
}

func (f *platformSSOFixture) serve(t *testing.T, gate *ADEPlatformSSO, raw []byte, authorization ...string) (*httptest.ResponseRecorder, *obstest.DeviceSignals) {
	t.Helper()
	signer := issuerOutputSigner(func(ctx context.Context, payload []byte) ([]byte, error) {
		f.signCalls++
		if f.failSign {
			return nil, errors.New("fixture signer refuses")
		}
		return f.signer.Sign(ctx, payload)
	})
	h, err := NewADEHTTPHandler(ADEHTTPConfig{Pool: f.pool, Core: f.core, Preparation: f.prep, Verifier: f.v, Manager: f.manager, Topic: "com.apple.mgmt.fixture-topic", Profile: f.config, Signer: signer, Minimum: f.minimum, PlatformSSO: gate})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	ctx, signals := obstest.CaptureDeviceSignals(ctx, t)
	r := httptest.NewRequestWithContext(ctx, http.MethodPost, "/mdm/v1/ade/enroll", bytes.NewReader(raw))
	for _, value := range authorization {
		r.Header.Add("Authorization", value)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q, want no-store", w.Header().Get("Cache-Control"))
	}
	return w, signals
}

func (f *platformSSOFixture) challenge(t *testing.T) (state string, started, authenticated, redeemed bool) {
	t.Helper()
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT state, started_at IS NOT NULL, authenticated_at IS NOT NULL, redeemed_at IS NOT NULL FROM mdm_ade_psso_challenges WHERE server_id='server' AND serial_number=$1`, adefixture.Serial).Scan(&state, &started, &authenticated, &redeemed); err != nil {
		return "absent", false, false, false
	}
	return state, started, authenticated, redeemed
}

func newPlatformSSOFixture(t *testing.T, verifier *machineinfo.Verifier, raw []byte) *platformSSOFixture {
	t.Helper()
	f := &platformSSOFixture{issuerFixture: newIssuerFixtureWithMachineInfo(t, verifier, raw)}
	var err error
	// The floor admits the 27.0 documents, so every outcome below is the
	// Platform SSO requirement's alone.
	if f.minimum, err = NewADEMinimumOS(f.pool, f.prep, f.v, "27.0"); err != nil {
		t.Fatal(err)
	}
	// A second required profile, defined locally but not assigned, so a test
	// can move the device's synced assignment between two required profiles.
	if err = f.store.PutDefinedProfile(f.ctx, f.binding, "profile-two", adesync.Target{Platform: "macos", Major: 27}, ade.ProfileDefinition{ProfileName: "Second required profile"}); err != nil {
		t.Fatal(err)
	}
	return f
}

// Off by default: with no requirement composed, a Mac that advertises Platform
// SSO support enrols exactly as before and no challenge is written.
func TestADEEnrolFixturePlatformSSOOffEnrolsAsBefore(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable := sign(platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, capable)
	w, _ := f.serve(t, nil, capable)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || f.signCalls != 1 {
		t.Fatalf("requirement off: status=%d content-type=%q sign calls=%d, want the enrolment profile", w.Code, w.Header().Get("Content-Type"), f.signCalls)
	}
	if state, _, _, _ := f.challenge(t); state != "absent" {
		t.Fatalf("requirement off wrote a challenge in state %s", state)
	}
}

// The whole Setup Assistant exchange Apple documents, against the real
// MachineInfo verifier, ADE assignment and issuer.
func TestADEEnrolFixturePlatformSSOChallengeAndContinuation(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	capable, absent, declined := sign(platformSSOCapable), sign(""), sign(platformSSODeclined)
	f := newPlatformSSOFixture(t, verifier, capable)
	authenticator := &fixturePlatformSSOAuthenticator{}
	gate, err := NewADEPlatformSSO(f.pool, f.prep, f.v, platformSSOFixturePolicy(), f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	authenticator.gate = gate
	pushRead := false
	f.queries.arm("credential_kind='push-certificate'", func() { pushRead = true })

	// A required Mac that does not advertise support (absent or false) is not
	// challenged: it continues to issue, here to a signer that refuses, so no
	// profile is spent. Nothing is written for it.
	f.failSign = true
	for name, raw := range map[string][]byte{"absent": absent, "declined": declined} {
		before := f.signCalls
		w, signals := f.serve(t, gate, raw)
		if w.Code != http.StatusServiceUnavailable || f.signCalls != before+1 {
			t.Fatalf("%s: status=%d sign calls=%d, want the request to reach profile signing", name, w.Code, f.signCalls-before)
		}
		signals.RequireRefusals(t, "ade-enrol", "profile-sign/profile-generation-failed")
		if state, _, _, _ := f.challenge(t); state != "absent" {
			t.Fatalf("%s: unsupported Mac got a challenge in state %s", name, state)
		}
	}
	assertNoIssuerRows(t, f.issuerFixture)
	pushRead = false
	signCalls := f.signCalls

	// The capable Mac gets Apple's 403 with exactly the schema's members and the
	// configured references, before any push input, reservation or signing.
	w, signals := f.serve(t, gate, capable)
	if w.Code != http.StatusForbidden || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("capable: status=%d content-type=%q body=%s, want 403 application/json", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-required")
	var body struct {
		Code    string                     `json:"code"`
		Details map[string]json.RawMessage `json:"details"`
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &members); err != nil || len(members) != 2 {
		t.Fatalf("challenge members %v: %v", members, err)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || body.Code != "com.apple.psso.required" || len(body.Details) != 3 {
		t.Fatalf("challenge body %s: %v", w.Body, err)
	}
	var profileURL, authURL string
	var pkg map[string]any
	if json.Unmarshal(body.Details["ProfileURL"], &profileURL) != nil || json.Unmarshal(body.Details["AuthURL"], &authURL) != nil || json.Unmarshal(body.Details["Package"], &pkg) != nil {
		t.Fatalf("challenge details %s", w.Body)
	}
	if profileURL != "https://sso.example.invalid/psso.mobileconfig" || len(pkg) != 1 || pkg["ManifestURL"] != "https://sso.example.invalid/psso-app.plist" {
		t.Fatalf("challenge references %s", w.Body)
	}
	auth, err := url.Parse(authURL)
	if err != nil || auth.Scheme != "https" || auth.Host != f.config.ServerURL.Host || !strings.HasPrefix(auth.Path, PlatformSSOAuthenticatePath) || auth.RawQuery != "" {
		t.Fatalf("AuthURL %q is not this server's authentication start", authURL)
	}
	start := strings.TrimPrefix(auth.Path, PlatformSSOAuthenticatePath)
	if pushRead || f.signCalls != signCalls {
		t.Fatalf("challenge read push inputs=%v, signing calls=%d", pushRead, f.signCalls-signCalls)
	}
	assertNoIssuerRows(t, f.issuerFixture)
	if state, _, _, _ := f.challenge(t); state != "issued" {
		t.Fatalf("challenge state %s, want issued", state)
	}
	signals.AssertPrivate(t, []byte(start), []byte(adefixture.Serial), []byte(adefixture.UDID), []byte("sso.example.invalid"))

	// The Mac drops the capability without authenticating: refused, never
	// enrolled without the registration it was challenged for.
	w, signals = f.serve(t, gate, absent)
	if w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
		t.Fatalf("downgrade: status=%d body=%q, want a bare 401", w.Code, w.Body)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-challenge-outstanding")

	// A Bearer before any authentication, and a malformed or doubled header,
	// are refused without reaching the issuer.
	guess := strings.Repeat("A", len(start))
	for value, cause := range map[string]string{
		"Bearer " + guess:       "platform-sso-continuation-refused",
		"Bearer " + start:       "platform-sso-continuation-refused", // the start reference is not a continuation
		"Bearer":                "platform-sso-continuation-invalid",
		"Basic " + guess:        "platform-sso-continuation-invalid",
		"Bearer " + guess + "=": "platform-sso-continuation-invalid",
	} {
		w, signals = f.serve(t, gate, absent, value)
		if w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
			t.Fatalf("Authorization %q: status=%d, want 401", value, w.Code)
		}
		signals.RequireRefusals(t, "ade-enrol", "platform-sso/"+cause)
	}
	w, _ = f.serve(t, gate, absent, "Bearer "+guess, "Bearer "+guess)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("two Authorization headers: status=%d, want 401", w.Code)
	}

	// The authentication start: only the issued reference starts, once.
	startAt := func(path string) *httptest.ResponseRecorder {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
		defer cancel()
		rec := httptest.NewRecorder()
		gate.AuthenticationStartHandler().ServeHTTP(rec, httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil))
		return rec
	}
	if rec := startAt(PlatformSSOAuthenticatePath + guess); rec.Code != http.StatusForbidden || len(authenticator.attempts) != 0 {
		t.Fatalf("unknown start reference: status=%d attempts=%d", rec.Code, len(authenticator.attempts))
	}
	authenticator.authenticate = true
	rec := startAt(auth.Path)
	if rec.Code != http.StatusPermanentRedirect || len(authenticator.attempts) != 1 {
		t.Fatalf("start: status=%d attempts=%d, want the 308 callback", rec.Code, len(authenticator.attempts))
	}
	callback, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || callback.Scheme != "apple-remotemanagement-user-login" || callback.Host != "authentication-results" || callback.Path != "" || len(callback.Query()) != 1 || rec.Body.Len() != 0 {
		t.Fatalf("callback Location %q", rec.Header().Get("Location"))
	}
	continuation := callback.Query().Get("access-token")
	if len(continuation) != len(start) || continuation == start {
		t.Fatalf("continuation shape %d", len(continuation))
	}
	if state, started, authenticated, _ := f.challenge(t); state != "authenticated" || !started || !authenticated {
		t.Fatalf("after authentication state=%s", state)
	}
	// Neither the start nor the completion can be replayed.
	if rec := startAt(auth.Path); rec.Code != http.StatusForbidden || len(authenticator.attempts) != 1 {
		t.Fatalf("replayed start: status=%d attempts=%d", rec.Code, len(authenticator.attempts))
	}
	again := httptest.NewRecorder()
	gate.CompletePlatformSSO(again, httptest.NewRequestWithContext(t.Context(), http.MethodGet, auth.Path, nil), authenticator.attempts[0])
	if again.Code != http.StatusForbidden || again.Header().Get("Location") != "" {
		t.Fatalf("second completion: status=%d location=%q", again.Code, again.Header().Get("Location"))
	}

	// The continuation is bound: another policy, device, assignment or an
	// expired challenge refuses it, and none of those refusals spends it.
	bearer := "Bearer " + continuation
	changed := platformSSOFixturePolicy()
	changed.ManifestURL = "https://sso.example.invalid/other-app.plist"
	other, err := NewADEPlatformSSO(f.pool, f.prep, f.v, changed, f.config.ServerURL.Host, authenticator)
	if err != nil {
		t.Fatal(err)
	}
	refusedWith := func(name string, g *ADEPlatformSSO, mutate, restore string) {
		t.Helper()
		if mutate != "" {
			if _, err := f.h.MigrationPool().Exec(f.ctx, mutate); err != nil {
				t.Fatal(err)
			}
		}
		w, signals := f.serve(t, g, absent, bearer)
		if restore != "" {
			if _, err := f.h.MigrationPool().Exec(f.ctx, restore); err != nil {
				t.Fatal(err)
			}
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s: status=%d, want 401", name, w.Code)
		}
		signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
		signals.AssertPrivate(t, []byte(continuation))
		if state, _, _, _ := f.challenge(t); state != "authenticated" {
			t.Fatalf("%s spent the continuation: state=%s", name, state)
		}
	}
	refusedWith("changed policy", other, "", "")
	refusedWith("other UDID", gate, `UPDATE mdm_ade_psso_challenges SET udid='OTHER-UDID'`, `UPDATE mdm_ade_psso_challenges SET udid='`+adefixture.UDID+`'`)
	// The continuation was minted for another required profile than the one
	// the device's current synced assignment names.
	refusedWith("other assigned profile", gate, `UPDATE mdm_ade_psso_challenges SET profile_uuid='profile-two'`, `UPDATE mdm_ade_psso_challenges SET profile_uuid='profile'`)
	refusedWith("expired", gate, `UPDATE mdm_ade_psso_challenges SET expires_at=issued_at+interval '1 microsecond'`, `UPDATE mdm_ade_psso_challenges SET expires_at=clock_timestamp()+interval '10 minutes'`)
	assertNoIssuerRows(t, f.issuerFixture)

	// Apple's second request (no capability key, the Bearer continuation)
	// enrols through the real issuer and spends the continuation.
	f.failSign = false
	signCalls = f.signCalls
	w, _ = f.serve(t, gate, absent, bearer)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" || f.signCalls != signCalls+1 {
		t.Fatalf("continuation: status=%d content-type=%q, want the enrolment profile", w.Code, w.Header().Get("Content-Type"))
	}
	if state, _, _, redeemed := f.challenge(t); state != "redeemed" || !redeemed {
		t.Fatalf("after enrolment state=%s", state)
	}

	// A replayed continuation is refused before the issuer.
	signCalls = f.signCalls
	w, signals = f.serve(t, gate, absent, bearer)
	if w.Code != http.StatusUnauthorized || f.signCalls != signCalls {
		t.Fatalf("replayed continuation: status=%d sign calls=%d, want 401 before signing", w.Code, f.signCalls-signCalls)
	}
	signals.RequireRefusals(t, "ade-enrol", "platform-sso/platform-sso-continuation-refused")
}

func TestADEEnrolFixtureSameChannelRefusal(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := machineInfoForSerial(t)
	first := sign(adefixture.Serial, platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, first)
	if w, _ := f.serve(t, nil, first); w.Code != http.StatusOK {
		t.Fatalf("first reservation: %d", w.Code)
	}
	// The second local serial presents the same signed channel. Both serials
	// have provider readback, but only the original reservation may survive.
	tx, err := f.store.BeginSync(f.ctx, f.binding)
	if err != nil {
		t.Fatal(err)
	}
	profile, assigned := "profile", ade.ProfileStatus("assigned")
	if err = tx.Apply(f.ctx, []ade.Device{{SerialNumber: "SECOND", ProfileUUID: &profile, ProfileStatus: &assigned}}, time.Now()); err != nil {
		tx.Close(f.ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx, adesync.Cursor{Value: "second-readback", ObservedAt: time.Now()}); err != nil {
		tx.Close(f.ctx)
		t.Fatal(err)
	}
	tx.Close(f.ctx)
	w, _ := f.serve(t, nil, sign("SECOND", platformSSOCapable))
	if w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatalf("refusal status %d, bytes %d", w.Code, w.Body.Len())
	}
	waitDeviceRefusal(t, f.pool, "SECOND", "enroll", "bridge-candidates-changed")
	var exact bool
	if err = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM mdm_ade_profile_provenance)=1 AND EXISTS(SELECT 1 FROM mdm_ade_enrolment_bridges WHERE serial_number='SERIAL' AND state='reserved') AND (SELECT count(*) FROM mdm_ade_device_refusals)=1`).Scan(&exact); err != nil || !exact {
		t.Fatalf("changed held reservation or wrong attribution: %v", err)
	}
}

func TestADEEnrolFixtureWebSignInRefusesDirectIssue(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	raw := sign(platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, raw)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_profiles SET definition=definition||'{"configuration_web_url":"https://devices.example.test/mdm/v1/ade/auth"}'::jsonb WHERE server_id='server' AND profile_uuid='profile'`); err != nil {
		t.Fatal(err)
	}
	w, signals := f.serve(t, nil, raw)
	if w.Code != http.StatusForbidden || f.signCalls != 0 || w.Body.Len() != 0 {
		t.Fatalf("direct enrolment status %d, signatures %d, body length %d", w.Code, f.signCalls, w.Body.Len())
	}
	signals.RequireRefusals(t, "ade-enrol", "profile-select/sign-in-required")
	assertNoIssuerRows(t, f.issuerFixture)
}

func TestADEIssuerFixtureWebSignInIssuesForAuthenticatedAttempt(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	verifier, sign := platformSSOMachineInfo(t)
	raw := sign(platformSSOCapable)
	f := newPlatformSSOFixture(t, verifier, raw)
	claims := f.verified(t, raw)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	connection, user, identity := uuid.New(), uuid.New(), uuid.New()
	exec("INSERT INTO oidc_connections (id,issuer,client_id,client_secret_reference,client_secret_version_locator,token_endpoint_auth_method,redirect_uri,discovery_document_uri,discovery_document_digest,authorization_endpoint,token_endpoint,jwks_uri,config_revision,config_digest) VALUES ($1,'https://issuer.example.test','client','secret://oidc/test','version/1','client_secret_basic','https://console.example.test/callback','https://issuer.example.test/discovery',sha256('d'),'https://issuer.example.test/authorize','https://issuer.example.test/token','https://issuer.example.test/jwks',1,sha256('c'))", connection)
	exec("INSERT INTO users(id,role,state) VALUES ($1,NULL,'active')", user)
	exec("INSERT INTO oidc_identities(id,connection_id,issuer,subject,user_id) VALUES ($1,$2,'https://issuer.example.test','person',$3)", identity, connection, user)
	exec(`UPDATE mdm_ade_profiles SET definition=definition||'{"configuration_web_url":"https://devices.example.test/mdm/v1/ade/auth"}'::jsonb WHERE server_id='server' AND profile_uuid='profile'`)
	exec(`INSERT INTO mdm_ade_sign_in_policies(server_id,profile_uuid,prefill_primary_account,lock_primary_account,revision,updated_by,updated_at) VALUES('server','profile',false,false,1,$1,now())`, user)
	id := uuid.New()
	exec(`INSERT INTO mdm_ade_sign_in_attempts(id,server_id,serial_number,claimed_udid,profile_uuid,machineinfo_sha256,machineinfo_cms,state,user_id,oidc_identity_id,authority_digest,started_at,expires_at,authenticated_at)
 VALUES($1,'server',$2,$3,'profile',sha256($4),$4,'authenticated',$5,$6,sha256('proof'),now(),now()+interval '5 minutes',now())`, id, claims.Serial(), claims.UDID(), raw, user, identity)
	f.issuer.signInAttempt = id
	profile, _, err := f.issuer.Issue(f.ctx, claims)
	if err != nil {
		t.Fatal(err)
	}
	assertIssuerOutputForMachineInfo(t, f.issuerFixture, profile, "profile", raw)
	var linked bool
	if err := f.pool.QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_sign_in_attempts a JOIN mdm_ade_profile_provenance p USING(challenge_sha256)
 WHERE a.id=$1 AND a.user_id=$2 AND a.state='issued' AND a.machineinfo_cms IS NULL AND a.oidc_identity_id=$3)`, id, user, identity).Scan(&linked); err != nil || !linked {
		t.Fatal("issued challenge lost its verified user")
	}
}
