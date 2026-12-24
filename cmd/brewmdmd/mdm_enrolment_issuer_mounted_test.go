package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolissuer"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// The issuer routes are reachable only if runServer builds them and hands
// them to the router: reject a tree where either step is missing.
func TestRunServerComposesTheEnrolmentIssuerIntoTheRouter(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(source)
	for _, want := range []string{"newMDMEnrolmentIssuerRuntime(processConfig, applicationPool, waveFour.mdmCustody, ownerSessions)", "describeBuiltInCA(mdmEnrolmentIssuer, mdmRoutes)", "maintenance.enrolmentChain = builtInCAChain(mdmRoutes)", "OwnerEnrolmentIssuer:     mdmEnrolmentIssuer,"} {
		if !strings.Contains(text, want) {
			t.Errorf("main.go does not contain %q", want)
		}
	}
}

// issuedSCEPPayload answers what a device reads from an issued profile's SCEP
// payload: the challenge and the subject common name.
func issuedSCEPPayload(t *testing.T, signed []byte) (challenge, commonName string) {
	t.Helper()
	cms, err := pkcs7.Parse(signed)
	if err != nil {
		t.Fatal("the issued profile is not signed")
	}
	defer clear(cms.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType    string
			PayloadContent struct {
				Challenge string
				Subject   [][][]string
			}
		}
	}
	if err := plist.Unmarshal(cms.Content, &profile); err != nil {
		t.Fatal("could not decode the issued profile")
	}
	for _, payload := range profile.PayloadContent {
		if payload.PayloadType != "com.apple.security.scep" {
			continue
		}
		subject := payload.PayloadContent.Subject
		if len(subject) != 1 || len(subject[0]) != 1 || len(subject[0][0]) != 2 {
			t.Fatalf("SCEP subject = %v", subject)
		}
		return payload.PayloadContent.Challenge, subject[0][0][1]
	}
	t.Fatal("the issued profile has no SCEP payload")
	return "", ""
}

// The composed server over a real database: with an external issuer active, a
// profile issued through the console carries that CA's challenge and a token
// reserved for it, and the device's request goes to that CA and nowhere else.
// The CA's name never resolves, so the proof of the relay is the recorded
// failure; package enrolissuer proves a successful issue against a synthetic
// CA. The runtime binds the process-wide reserver, so this is not parallel.
func TestMDMRuntimeRelaysNewIdentitiesThroughTheActiveIssuer(t *testing.T) {
	ctx := t.Context()
	h, _, _, _ := hostRenewalFixture(t)
	pool := h.ApplicationPool()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	process.PublicOrigin, process.MDM.DeviceOrigin = firstOwnerOrigin, ""
	manager, factory, err := mdmImportCrypto(ctx, process, pool)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { enrol.BindExternalReserver(nil) })
	routes, err := newMDMRuntime(process, pool, manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	limits, err := adminapi.EnrolmentIssuerLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := notification.NewPublisher(pool)
	if err != nil {
		t.Fatal(err)
	}
	store, err := enrolissuer.NewPostgresStore(pool, publisher, limits)
	if err != nil {
		t.Fatal(err)
	}
	service, err := enrolissuer.New(enrolissuer.Config{Store: store, Custody: manager, Limits: limits, OwnOrigins: []string{firstOwnerOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	provider := newFixtureIdentityProvider(t)
	provider.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, h, provider, servingEnvironment(provider.server.URL), func(cfg *httpapi.RouterConfig) {
		cfg.MDM = routes
		cfg.OwnerEnrolmentIssuer = &httpapi.OwnerEnrolmentIssuerRoutesConfig{Sessions: cfg.BrowserSessions, Service: service, ExpectedOrigin: firstOwnerOrigin, Limits: limits}
		lifecycle, err := newMDMEnrolmentLifecycleRuntime(process, pool, manager, cfg.BrowserSessions, routes, prep.core)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MDMEnrolmentLifecycle = lifecycle
	})
	owner := console.signIn(oidcOnlySubject)
	console.confirmIdentityProvider(owner, oidcOnlySubject)
	issue := func(key string) []byte {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/enrolment-profiles", strings.NewReader(`{"platform":"iOS"}`))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", firstOwnerOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("X-CSRF-Token", owner.csrf.Value)
		request.AddCookie(owner.session)
		request.AddCookie(owner.csrf)
		response := console.record(request)
		var issued enrolmentlife.IssueResult
		if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &issued) != nil || !issued.Valid() {
			t.Fatalf("mounted profile issuance = HTTP %d", response.Code)
		}
		return issued.Profile
	}
	if challenge, commonName := issuedSCEPPayload(t, issue("synthetic-issuer-built-in-profile")); len(challenge) != 43 || enrol.ExternalToken(commonName) {
		t.Fatal("a profile left the built-in CA with no external issuer active")
	}

	const caChallenge = "synthetic-operator-challenge"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Synthetic operator root"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, root, root, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	draft, err := json.Marshal(map[string]string{
		"displayName": "Synthetic operator CA", "url": "https://ca.invalid/scep", "challenge": caChallenge,
		"caCertificatesPem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
	})
	if err != nil {
		t.Fatal(err)
	}
	var saved struct{ ID, State string }
	if status := console.call(owner, http.MethodPut, "/api/v1/mdm/enrolment-issuer/external", string(draft), &saved); status != http.StatusOK || saved.State != "draft" {
		t.Fatalf("mounted issuer save = HTTP %d, state %q", status, saved.State)
	}
	// An activation needs a CA that answers, and this one never does. Move the
	// saved draft on directly; the relay reads the row the console saved.
	issuer := uuid.MustParse(saved.ID)
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_issuers SET state='active',activated_by_user_id=saved_by_user_id,activated_at=clock_timestamp() WHERE id=$1`, issuer); err != nil {
		t.Fatal(err)
	}

	challenge, token := issuedSCEPPayload(t, issue("synthetic-issuer-external-profile"))
	if challenge != caChallenge || !enrol.ExternalToken(token) {
		t.Fatal("a new profile is not reserved for the active external issuer")
	}
	digest := sha256.Sum256([]byte(token))
	var reserved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_scep_challenges WHERE digest=$1 AND protocol='scep-external' AND issuer_id=$2`, digest[:], issuer).Scan(&reserved); err != nil || reserved != 1 {
		t.Fatalf("reservations for the active issuer = %d, %v", reserved, err)
	}

	authority := routes.SCEP.(*mdmSCEPHandler).authority
	signer, deviceKey := runtimeUserTokenSigner(t)
	csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: token}}, ChallengePassword: challenge,
	}, deviceKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		t.Fatal(err)
	}
	message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{authority.Certificate}, SignerCert: signer, SignerKey: deviceKey})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(message.Raw))
	request.Header.Set("Content-Type", "application/x-pki-message")
	if response := console.record(request); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("device request with an unreachable CA = HTTP %d, want 503", response.Code)
	}
	var failures, identities, spent int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_issuer_health WHERE issuer_id=$1 AND consecutive_failures=1 AND last_failure_cause IS NOT NULL),
 (SELECT count(*) FROM mdm_scep_identities),(SELECT count(*) FROM mdm_scep_challenges WHERE consumed_at IS NOT NULL)`, issuer).Scan(&failures, &identities, &spent); err != nil {
		t.Fatal(err)
	}
	if failures != 1 || identities != 0 || spent != 0 {
		t.Fatalf("after a refused relay: recorded failures=%d identities=%d spent tokens=%d, want 1, 0 and 0", failures, identities, spent)
	}
}
