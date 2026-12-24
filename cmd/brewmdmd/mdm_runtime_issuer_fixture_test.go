//go:build brewmdm_ade_fixture

// Requires the external synthetic CMS directory and trust-root overlay; the gate compiles this file but does not run its tests.
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

func runtimeCMS(t *testing.T) []byte {
	t.Helper()
	dir := os.Getenv("BREWMDM_ADE_ISSUER_FIXTURE_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("explicit public synthetic fixture directory required")
	}
	raw, err := os.ReadFile(filepath.Join(dir, "valid.cms"))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestMDMADEProductionPinRejectsSyntheticCMS(t *testing.T) {
	v, err := machineinfo.NewVerifier()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(t.Context(), runtimeCMS(t)); err == nil {
		t.Fatal("production pin accepted synthetic root")
	}
}

func TestMDMADEProductionRouterFixture(t *testing.T) {
	f := newRuntimeADEFixture(t)
	request, err := http.NewRequest(http.MethodPost, f.server.URL+"/mdm/v1/ade/enroll", bytes.NewReader(runtimeCMS(t)))
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("production issuer status=%d bytes=%d err=%v", response.StatusCode, len(raw), err)
	}
	defer clear(raw)
	authority := f.routes.SCEP.(*mdmSCEPHandler).authority
	cms, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cms.Content)
	roots := x509.NewCertPool()
	roots.AddCert(authority.Root)
	if err := cms.VerifyWithChain(roots); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		PayloadUUID    string
		PayloadContent []struct {
			PayloadType, PayloadUUID string
			PayloadContent           struct{ Challenge string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &doc); err != nil {
		t.Fatal(err)
	}
	var challenge string
	seen := map[string]bool{}
	for _, id := range []string{doc.PayloadUUID, doc.PayloadContent[0].PayloadUUID, doc.PayloadContent[1].PayloadUUID} {
		if id == "profile" || id == "" || seen[id] {
			t.Fatal("output UUID derived from provider identity or reused")
		}
		seen[id] = true
	}
	for _, p := range doc.PayloadContent {
		if p.PayloadType == "com.apple.security.scep" {
			challenge = p.PayloadContent.Challenge
		}
	}
	if challenge == "" {
		t.Fatal("issuer delivered no committed challenge")
	}
	retry, err := http.Post(f.server.URL+"/mdm/v1/ade/enroll", "", bytes.NewReader(runtimeCMS(t)))
	if err != nil {
		t.Fatal(err)
	}
	retryBody, err := io.ReadAll(retry.Body)
	retry.Body.Close()
	if err != nil || retry.StatusCode != 503 || len(retryBody) != 0 {
		t.Fatal("pending retry delivered profile")
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "runtime ADE device"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	selfDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	self, err := x509.ParseCertificate(selfDER)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(kind scep.MessageType, signer *x509.Certificate, challenge string) *x509.Certificate {
		csrDER, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: template.Subject}, ChallengePassword: challenge}, key)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil {
			t.Fatal(err)
		}
		message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: kind, Recipients: []*x509.Certificate{authority.Certificate}, SignerCert: signer, SignerKey: key})
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.Post(f.server.URL+"/mdm/v1/scep?operation=PKIOperation", "application/x-pki-message", bytes.NewReader(message.Raw))
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		response.Body.Close()
		if err != nil || response.StatusCode != 200 {
			t.Fatalf("SCEP runtime status=%d err=%v", response.StatusCode, err)
		}
		reply, err := scep.ParsePKIMessage(body, scep.WithCACerts([]*x509.Certificate{authority.Certificate, authority.Root}))
		if err != nil {
			t.Fatal(err)
		}
		if err := reply.DecryptPKIEnvelope(signer, key); err != nil || reply.Certificate == nil {
			t.Fatalf("SCEP certificate suppressed: %v", err)
		}
		return reply.Certificate
	}
	signer := issue(scep.PKCSReq, self, challenge)
	send := func(message any) int {
		t.Helper()
		transport := protocol.NewTransport(protocol.WithSignMessage(), protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return signer, key, nil }), protocol.WithMDMURLs(f.server.URL+"/mdm/v1/connect", f.server.URL+"/mdm/v1/checkin"))
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		response, err := transport.DoCheckIn(t.Context(), bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		io.Copy(io.Discard, response.Body)
		return response.StatusCode
	}
	authenticate := map[string]any{"MessageType": "Authenticate", "UDID": "UDID", "SerialNumber": "SERIAL", "Topic": runtimeADEPushTopic}
	token := map[string]any{"MessageType": "TokenUpdate", "UDID": "UDID", "Topic": runtimeADEPushTopic, "PushMagic": "synthetic", "Token": []byte{1, 2, 3}}
	if status := send(authenticate); status != 200 {
		t.Fatalf("ADE signed Authenticate status=%d", status)
	}
	if status := send(token); status != 200 {
		t.Fatalf("ADE signed activation status=%d", status)
	}
	var state string
	var target uuid.UUID
	if err := f.pool.QueryRow(t.Context(), `SELECT b.state,b.actual_enrolment_id FROM mdm_ade_enrolment_bridges b WHERE claimed_udid='UDID'`).Scan(&state, &target); err != nil || state != "active" {
		t.Fatalf("issuer->SCEP->signed activation state=%s err=%v", state, err)
	}
	// An unusable push credential blocks new issuance but not maintenance
	// of the identity already issued to this device, even after restart.
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=clock_timestamp()-interval '1 second' WHERE credential_kind='push-certificate'`); err != nil {
		t.Fatal(err)
	}
	f.mount(t)
	absent, err := http.Post(f.server.URL+"/mdm/v1/ade/enroll", "", bytes.NewReader(runtimeCMS(t)))
	if err != nil {
		t.Fatal(err)
	}
	absent.Body.Close()
	if absent.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("new issuance with unusable push credential returned %d", absent.StatusCode)
	}
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE mdm_instance_credentials SET expires_at=clock_timestamp()-interval '1 second' WHERE credential_kind='ade-token'`); err != nil {
		t.Fatal(err)
	}
	signer = issue(scep.RenewalReq, signer, "")
	if status := send(authenticate); status != 200 {
		t.Fatalf("absent-config ADE maintenance status=%d", status)
	}
	if status := send(token); status != 200 {
		t.Fatalf("absent-config ADE TokenUpdate status=%d", status)
	}
	user, session := uuid.New(), uuid.New()
	sessionToken := bytes.Repeat([]byte{0x12}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	csrf := bytes.Repeat([]byte{0x23}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))
	td := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), sessionToken...))
	cd := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), csrf...))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, []any{user}},
		{`INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, []any{session, user, td[:], cd[:]}},
	} {
		if _, err := f.pool.Exec(t.Context(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	testdb.SignIn(t.Context(), t, f.pool, session)
	retire, err := http.NewRequest(http.MethodPost, f.server.URL+"/api/v1/mdm/enrolment-retirements", strings.NewReader(`{"enrolmentId":"`+target.String()+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	retire.Header.Set("Content-Type", "application/json")
	retire.Header.Set("Origin", f.process.PublicOrigin)
	retire.Header.Set("Sec-Fetch-Site", "same-origin")
	retire.Header.Set("Sec-Fetch-Mode", "cors")
	retire.Header.Set("Idempotency-Key", "synthetic-ADE-runtime-retire")
	csrfText := base64.RawURLEncoding.EncodeToString(csrf)
	retire.Header.Set("X-CSRF-Token", csrfText)
	retire.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: base64.RawURLEncoding.EncodeToString(sessionToken)})
	retire.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrfText})
	retired, err := http.DefaultClient.Do(retire)
	if err != nil {
		t.Fatal(err)
	}
	defer retired.Body.Close()
	var receipt struct {
		Receipt enrolmentlife.RetirementReceipt `json:"receipt"`
	}
	if err := json.NewDecoder(retired.Body).Decode(&receipt); err != nil || retired.StatusCode != 200 || !receipt.Receipt.Valid() {
		t.Fatalf("ADE native retirement status=%d err=%v", retired.StatusCode, err)
	}
	if status := send(authenticate); status != 400 {
		t.Fatalf("ADE runtime resurrected after retirement status=%d", status)
	}
	if err := f.pool.QueryRow(t.Context(), `SELECT state FROM mdm_ade_enrolment_bridges WHERE claimed_udid='UDID'`).Scan(&state); err != nil || state != "retired" {
		t.Fatalf("ADE retirement final state=%s err=%v", state, err)
	}
	t.Log("synthetic overlay only: real production router CMS->issuer->SCEP->signed activation; absent-config/expired-token renewal and native retirement; no Apple/hardware claim")
}
