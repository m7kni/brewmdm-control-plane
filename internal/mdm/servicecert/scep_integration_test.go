package servicecert_test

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
	"strings"
	"testing"
	"time"

	"github.com/micromdm/plist"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/suppliedkey/suppliedkeytest"
)

func (c *testCustody) SealMDMServiceCAKey(ctx context.Context, id string, raw []byte) (brewcrypto.SealedMDMServiceCAKey, error) {
	sealed, err := c.SealMDMServiceCertificateChallenge(ctx, "issuer:"+id, raw)
	return brewcrypto.SealedMDMServiceCAKey(sealed), err
}
func (c *testCustody) OpenMDMServiceCAKey(ctx context.Context, id string, sealed brewcrypto.SealedMDMServiceCAKey) ([]byte, error) {
	return c.OpenMDMServiceCertificateChallenge(ctx, "issuer:"+id, brewcrypto.SealedMDMServiceCertificateChallenge(sealed))
}

func serviceFixtureCertificate(t *testing.T, template, parent *x509.Certificate, pub any, signer *rsa.PrivateKey) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

const serviceSCEPEndpoint = "https://devices.example.test/mdm/v1/service-ca/scep"

func newServiceCA(t *testing.T, f *fixture) *servicecert.BuiltInCA {
	t.Helper()
	ca, err := servicecert.NewBuiltInCA(f.h.ApplicationPool(), f.custody, f.service.Limits(), "https://devices.example.test")
	if err != nil {
		t.Fatal(err)
	}
	f.service.UseBuiltInCA(ca)
	return ca
}

func activateServiceCA(t *testing.T, f *fixture, ca *servicecert.BuiltInCA, issuerExpiry time.Time) (*x509.Certificate, string) {
	t.Helper()
	status, err := ca.BeginIssuingCA(f.ctx, f.owner)
	if err != nil || status.Pending == nil {
		t.Fatalf("request issuing CA: %v", err)
	}
	block, _ := pem.Decode([]byte(status.Pending.CSR))
	if block == nil {
		t.Fatal("missing issuing request")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		t.Fatal("bad issuing request")
	}
	now := time.Now()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture service root"}, IsCA: true, BasicConstraintsValid: true, MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, NotBefore: now.AddDate(0, 0, -8), NotAfter: now.AddDate(2, 0, 0)}
	root := serviceFixtureCertificate(t, template, template, &key.PublicKey, key)
	template.SerialNumber = big.NewInt(2)
	template.Subject = csr.Subject
	template.MaxPathLen, template.MaxPathLenZero = 0, true
	template.KeyUsage |= x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature
	if !issuerExpiry.IsZero() {
		template.NotAfter = issuerExpiry
	}
	issuer := serviceFixtureCertificate(t, template, root, csr.PublicKey, key)
	encode := func(cert *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	status, err = ca.ActivateIssuingCA(f.ctx, f.owner, encode(issuer), encode(root))
	if err != nil || status.Active == nil || !bytes.Equal([]byte(status.Active.Chain), append(encode(issuer), encode(root)...)) {
		t.Fatalf("activate and read chain: %v", err)
	}
	return issuer, status.Active.ID
}

func serviceSCEPExchange(t *testing.T, handler http.Handler, issuer *x509.Certificate) func(string, int) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signerTemplate := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Fixture signer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}
	signer := serviceFixtureCertificate(t, signerTemplate, signerTemplate, &key.PublicKey, key)
	return func(token string, want int) *x509.Certificate {
		t.Helper()
		der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: "Ignored CSR name"}, DNSNames: []string{"ignored.example.test"}}, ChallengePassword: token}, key)
		if err != nil {
			t.Fatal(err)
		}
		csr, err := x509.ParseCertificateRequest(der)
		if err != nil {
			t.Fatal(err)
		}
		message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{issuer}, SignerCert: signer, SignerKey: key})
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, serviceSCEPEndpoint+"?operation=PKIOperation", bytes.NewReader(message.Raw)))
		if w.Code != want || want != http.StatusOK && w.Body.Len() != 0 {
			t.Fatalf("service SCEP status %d, want %d", w.Code, want)
		}
		if want != http.StatusOK {
			return nil
		}
		response, err := scep.ParsePKIMessage(w.Body.Bytes(), scep.WithCACerts([]*x509.Certificate{issuer}))
		if err != nil || response.DecryptPKIEnvelope(signer, key) != nil || response.Certificate == nil {
			t.Fatal("unusable SCEP reply")
		}
		leaf := response.Certificate
		if leaf.CheckSignatureFrom(issuer) != nil || !key.PublicKey.Equal(leaf.PublicKey) {
			t.Fatal("SCEP leaf has the wrong issuer or key")
		}
		return leaf
	}
}

func TestBuiltInServiceSCEPDeliveryAndRemoval(t *testing.T) {
	t.Parallel()
	exerciseServiceSCEP(t, "Acknowledged")
}

func TestBuiltInServiceSCEPRevokeBeforeAcknowledgement(t *testing.T) {
	t.Parallel()
	t.Run("pending", func(t *testing.T) { exerciseServiceSCEP(t, "") })
	t.Run("failed", func(t *testing.T) { exerciseServiceSCEP(t, "Error") })
}

func exerciseServiceSCEP(t *testing.T, installResult string) {
	t.Helper()
	f := newFixture(t)
	ca := newServiceCA(t, f)
	issuer, id := activateServiceCA(t, f, ca, time.Time{})
	mac := f.enrol(t, "service-scep-channel", "macos", "Mac", "macOS")
	get := httptest.NewRecorder()
	ca.ServeSCEP(get, httptest.NewRequest(http.MethodGet, serviceSCEPEndpoint+"?operation=GetCACert", nil))
	if get.Code != http.StatusOK || !bytes.Contains(get.Body.Bytes(), issuer.Raw) {
		t.Fatal("SCEP discovery did not publish the active issuer")
	}
	deliver := func(slug string) (string, string) {
		t.Helper()
		config := settings()
		config.BuiltIn, config.CAURL = true, ""
		summary, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: config, RecoveryBoundaryAcknowledged: true})
		if err != nil || summary.ChallengeConfigured || summary.Settings.CAURL != serviceSCEPEndpoint {
			t.Fatalf("save built-in SCEP: %v", err)
		}
		if _, err := f.service.Deliver(f.ctx, f.owner, slug, mac.String(), false); err != nil {
			t.Fatal(err)
		}
		result, err := f.queue.ReportAndNext(f.ctx, mac, mdmcommand.Result{Status: "Idle"})
		if err != nil || result.Command == nil || !bytes.Equal(result.Command.Raw, servicecert.PlaceholderBody) {
			t.Fatal("missing placeholder-backed command")
		}
		var command installCommand
		var profile deliveredProfile
		if plist.Unmarshal(result.Body, &command) != nil || plist.Unmarshal(command.Command.Payload, &profile) != nil {
			t.Fatal("missing delivered profile")
		}
		payload := profile.payload(t, "com.apple.security.scep")["PayloadContent"].(map[string]any)
		token, ok := payload["Challenge"].(string)
		if !ok || token == "" || payload["URL"] != serviceSCEPEndpoint || strings.Contains(f.dump(t), token) {
			t.Fatal("missing, misdirected or persisted challenge")
		}
		return token, command.CommandUUID
	}
	submit := serviceSCEPExchange(t, http.HandlerFunc(ca.ServeSCEP), issuer)
	token, command := deliver("lab-network")
	if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
		t.Fatalf("unissued pending delivery revocation = %v", err)
	}
	submit("unknown", http.StatusForbidden)
	leaf := submit(token, http.StatusOK)
	if leaf.Subject.CommonName != "mac-SERIALFIXTURE1" || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != mac.String()+".devices.example.test" || len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != "https://devices.example.test/mdm/v1/service-ca/issuers/"+id+"/crl" {
		t.Fatal("wrong service identity or distribution point")
	}
	submit(token, http.StatusForbidden)
	if installResult != "" {
		f.result(t, mac, command, installResult)
		f.reconcile(t)
	}
	if installResult != "Acknowledged" {
		before := f.state(t, mac)
		if before.InstalledAt != nil || before.InstalledRevision != 0 || before.RevokedAt != nil {
			t.Fatalf("issuance inferred installation or revocation: %+v", before)
		}
		if _, err := f.service.Revoke(f.ctx, f.session(t, authz.Operator), "lab-network", mac.String()); !errors.Is(err, servicecert.ErrForbidden) {
			t.Fatalf("Operator revocation = %v", err)
		}
		if _, err := ca.CRL(f.ctx, id); err != nil {
			t.Fatal(err)
		}
		revoked, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String())
		if err != nil || revoked.State != servicecert.StateRevoked || revoked.RevokedAt == nil || revoked.InstalledAt != nil || revoked.InstalledRevision != 0 {
			t.Fatalf("revoke issued leaf without acknowledgement = %+v, %v", revoked, err)
		}
		// Check the console contract without relying on a new Go field in the base replay.
		for want, delivery := range map[bool]servicecert.Delivery{true: before, false: f.state(t, mac)} {
			body, err := json.Marshal(delivery)
			if err != nil || bytes.Contains(body, []byte(`"outstandingBuiltIn":true`)) != want {
				t.Fatalf("outstanding built-in projection, want %t: %+v, %v", want, delivery, err)
			}
		}
		if _, err := f.service.Revoke(f.ctx, f.owner, "lab-network", mac.String()); !errors.Is(err, servicecert.ErrNotInstalled) {
			t.Fatalf("repeat revocation = %v", err)
		}
		if installResult == "" {
			f.result(t, mac, command, "Acknowledged")
			if late := f.state(t, mac); late.State != servicecert.StateRevoked || late.InstalledAt == nil || late.RenewalDueAt != nil {
				t.Fatalf("late acknowledgement lost revocation: %+v", late)
			}
		}
		assertServiceCRL(t, f, ca, id, issuer, leaf)
		return
	}
	pending, _ := deliver("second-network")
	if pending == token {
		t.Fatal("challenge reused")
	}
	if _, err := ca.CRL(f.ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, mac); err != nil {
		t.Fatal(err)
	}
	submit(pending, http.StatusForbidden)
	f.reconcile(t)
	assertServiceCRL(t, f, ca, id, issuer, leaf)
}

// The service route refuses a key that no device uses instead of working
// through a verification with it.
func TestBuiltInServiceSCEPRefusesOversizedKeysWithoutVerifying(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ca := newServiceCA(t, f)
	issuer, _ := activateServiceCA(t, f, ca, time.Time{})
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "Fixture signer"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	enveloped, err := scep.NewCSRRequest(suppliedkeytest.Request(t, suppliedkeytest.NarrowerBits), &scep.PKIMessage{
		MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{issuer}, SignerCert: serviceFixtureCertificate(t, template, template, &key.PublicKey, key), SignerKey: key,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		body []byte
		want int
	}{
		{"signer", suppliedkeytest.SignedMessage(t, suppliedkeytest.NarrowerBits), http.StatusBadRequest},
		{"request key", enveloped.Raw, http.StatusForbidden},
	} {
		w := httptest.NewRecorder()
		started := time.Now()
		ca.ServeSCEP(w, httptest.NewRequest(http.MethodPost, serviceSCEPEndpoint+"?operation=PKIOperation", bytes.NewReader(test.body)))
		if elapsed := time.Since(started); elapsed > suppliedkeytest.Budget {
			t.Errorf("%s: refusal took %s, want under %s: the oversized key was used", test.name, elapsed.Round(time.Millisecond), suppliedkeytest.Budget)
		}
		if w.Code != test.want {
			t.Errorf("%s: status = %d, want %d", test.name, w.Code, test.want)
		}
	}
}

func TestBuiltInServiceSCEPBoundsMessageStructure(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ca := newServiceCA(t, f)
	activateServiceCA(t, f, ca, time.Time{})
	const largest = 49152
	expect := func(name string, body []byte, want int) {
		t.Run(name, func(t *testing.T) {
			suppliedkeytest.CheckQuick(t, func() {
				w := httptest.NewRecorder()
				ca.ServeSCEP(w, httptest.NewRequest(http.MethodPost, serviceSCEPEndpoint+"?operation=PKIOperation", bytes.NewReader(body)))
				if w.Code != want {
					t.Errorf("status = %d, want %d", w.Code, want)
				}
			})
		})
	}
	for shape, body := range suppliedkeytest.Structures(largest) {
		expect("message "+shape, body, http.StatusBadRequest)
	}
	for shape, content := range suppliedkeytest.Structures(largest - 2048) {
		expect("envelope "+shape, suppliedkeytest.Envelope(t, content), http.StatusForbidden)
	}
}

func assertServiceCRL(t *testing.T, f *fixture, ca *servicecert.BuiltInCA, id string, issuer, leaf *x509.Certificate) {
	t.Helper()
	der, err := ca.CRL(f.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	list, err := x509.ParseRevocationList(der)
	if err != nil || list.CheckSignatureFrom(issuer) != nil || len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("revoked service leaf serial missing from signed CRL")
	}
}
