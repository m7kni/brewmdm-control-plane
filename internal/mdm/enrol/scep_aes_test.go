package enrol

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
)

func TestSCEPStandardCapabilities(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, key := certificateAuthority(t, now, now.Add(2*365*24*time.Hour))
	authority := SCEPAuthority{
		Certificate: ca, Root: ca, Key: key, RenewalWindow: 30 * 24 * time.Hour,
		Challenges: &singleUseChallenges{}, Revocations: &renewalAuthorizer{},
	}
	response := httptest.NewRecorder()
	authority.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://mdm.example.test/mdm/v1/scep?operation=GetCACaps", nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("GetCACaps status = %d, content type = %q", response.Code, response.Header().Get("Content-Type"))
	}
	if got, want := response.Body.String(), "AES\nPOSTPKIOperation\nSCEPStandard\nSHA-256\nRenewal\n"; got != want {
		t.Fatalf("GetCACaps = %q, want %q", got, want)
	}
}

// This test is deliberately non-parallel: the upstream request builder has only
// a process-global cipher setting. Change it only while constructing fixtures,
// then restore it BEFORE invoking the real handler. A fixture setting must never
// make a DES CertRep look like an AES reply or race the existing parallel tests.
func TestSCEPAESCertRepRoundTrip(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(2*365*24*time.Hour))
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for _, fixture := range []struct {
		name        string
		messageType scep.MessageType
		cipher      int
		cipherOID   asn1.ObjectIdentifier
		digest      asn1.ObjectIdentifier
	}{
		{"AES128-SHA256-enrolment", scep.PKCSReq, pkcs7.EncryptionAlgorithmAES128CBC, pkcs7.OIDEncryptionAlgorithmAES128CBC, pkcs7.OIDDigestAlgorithmSHA256},
		{"DES-SHA1-legacy-enrolment", scep.PKCSReq, pkcs7.EncryptionAlgorithmDESCBC, pkcs7.OIDEncryptionAlgorithmDESCBC, pkcs7.OIDDigestAlgorithmSHA1},
		{"AES128-SHA256-renewal", scep.RenewalReq, pkcs7.EncryptionAlgorithmAES128CBC, pkcs7.OIDEncryptionAlgorithmAES128CBC, pkcs7.OIDDigestAlgorithmSHA256},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			authority := SCEPAuthority{
				Certificate: ca, Root: ca, Key: caKey, RenewalWindow: 30 * 24 * time.Hour,
				Now:         func() time.Time { return now },
				Challenges:  &singleUseChallenges{remaining: map[string]bool{"aes-challenge": true}},
				Revocations: &renewalAuthorizer{},
			}
			csr := certificateRequest(t, clientKey, "aes-device", "aes-challenge")
			signer := selfSignedCertificate(t, now, clientKey, "aes-device")
			if fixture.messageType == scep.RenewalReq {
				signer, err = authority.issue(csr)
				if err != nil {
					t.Fatal(err)
				}
			}
			raw := scepCipherRequest(t, csr, ca, signer, clientKey, fixture.messageType, fixture.cipher, fixture.digest)
			requestSigned, err := pkcs7.Parse(raw)
			if err != nil {
				t.Fatal(err)
			}
			if err := requestSigned.Verify(); err != nil {
				t.Fatal(err)
			}
			if len(requestSigned.Signers) != 1 || !requestSigned.Signers[0].DigestAlgorithm.Algorithm.Equal(fixture.digest) {
				t.Fatal("fixture has the wrong signing digest")
			}
			if oid := scepContentCipher(t, requestSigned.Content); !oid.Equal(fixture.cipherOID) {
				t.Fatalf("fixture content-encryption OID = %s, want %s", oid, fixture.cipherOID)
			}
			response := serveSCEPRequest(authority, raw)
			if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-pki-message" {
				t.Fatalf("PKIOperation status = %d, body = %s", response.Code, response.Body.String())
			}
			signed, err := pkcs7.Parse(response.Body.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if oid := scepContentCipher(t, signed.Content); !oid.Equal(pkcs7.OIDEncryptionAlgorithmAES128CBC) {
				t.Fatalf("CertRep content-encryption OID = %s, want AES128-CBC %s (not DES or 3DES)", oid, pkcs7.OIDEncryptionAlgorithmAES128CBC)
			}
			if len(signed.Signers) != 1 || !signed.Signers[0].DigestAlgorithm.Algorithm.Equal(pkcs7.OIDDigestAlgorithmSHA256) {
				t.Fatal("CertRep must be signed with SHA-256")
			}
			reply, err := scep.ParsePKIMessage(response.Body.Bytes(), scep.WithCACerts([]*x509.Certificate{ca}))
			if err != nil {
				t.Fatal(err)
			}
			request, err := scep.ParsePKIMessage(raw)
			if err != nil {
				t.Fatal(err)
			}
			if reply.MessageType != scep.CertRep || reply.PKIStatus != scep.SUCCESS || reply.TransactionID != request.TransactionID || string(reply.RecipientNonce) != string(request.SenderNonce) {
				t.Fatal("CertRep did not bind success to the request transaction and nonce")
			}
			if err := reply.DecryptPKIEnvelope(signer, clientKey); err != nil {
				t.Fatal(err)
			}
			if reply.Certificate == nil || reply.Certificate.Subject.CommonName != "aes-device" {
				t.Fatalf("decrypted certificate = %#v", reply.Certificate)
			}
			if err := reply.Certificate.CheckSignatureFrom(ca); err != nil {
				t.Fatal(err)
			}
			if !reply.Certificate.PublicKey.(*rsa.PublicKey).Equal(&clientKey.PublicKey) {
				t.Fatal("decrypted certificate does not bind the CSR key")
			}
		})
	}
}

func scepCipherRequest(t *testing.T, csr *x509.CertificateRequest, ca, signer *x509.Certificate, key *rsa.PrivateKey, messageType scep.MessageType, cipher int, digest asn1.ObjectIdentifier) []byte {
	t.Helper()
	original := pkcs7.ContentEncryptionAlgorithm
	var envelope []byte
	var err error
	func() {
		pkcs7.ContentEncryptionAlgorithm = cipher
		defer func() { pkcs7.ContentEncryptionAlgorithm = original }()
		envelope, err = pkcs7.Encrypt(csr.Raw, []*x509.Certificate{ca})
	}()
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.NewSignedData(envelope)
	if err != nil {
		t.Fatal(err)
	}
	signed.SetDigestAlgorithm(digest)
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	if err := signed.AddSigner(signer, key, pkcs7.SignerInfoConfig{ExtraSignedAttributes: []pkcs7.Attribute{
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 7}, Value: scep.TransactionID("aes-roundtrip")},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 2}, Value: messageType},
		{Type: asn1.ObjectIdentifier{2, 16, 840, 1, 113733, 1, 9, 5}, Value: scep.SenderNonce(nonce)},
	}}); err != nil {
		t.Fatal(err)
	}
	raw, err := signed.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// Decode the actual CMS EnvelopedData field, not an OID substring or the
// signature algorithm: these are distinct algorithms on the real wire.
func scepContentCipher(t *testing.T, raw []byte) asn1.ObjectIdentifier {
	t.Helper()
	var content struct {
		Type asn1.ObjectIdentifier
		Data asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if rest, err := asn1.Unmarshal(raw, &content); err != nil || len(rest) != 0 {
		t.Fatalf("CMS content: %v", err)
	}
	if !content.Type.Equal(pkcs7.OIDEnvelopedData) {
		t.Fatalf("CMS content type = %s", content.Type)
	}
	var envelope struct {
		Version    int
		Recipients asn1.RawValue
		Content    struct {
			Type       asn1.ObjectIdentifier
			Algorithm  pkix.AlgorithmIdentifier
			Ciphertext asn1.RawValue `asn1:"tag:0"`
		}
	}
	if rest, err := asn1.Unmarshal(content.Data.Bytes, &envelope); err != nil || len(rest) != 0 {
		t.Fatalf("CMS envelope: %v", err)
	}
	return envelope.Content.Algorithm.Algorithm
}
