package enrol

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

func TestGenerateIncludesEveryImmutableMDMField(t *testing.T) {
	t.Parallel()
	signer := &recordingSigner{}
	profile, err := Generate(context.Background(), fixtureConfig(t), signer)
	if err != nil {
		t.Fatalf("Generate() error = %v", err)
	}
	if !bytes.Equal(profile.Payload, signer.received) || !bytes.Equal(profile.Signed, signer.result) {
		t.Fatal("Generate() did not send the complete profile through the signer")
	}
	root := parsePlist(t, profile.Payload)
	content := dictionary(t, root)["PayloadContent"].([]any)
	mdm := payload(t, content, "com.apple.mdm")
	if got := mdm["CheckInURL"]; got != "https://mdm.example.test/mdm/v1/checkin" {
		t.Errorf("CheckInURL = %v", got)
	}
	if got := mdm["ServerURL"]; got != "https://mdm.example.test/mdm/v1/connect" {
		t.Errorf("ServerURL = %v", got)
	}
	if got := mdm["SignMessage"]; got != true {
		t.Errorf("SignMessage = %v, want true", got)
	}
	if got := mdm["AccessRights"]; got != AccessRights {
		t.Errorf("AccessRights = %v, want %d", got, AccessRights)
	}
	if got := mdm["CheckOutWhenRemoved"]; got != true {
		t.Errorf("CheckOutWhenRemoved = %v, want true", got)
	}
	capabilities := mdm["ServerCapabilities"].([]any)
	if !contains(capabilities, "com.apple.mdm.bootstraptoken") || !contains(capabilities, "com.apple.mdm.per-user-connections") {
		t.Errorf("ServerCapabilities = %v, want bootstrap-token and per-user connections", capabilities)
	}
	if contains(capabilities, "com.apple.mdm.token") {
		t.Errorf("ServerCapabilities = %v, must not advertise an unowned MDM token lifecycle", capabilities)
	}
	scepPayload := payload(t, content, "com.apple.security.scep")
	scepContent, ok := scepPayload["PayloadContent"].(map[string]any)
	if !ok {
		t.Fatal("SCEP settings must be nested in PayloadContent per Apple schema")
	}
	if got := scepContent["Key Type"]; got != "RSA" {
		t.Fatalf("SCEP Key Type = %v", got)
	}
	// Apple's default is true; the MDM identity key must stay in the keychain.
	if got, present := scepContent["KeyIsExtractable"]; !present || got != false {
		t.Errorf("SCEP KeyIsExtractable = %v present=%t, want false", got, present)
	}
	if got := scepContent["URL"]; got != "https://mdm.example.test/mdm/v1/scep" {
		t.Errorf("SCEP URL = %v", got)
	}
	if got := mdm["IdentityCertificateUUID"]; got != scepPayload["PayloadUUID"] {
		t.Errorf("IdentityCertificateUUID = %v, SCEP PayloadUUID = %v", got, scepPayload["PayloadUUID"])
	}
	if got := scepContent["Challenge"]; got != "one-time-enrolment-challenge" {
		t.Errorf("SCEP Challenge = %v", got)
	}
}

// The organisation is the profile's own PayloadOrganization and nothing else:
// unset it is left out, and the payloads inside are the same either way.
func TestGenerateNamesTheOrganisationOnlyWhenItIsSet(t *testing.T) {
	t.Parallel()
	config := fixtureConfig(t)
	unset, err := Generate(context.Background(), config, &recordingSigner{})
	if err != nil {
		t.Fatal(err)
	}
	config.Organization = "Example & Sons <Ltd>"
	named, err := Generate(context.Background(), config, &recordingSigner{})
	if err != nil {
		t.Fatal(err)
	}
	before, after := dictionary(t, parsePlist(t, unset.Payload)), dictionary(t, parsePlist(t, named.Payload))
	if _, present := before["PayloadOrganization"]; present {
		t.Fatalf("an unset organisation is in the profile: %v", before["PayloadOrganization"])
	}
	if after["PayloadOrganization"] != "Example & Sons <Ltd>" {
		t.Fatalf("PayloadOrganization = %v", after["PayloadOrganization"])
	}
	delete(after, "PayloadOrganization")
	if !reflect.DeepEqual(before, after) {
		t.Fatalf("the organisation changed more than its own key:\n%v\n%v", before, after)
	}
}

func TestGenerateRejectsNonCertificateTopicAndNonFrozenURLs(t *testing.T) {
	t.Parallel()
	for name, mutate := range map[string]func(*Config){
		"invalid certificate topic": func(config *Config) { config.PushCertificate = fixturePushCertificate(t, "test-topic") },
		"wrong SCEP path":           func(config *Config) { config.SCEPURL = mustURL(t, "https://mdm.example.test/scep") },
		"different host":            func(config *Config) { config.ServerURL = mustURL(t, "https://other.example.test/mdm/v1/connect") },
		"embedded URL userinfo":     func(config *Config) { config.CheckInURL = mustURL(t, "https://user@mdm.example.test/mdm/v1/checkin") },
		"missing SCEP challenge":    func(config *Config) { config.Issuance = ProfileIssuance{accessRights: AccessRights} },
		"missing access rights":     func(config *Config) { config.Issuance = ProfileIssuance{challenge: "one-time-enrolment-challenge"} },
	} {
		t.Run(name, func(t *testing.T) {
			config := fixtureConfig(t)
			mutate(&config)
			if _, err := Generate(context.Background(), config, &recordingSigner{}); err == nil {
				t.Fatal("Generate() succeeded")
			}
		})
	}
}

func TestSCEPAuthorityIssuesCertificateAndReservesRenewalWindow(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(365*24*time.Hour))
	authority := SCEPAuthority{
		Certificate: ca, Root: ca,
		Key:           caKey,
		RenewalWindow: 30 * 24 * time.Hour,
		Now:           func() time.Time { return now },
		Challenges:    &singleUseChallenges{remaining: map[string]bool{"initial-challenge": true}},
		Revocations:   &renewalAuthorizer{},
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	clientCertificate := selfSignedCertificate(t, now, clientKey, "device-signer")
	csrBytes, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: "managed-device"}},
		ChallengePassword:  "initial-challenge",
	}, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		t.Fatal(err)
	}
	requestMessage, err := scep.NewCSRRequest(csr, &scep.PKIMessage{
		MessageType: scep.PKCSReq,
		Recipients:  []*x509.Certificate{ca},
		SignerCert:  clientCertificate,
		SignerKey:   clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	parsedRequest, err := scep.ParsePKIMessage(requestMessage.Raw)
	if err != nil {
		t.Fatalf("ParsePKIMessage(request): %v", err)
	}
	if err := parsedRequest.DecryptPKIEnvelope(ca, caKey); err != nil {
		t.Fatalf("DecryptPKIEnvelope(request): %v", err)
	}
	// Native clients discover POST support before submitting an identity request.
	// Without this capability they fall back to GET, which this endpoint rejects.
	capabilities := httptest.NewRecorder()
	authority.ServeHTTP(capabilities, httptest.NewRequest(http.MethodGet, "https://mdm.example.test/mdm/v1/scep?operation=GetCACaps", nil))
	if capabilities.Code != http.StatusOK || capabilities.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("GetCACaps status = %d, content type = %q", capabilities.Code, capabilities.Header().Get("Content-Type"))
	}
	method := http.MethodGet
	for _, capability := range strings.Fields(capabilities.Body.String()) {
		if capability == "POSTPKIOperation" {
			method = http.MethodPost
		}
	}
	request := httptest.NewRequest(method, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(requestMessage.Raw))
	recorder := httptest.NewRecorder()
	authority.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("PKIOperation status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	response, err := scep.ParsePKIMessage(recorder.Body.Bytes(), scep.WithCACerts([]*x509.Certificate{ca}))
	if err != nil {
		t.Fatalf("ParsePKIMessage(response): %v", err)
	}
	if err := response.DecryptPKIEnvelope(clientCertificate, clientKey); err != nil {
		t.Fatalf("DecryptPKIEnvelope(response): %v", err)
	}
	if response.Certificate == nil || response.Certificate.Subject.CommonName != "managed-device" {
		t.Fatalf("issued certificate = %#v", response.Certificate)
	}
	if !response.Certificate.BasicConstraintsValid || response.Certificate.IsCA {
		t.Fatalf("issued certificate constraints = valid:%t is_ca:%t", response.Certificate.BasicConstraintsValid, response.Certificate.IsCA)
	}
	// This CA runs one year and reserves thirty days, so the ceiling is 335 days
	// and the one-year lifetime is capped by it. That is the cap being asserted
	// here, NOT the lifetime; TestSCEPAuthorityIssuesAnIndependentLifetime
	// covers the uncapped case, which is the normal one for a real CA.
	wantNotAfter := ca.NotAfter.Add(-authority.RenewalWindow)
	if !response.Certificate.NotAfter.Equal(wantNotAfter) {
		t.Errorf("issued NotAfter = %s, want %s", response.Certificate.NotAfter, wantNotAfter)
	}
	if len(response.Certificate.ExtKeyUsage) != 0 || len(response.Certificate.UnknownExtKeyUsage) != 0 {
		t.Errorf("issued extended key usage = %v/%v, want none", response.Certificate.ExtKeyUsage, response.Certificate.UnknownExtKeyUsage)
	}
	insideRenewal := authority
	insideRenewal.Certificate, insideRenewal.Key = certificateAuthority(t, now, now.Add(29*24*time.Hour))
	if _, err := insideRenewal.issue(csr); err == nil {
		t.Fatal("issue() succeeded while the CA was inside its renewal window")
	}

	secondRequest := httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(requestMessage.Raw))
	secondRecorder := httptest.NewRecorder()
	authority.ServeHTTP(secondRecorder, secondRequest)
	if secondRecorder.Code != http.StatusForbidden {
		t.Fatalf("reused challenge status = %d, want %d", secondRecorder.Code, http.StatusForbidden)
	}
}

func TestSCEPAuthorityRequiresCurrentAuthorisedSignerForRenewal(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(365*24*time.Hour))
	authorizer := &renewalAuthorizer{}
	recorderStore := &recordingIdentityRecorder{}
	authority := SCEPAuthority{
		Certificate: ca, Root: ca, Key: caKey, RenewalWindow: 30 * 24 * time.Hour,
		Now: func() time.Time { return now }, Challenges: &singleUseChallenges{}, Revocations: authorizer, Recorder: recorderStore,
	}
	signerKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signerCSR := certificateRequest(t, signerKey, "existing-device", "")
	signerCertificate, err := authority.issue(signerCSR)
	if err != nil {
		t.Fatal(err)
	}
	renewalKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	renewalCSR := certificateRequest(t, renewalKey, "existing-device", "")
	raw := scepRequest(t, scep.RenewalReq, ca, signerCertificate, signerKey, renewalCSR)
	recorder := serveSCEPRequest(authority, raw)
	if recorder.Code != http.StatusOK {
		t.Fatalf("authorised renewal status = %d, body = %s", recorder.Code, recorder.Body.String())
	}
	response, err := scep.ParsePKIMessage(recorder.Body.Bytes(), scep.WithCACerts([]*x509.Certificate{ca}))
	if err != nil {
		t.Fatal(err)
	}
	if err := response.DecryptPKIEnvelope(signerCertificate, signerKey); err != nil {
		t.Fatal(err)
	}
	if recorderStore.signer == nil || !recorderStore.signer.Equal(signerCertificate) || recorderStore.certificate == nil || response.Certificate == nil || !recorderStore.certificate.Equal(response.Certificate) {
		t.Fatal("renewal recorder did not bind the authorised signer to the new certificate")
	}
	if authorizer.seen == nil || !authorizer.seen.Equal(signerCertificate) {
		t.Fatal("renewal authorizer did not receive the current signer certificate")
	}
	mismatchedCSR := certificateRequest(t, renewalKey, "different-device", "")
	recorder = serveSCEPRequest(authority, scepRequest(t, scep.RenewalReq, ca, signerCertificate, signerKey, mismatchedCSR))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("changed-subject renewal status = %d, want %d", recorder.Code, http.StatusForbidden)
	}

	selfSigned := selfSignedCertificate(t, now, signerKey, "unmanaged-device")
	recorder = serveSCEPRequest(authority, scepRequest(t, scep.RenewalReq, ca, selfSigned, signerKey, renewalCSR))
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("unmanaged signer renewal status = %d, want %d", recorder.Code, http.StatusForbidden)
	}

	authorizer.err = errors.New("certificate revoked")
	recorder = serveSCEPRequest(authority, raw)
	if recorder.Code != http.StatusForbidden {
		t.Fatalf("revoked signer renewal status = %d, want %d", recorder.Code, http.StatusForbidden)
	}
}

func TestSCEPAuthorityBoundsRequestsAndRequiresRSA2048(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(365*24*time.Hour))
	authority := SCEPAuthority{
		Certificate: ca, Root: ca, Key: caKey, RenewalWindow: 30 * 24 * time.Hour,
		Now:        func() time.Time { return now },
		Challenges: &singleUseChallenges{remaining: map[string]bool{"weak": true}}, Revocations: &renewalAuthorizer{},
	}
	request := httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(make([]byte, maxSCEPRequestBytes+1)))
	recorder := httptest.NewRecorder()
	authority.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversize request status = %d, want %d", recorder.Code, http.StatusRequestEntityTooLarge)
	}

	// #nosec G403 -- a deliberately weak key is the rejection fixture.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakCSR := certificateRequest(t, weakKey, "weak-device", "weak")
	raw := scepRequest(t, scep.PKCSReq, ca, selfSignedCertificate(t, now, weakKey, "weak-device"), weakKey, weakCSR)
	recorder = serveSCEPRequest(authority, raw)
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("weak key request status = %d, want %d", recorder.Code, http.StatusBadRequest)
	}
}

type recordingSigner struct {
	received []byte
	result   []byte
}

func (signer *recordingSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	signer.received = append([]byte(nil), payload...)
	signer.result = append([]byte("signed:"), payload...)
	return signer.result, nil
}

func fixtureConfig(t *testing.T) Config {
	t.Helper()
	return Config{
		Variant:         VariantOTAMacOS,
		CheckInURL:      mustURL(t, "https://mdm.example.test/mdm/v1/checkin"),
		ServerURL:       mustURL(t, "https://mdm.example.test/mdm/v1/connect"),
		SCEPURL:         mustURL(t, "https://mdm.example.test/mdm/v1/scep"),
		PushCertificate: fixturePushCertificate(t, "com.apple.mgmt.fixture-topic"),
		Issuance:        ProfileIssuance{challenge: "one-time-enrolment-challenge", accessRights: AccessRights},
		Identifier:      "app.brewmdm.enrolment",
		ProfileUUID:     "A4A4C5B2-2DEF-4A5A-9D19-80297A0E87BB",
		MDMUUID:         "3E531427-5984-44C9-A104-FA0DCE94CFA8",
		SCEPUUID:        "7CF2A510-2F81-40A4-AC4D-3456592F165C",
	}
}

type singleUseChallenges struct {
	remaining map[string]bool
}

func (challenges *singleUseChallenges) Consume(_ context.Context, challenge string) (bool, error) {
	if !challenges.remaining[challenge] {
		return false, nil
	}
	delete(challenges.remaining, challenge)
	return true, nil
}

type renewalAuthorizer struct {
	seen *x509.Certificate
	err  error
}

type recordingIdentityRecorder struct {
	signer      *x509.Certificate
	certificate *x509.Certificate
}

func (*recordingIdentityRecorder) RecordCertificate(context.Context, *x509.Certificate) error {
	return errors.New("renewal used initial certificate persistence")
}

func (recorder *recordingIdentityRecorder) RecordRenewedCertificate(_ context.Context, signer, certificate *x509.Certificate) error {
	recorder.signer = signer
	recorder.certificate = certificate
	return nil
}

func (authorizer *renewalAuthorizer) AuthorizeCertificate(_ context.Context, certificate *x509.Certificate) error {
	authorizer.seen = certificate
	return authorizer.err
}

func certificateRequest(t *testing.T, key *rsa.PrivateKey, name, challenge string) *x509.CertificateRequest {
	t.Helper()
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: name}},
		ChallengePassword:  challenge,
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	request, err := x509.ParseCertificateRequest(der)
	if err != nil {
		t.Fatal(err)
	}
	return request
}

func scepRequest(t *testing.T, messageType scep.MessageType, ca, signer *x509.Certificate, signerKey *rsa.PrivateKey, csr *x509.CertificateRequest) []byte {
	t.Helper()
	message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{
		MessageType: messageType,
		Recipients:  []*x509.Certificate{ca},
		SignerCert:  signer,
		SignerKey:   signerKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	return message.Raw
}

func serveSCEPRequest(authority SCEPAuthority, raw []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(raw))
	recorder := httptest.NewRecorder()
	authority.ServeHTTP(recorder, request)
	return recorder
}

func fixturePushCertificate(t *testing.T, topic string) *x509.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(30),
		Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{{
			Type: asn1.ObjectIdentifier{0, 9, 2342, 19200300, 100, 1, 1}, Value: topic,
		}}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func mustURL(t *testing.T, text string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	return parsed
}

func certificateAuthority(t *testing.T, now, notAfter time.Time) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "BrewMDM SCEP CA"}, NotBefore: now.Add(-time.Hour), NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate, key
}

func selfSignedCertificate(t *testing.T, now time.Time, key *rsa.PrivateKey, name string) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(365 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

type plistNode struct {
	XMLName xml.Name
	Text    string      `xml:",chardata"`
	Nodes   []plistNode `xml:",any"`
}

func parsePlist(t *testing.T, input []byte) plistValueForTest {
	t.Helper()
	var document plistNode
	if err := xml.Unmarshal(input, &document); err != nil {
		t.Fatal(err)
	}
	if document.XMLName.Local != "plist" || len(document.Nodes) != 1 {
		t.Fatalf("unexpected plist document %#v", document)
	}
	return decodePlistNode(t, document.Nodes[0])
}

type plistValueForTest any

func decodePlistNode(t *testing.T, node plistNode) plistValueForTest {
	t.Helper()
	switch node.XMLName.Local {
	case "string":
		return node.Text
	case "integer":
		var value int
		if _, err := fmt.Sscan(node.Text, &value); err != nil {
			t.Fatal(err)
		}
		return value
	case "true":
		return true
	case "false":
		return false
	case "array":
		values := make([]any, 0, len(node.Nodes))
		for _, child := range node.Nodes {
			values = append(values, decodePlistNode(t, child))
		}
		return values
	case "dict":
		if len(node.Nodes)%2 != 0 {
			t.Fatal("dictionary had an unmatched key")
		}
		values := make(map[string]any, len(node.Nodes)/2)
		for index := 0; index < len(node.Nodes); index += 2 {
			if node.Nodes[index].XMLName.Local != "key" {
				t.Fatalf("dictionary entry %d is not a key", index)
			}
			values[node.Nodes[index].Text] = decodePlistNode(t, node.Nodes[index+1])
		}
		return values
	default:
		t.Fatalf("unexpected plist node %q", node.XMLName.Local)
		return nil
	}
}

func dictionary(t *testing.T, value plistValueForTest) map[string]any {
	t.Helper()
	dictionary, ok := value.(map[string]any)
	if !ok {
		t.Fatalf("value %T is not a dictionary", value)
	}
	return dictionary
}

func payload(t *testing.T, values []any, payloadType string) map[string]any {
	t.Helper()
	for _, value := range values {
		dictionary := dictionary(t, value)
		if dictionary["PayloadType"] == payloadType {
			return dictionary
		}
	}
	t.Fatalf("payload %q not found", payloadType)
	return nil
}

func contains(values []any, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

// A real CA outlives the identities it issues, so the lifetime rather than the
// ceiling decides. Measured against a production MDM on 2026-09-04: an
// Intune-enrolled Mac's device certificate ran 2026-01-26 to 2027-01-25 while
// its issuing CA ran to 2028-09-15. Tying an identity to the CA's expiry would
// instead give every device in the fleet one shared expiry date.
func TestSCEPAuthorityIssuesAnIndependentLifetime(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	ca, caKey := certificateAuthority(t, now, now.Add(10*365*24*time.Hour))
	authority := SCEPAuthority{
		Certificate: ca, Root: ca,
		Key:           caKey,
		RenewalWindow: 30 * 24 * time.Hour,
		Now:           func() time.Time { return now },
		Challenges:    &singleUseChallenges{},
		Revocations:   &renewalAuthorizer{},
	}
	clientKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	csrBytes, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "managed-device"}}, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := x509.ParseCertificateRequest(csrBytes)
	if err != nil {
		t.Fatal(err)
	}

	issued, err := authority.issue(csr)
	if err != nil {
		t.Fatalf("issue() error = %v", err)
	}
	if want := now.Add(DefaultDeviceCertificateLifetime); !issued.NotAfter.Equal(want) {
		t.Errorf("issued NotAfter = %s, want %s", issued.NotAfter, want)
	}
	// The point of the change: the identity expires long before the CA does, so
	// no two devices share an expiry date and enrolment never stops fleet-wide.
	if !issued.NotAfter.Before(ca.NotAfter.Add(-authority.RenewalWindow)) {
		t.Errorf("issued NotAfter = %s, want well inside the CA ceiling %s", issued.NotAfter, ca.NotAfter.Add(-authority.RenewalWindow))
	}
	if len(issued.ExtKeyUsage) != 0 || len(issued.UnknownExtKeyUsage) != 0 {
		t.Errorf("issued extended key usage = %v/%v, want none", issued.ExtKeyUsage, issued.UnknownExtKeyUsage)
	}
	if issued.KeyUsage != x509.KeyUsageDigitalSignature|x509.KeyUsageKeyEncipherment {
		t.Errorf("issued key usage = %v, want digital signature and key encipherment", issued.KeyUsage)
	}

	// An explicit shorter lifetime still wins, and the ceiling still binds when
	// the CA is the nearer limit.
	authority.CertificateLifetime = 48 * time.Hour
	shortLived, err := authority.issue(csr)
	if err != nil {
		t.Fatalf("issue() with an explicit lifetime error = %v", err)
	}
	if want := now.Add(48 * time.Hour); !shortLived.NotAfter.Equal(want) {
		t.Errorf("explicit lifetime NotAfter = %s, want %s", shortLived.NotAfter, want)
	}
	authority.Certificate, authority.Key = certificateAuthority(t, now, now.Add(31*24*time.Hour))
	authority.CertificateLifetime = 365 * 24 * time.Hour
	capped, err := authority.issue(csr)
	if err != nil {
		t.Fatalf("issue() against a near-expiry CA error = %v", err)
	}
	if want := authority.Certificate.NotAfter.Add(-authority.RenewalWindow); !capped.NotAfter.Equal(want) {
		t.Errorf("capped NotAfter = %s, want the CA ceiling %s", capped.NotAfter, want)
	}
}
