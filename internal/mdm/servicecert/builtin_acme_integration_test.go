package servicecert_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-chi/chi/v5"
	jose "github.com/go-jose/go-jose/v4"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/servicecert"
)

const fixtureACMEOrigin = "https://devices.example.test"
const fixtureACMEDirectory = fixtureACMEOrigin + "/mdm/v1/service-ca/acme/directory"
const fixtureACMESerial = "SERIALFIXTURE1"

// The fixture uses constructed Apple-shaped attestation evidence with the
// production MDM route mount, install queue, protocol store, signer and CRL.
func TestBuiltInServiceACMEIssuanceAndRemoval(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	client, attestation, issuer := newBuiltInServiceACMEFixture(t, f)
	device := f.enrol(t, "service-acme-channel", "macos", "Mac", "macOS")
	identifier, command := deliverBuiltInServiceACME(t, f, device, "service-acme-first")

	client.register(t)
	order := client.newOrder(t, identifier, http.StatusCreated)
	challenge := client.challenge(t, order)
	if challenge.Type != "device-attest-01" || challenge.Status != "pending" || challenge.Token == "" {
		t.Fatal("order did not request Apple device attestation")
	}
	deviceKey := newServiceACMEKey(t)
	client.post(t, challenge.URL, attestation.evidence(t, deviceKey, fixtureACMESerial, challenge.Token), http.StatusOK)
	result := client.post(t, order.Finalize, serviceACMEFixtureCSR(t, deviceKey), http.StatusOK)
	var issued serviceACMEFixtureOrder
	decodeServiceACMEFixture(t, result, &issued)
	if issued.Status != "valid" || issued.Certificate == "" {
		t.Fatal("finalised ACME order did not publish a certificate URL")
	}
	leaf := issuedServiceACMELeaf(t, client.post(t, issued.Certificate, nil, http.StatusOK), issuer, deviceKey, device)
	client.newOrder(t, identifier, http.StatusBadRequest)
	client.post(t, order.Finalize, serviceACMEFixtureCSR(t, deviceKey), http.StatusBadRequest)
	f.result(t, device, command, "Acknowledged")

	if list := serviceACMEFixtureCRL(t, client.handler, leaf, issuer); len(list.RevokedCertificateEntries) != 0 {
		t.Fatal("newly issued service leaf is already revoked")
	}
	disableServiceACMEFixtureDevice(t, f, device)
	f.reconcile(t)
	list := serviceACMEFixtureCRL(t, client.handler, leaf, issuer)
	if len(list.RevokedCertificateEntries) != 1 || list.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.SerialNumber) != 0 {
		t.Fatal("published CRL does not contain the removed device's leaf")
	}
}

func TestBuiltInServiceACMERefusesInvalidAuthority(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	client, attestation, _ := newBuiltInServiceACMEFixture(t, f)
	device := f.enrol(t, "service-acme-refusal", "macos", "Mac", "macOS")
	identifier, _ := deliverBuiltInServiceACME(t, f, device, "service-acme-refusal")
	initialNonce := client.nonce
	client.register(t)
	client.nonce = initialNonce
	replay := client.post(t, client.account, nil, http.StatusBadRequest)
	if !bytes.Contains(replay.Body.Bytes(), []byte("badNonce")) {
		t.Fatal("reused nonce was refused for the wrong reason")
	}
	client.newOrder(t, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), http.StatusBadRequest)
	order := client.newOrder(t, identifier, http.StatusCreated)
	challenge := client.challenge(t, order)
	deviceKey := newServiceACMEKey(t)
	client.post(t, order.Finalize, serviceACMEFixtureCSR(t, deviceKey), http.StatusBadRequest)
	client.post(t, challenge.URL, attestation.evidence(t, deviceKey, "FOREIGNFIXTURE1", challenge.Token), http.StatusForbidden)
	client.post(t, challenge.URL, attestation.evidence(t, deviceKey, fixtureACMESerial, "stale-fixture-token"), http.StatusForbidden)
	if state := client.challenge(t, order); state.Status != "pending" {
		t.Fatal("refused attestation authorised the order")
	}
	client.post(t, challenge.URL, attestation.evidence(t, deviceKey, fixtureACMESerial, challenge.Token), http.StatusOK)
	client.post(t, order.Finalize, serviceACMEFixtureCSR(t, newServiceACMEKey(t)), http.StatusBadRequest)

	disableServiceACMEFixtureDevice(t, f, device)
	client.post(t, order.Finalize, serviceACMEFixtureCSR(t, deviceKey), http.StatusBadRequest)
	var leaves int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, "SELECT count(*) FROM mdm_service_ca_issued_certificates").Scan(&leaves); err != nil || leaves != 0 {
		t.Fatalf("a refused request recorded a leaf: count=%d, err=%v", leaves, err)
	}
}

func newBuiltInServiceACMEFixture(t *testing.T, f *fixture) (*serviceACMEFixtureClient, serviceAttestationFixture, *x509.Certificate) {
	t.Helper()
	// A second checkout for either the issuer or its encrypted key while
	// finalising an order would exhaust this pool and fail the mounted request.
	config := f.h.ApplicationPool().Config()
	config.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	custody := serviceACMEFixtureCustody(t, f, pool)
	ca, err := servicecert.NewBuiltInCA(pool, custody, f.service.Limits(), fixtureACMEOrigin)
	if err != nil {
		t.Fatal(err)
	}
	f.service.UseBuiltInCA(ca)
	issuer, _ := activateServiceCA(t, f, ca, time.Time{})
	attestation := newServiceAttestationFixture(t)
	if err := ca.UseFixtureACMEAttestationRoot(custody, attestation.root); err != nil {
		t.Fatal(err)
	}
	return mountServiceACMEFixture(t, ca), attestation, issuer
}

func serviceACMEFixtureCustody(t *testing.T, f *fixture, pool *pgxpool.Pool) *brewcrypto.InstanceDEKManager {
	t.Helper()
	var instance string
	if err := pool.QueryRow(f.ctx, "SELECT instance_id FROM brewmdm_instance_identity WHERE singleton").Scan(&instance); err != nil {
		t.Fatal(err)
	}
	material := make([]byte, brewcrypto.KeyBytes)
	if _, err := rand.Read(material); err != nil {
		t.Fatal(err)
	}
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: material})
	if err != nil {
		t.Fatal(err)
	}
	custody, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := custody.Prepare(f.ctx); err != nil {
		t.Fatal(err)
	}
	return custody
}

func deliverBuiltInServiceACME(t *testing.T, f *fixture, device uuid.UUID, slug string) (identifier, command string) {
	t.Helper()
	config := acmeConfiguration()
	config.BuiltIn, config.CAURL, config.KeySize = true, "", 256
	saved, err := f.service.Save(f.ctx, f.owner, slug, servicecert.Input{Settings: config, RecoveryBoundaryAcknowledged: true})
	if err != nil || saved.ChallengeConfigured || saved.Settings.CAURL != fixtureACMEDirectory {
		t.Fatalf("save built-in ACME: %v", err)
	}
	if _, err := f.service.Deliver(f.ctx, f.owner, slug, device.String(), false); err != nil {
		t.Fatal(err)
	}
	command, payload := f.deliverACME(t, device)
	identifier, ok := payload["ClientIdentifier"].(string)
	if !ok || identifier == "" || payload["DirectoryURL"] != fixtureACMEDirectory || payload["Attest"] != true || payload["HardwareBound"] != true {
		t.Fatal("ACME profile is missing its per-delivery identifier or attestation settings")
	}
	return identifier, command
}

type serviceACMEFixtureClient struct {
	handler        http.Handler
	key            *ecdsa.PrivateKey
	nonce, account string
	directory      struct{ NewNonce, NewAccount, NewOrder string }
}

type serviceACMEFixtureOrder struct {
	Status, Finalize, Certificate string
	Authorizations                []string
}

type serviceACMEFixtureChallenge struct {
	Type, Status, Token, URL string
}

func mountServiceACMEFixture(t *testing.T, ca *servicecert.BuiltInCA) *serviceACMEFixtureClient {
	t.Helper()
	router := chi.NewRouter()
	missing := http.HandlerFunc(http.NotFound)
	err := httpapi.MountMDMRoutes(router, httpapi.MDMRoutesConfig{CheckIn: missing, Connect: missing, SCEP: missing, ServiceCA: ca})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := httpapi.ComposeDeviceHostGate(router, fixtureACMEOrigin, "")
	if err != nil {
		t.Fatal(err)
	}
	client := &serviceACMEFixtureClient{handler: handler, key: newServiceACMEKey(t)}
	decodeServiceACMEFixture(t, client.request(t, http.MethodGet, fixtureACMEDirectory, "", http.StatusOK), &client.directory)
	if client.directory.NewAccount == "" || client.directory.NewOrder == "" || client.directory.NewNonce == "" {
		t.Fatal("incomplete ACME directory")
	}
	client.request(t, http.MethodHead, client.directory.NewNonce, "", http.StatusOK)
	if client.nonce == "" {
		t.Fatal("ACME server did not provide a replay nonce")
	}
	return client
}

func (c *serviceACMEFixtureClient) request(t *testing.T, method, url, body string, want int) *httptest.ResponseRecorder {
	t.Helper()
	if !strings.HasPrefix(url, fixtureACMEOrigin+"/") {
		t.Fatal("ACME response went outside the configured device origin")
	}
	result := httptest.NewRecorder()
	request := httptest.NewRequest(method, url, strings.NewReader(body))
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/jose+json")
	}
	c.handler.ServeHTTP(result, request)
	if result.Code != want {
		t.Fatalf("%s %s got %d, want %d", method, request.URL.Path, result.Code, want)
	}
	c.nonce = result.Header().Get("Replay-Nonce")
	return result
}

func (c *serviceACMEFixtureClient) post(t *testing.T, url string, payload any, status int) *httptest.ResponseRecorder {
	t.Helper()
	options := (&jose.SignerOptions{EmbedJWK: c.account == ""}).WithHeader("nonce", c.nonce).WithHeader("url", url)
	if c.account != "" {
		options.WithHeader("kid", c.account)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: c.key}, options)
	if err != nil {
		t.Fatal(err)
	}
	// POST-as-GET signs an empty payload. A nil slice omits the JWS payload field.
	raw := []byte{}
	if payload != nil {
		raw, err = json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
	}
	message, err := signer.Sign(raw)
	if err != nil {
		t.Fatal(err)
	}
	return c.request(t, http.MethodPost, url, message.FullSerialize(), status)
}

func (c *serviceACMEFixtureClient) register(t *testing.T) {
	t.Helper()
	c.account = c.post(t, c.directory.NewAccount, map[string]any{}, http.StatusCreated).Header().Get("Location")
	if c.account == "" {
		t.Fatal("missing ACME account URL")
	}
}

func (c *serviceACMEFixtureClient) newOrder(t *testing.T, identifier string, status int) serviceACMEFixtureOrder {
	t.Helper()
	body := map[string]any{"identifiers": []map[string]string{{"type": "permanent-identifier", "value": identifier}}}
	response := c.post(t, c.directory.NewOrder, body, status)
	var order serviceACMEFixtureOrder
	if status == http.StatusCreated {
		decodeServiceACMEFixture(t, response, &order)
		if order.Status != "pending" || len(order.Authorizations) != 1 || order.Finalize == "" {
			t.Fatal("invalid pending order")
		}
	}
	return order
}

func (c *serviceACMEFixtureClient) challenge(t *testing.T, order serviceACMEFixtureOrder) serviceACMEFixtureChallenge {
	t.Helper()
	var az struct{ Challenges []serviceACMEFixtureChallenge }
	decodeServiceACMEFixture(t, c.post(t, order.Authorizations[0], nil, http.StatusOK), &az)
	if len(az.Challenges) != 1 || az.Challenges[0].URL == "" {
		t.Fatal("missing attestation challenge")
	}
	return az.Challenges[0]
}

func decodeServiceACMEFixture(t *testing.T, response *httptest.ResponseRecorder, dest any) {
	t.Helper()
	if err := json.Unmarshal(response.Body.Bytes(), dest); err != nil {
		t.Fatalf("invalid ACME response: %v", err)
	}
}

type serviceAttestationFixture struct {
	root, intermediate *x509.Certificate
	intermediateKey    *rsa.PrivateKey
}

func newServiceAttestationFixture(t *testing.T) serviceAttestationFixture {
	t.Helper()
	rootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Fixture Enterprise Attestation Root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true,
		IsCA: true, KeyUsage: x509.KeyUsageCertSign,
	}
	root := serviceFixtureCertificate(t, template, template, &rootKey.PublicKey, rootKey)
	template.SerialNumber = big.NewInt(2)
	template.Subject.CommonName = "Fixture device attestation issuer"
	intermediate := serviceFixtureCertificate(t, template, root, &key.PublicKey, rootKey)
	return serviceAttestationFixture{root: root, intermediate: intermediate, intermediateKey: key}
}

func (f serviceAttestationFixture) evidence(t *testing.T, key *ecdsa.PrivateKey, serial, challengeToken string) map[string]string {
	t.Helper()
	now := time.Now()
	nonce := sha256.Sum256([]byte(challengeToken))
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 9, 1}, Value: []byte(serial)},
			{Id: asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 8, 11, 1}, Value: nonce[:]},
		},
	}
	leaf := serviceFixtureCertificate(t, template, f.intermediate, &key.PublicKey, f.intermediateKey)
	object, err := cbor.Marshal(map[string]any{"fmt": "apple", "attStmt": map[string]any{"x5c": [][]byte{leaf.Raw, f.intermediate.Raw}}})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"attObj": base64.RawURLEncoding.EncodeToString(object)}
}

func newServiceACMEKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func serviceACMEFixtureCSR(t *testing.T, key *ecdsa.PrivateKey) map[string]string {
	t.Helper()
	template := &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Ignored CSR name"}, DNSNames: []string{"ignored.example.test"},
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"csr": base64.RawURLEncoding.EncodeToString(der)}
}

func issuedServiceACMELeaf(t *testing.T, response *httptest.ResponseRecorder, issuer *x509.Certificate, key *ecdsa.PrivateKey, device uuid.UUID) *x509.Certificate {
	t.Helper()
	block, tail := pem.Decode(response.Body.Bytes())
	chain, rest := pem.Decode(tail)
	if response.Header().Get("Content-Type") != "application/pem-certificate-chain" || block == nil || chain == nil ||
		len(bytes.TrimSpace(rest)) != 0 || !bytes.Equal(chain.Bytes, issuer.Raw) {
		t.Fatal("certificate response did not contain the leaf followed by its issuer")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil || leaf.CheckSignatureFrom(issuer) != nil || !key.PublicKey.Equal(leaf.PublicKey) {
		t.Fatal("leaf does not match the service CA or the attested key")
	}
	if leaf.Subject.CommonName != "mac-"+fixtureACMESerial || len(leaf.DNSNames) != 1 ||
		leaf.DNSNames[0] != device.String()+".devices.example.test" || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatal("service leaf did not follow the Owner's subject and client-auth policy")
	}
	return leaf
}

func disableServiceACMEFixtureDevice(t *testing.T, f *fixture, device uuid.UUID) {
	t.Helper()
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE mdm_enrolments SET enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, device); err != nil {
		t.Fatal(err)
	}
}

func serviceACMEFixtureCRL(t *testing.T, handler http.Handler, leaf, issuer *x509.Certificate) *x509.RevocationList {
	t.Helper()
	if len(leaf.CRLDistributionPoints) != 1 {
		t.Fatal("expected one CRL distribution point in the service leaf")
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, leaf.CRLDistributionPoints[0], nil))
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/pkix-crl" {
		t.Fatal("service CRL distribution point was not reachable")
	}
	list, err := x509.ParseRevocationList(response.Body.Bytes())
	if err != nil || list.CheckSignatureFrom(issuer) != nil {
		t.Fatal("the issuing CA did not sign the published CRL")
	}
	return list
}
