package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// issuingOperatorCA is a synthetic two-tier certificate authority standing in
// for an operator's own: a root that states no path length, and the
// intermediate that signs what the operator submits.
type issuingOperatorCA struct {
	root, intermediate *x509.Certificate
	intermediateKey    *ecdsa.PrivateKey
}

func newIssuingOperatorCA(t *testing.T) issuingOperatorCA {
	t.Helper()
	now := time.Now()
	create := func(template, parent *x509.Certificate, public any, signer *ecdsa.PrivateKey) *x509.Certificate {
		t.Helper()
		der, err := x509.CreateCertificate(rand.Reader, template, parent, public, signer)
		if err != nil {
			t.Fatal(err)
		}
		certificate, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return certificate
	}
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	intermediateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const usage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "synthetic operator root"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: usage}
	root := create(rootTemplate, rootTemplate, &rootKey.PublicKey, rootKey)
	intermediateTemplate := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "synthetic operator issuing authority"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(5 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: usage}
	return issuingOperatorCA{root: root, intermediate: create(intermediateTemplate, root, &intermediateKey.PublicKey, rootKey), intermediateKey: intermediateKey}
}

// certify issues a certificate the way a certificate authority that honours a
// request does: it copies the requested extensions and adds none of its own.
func (ca issuingOperatorCA) certify(t *testing.T, subject pkix.Name, public any, requested []pkix.Extension) *x509.Certificate {
	t.Helper()
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: subject, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(3 * 365 * 24 * time.Hour), ExtraExtensions: requested}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.intermediate, public, ca.intermediateKey)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func writeOperatorCertificates(t *testing.T, path string, certificates ...*x509.Certificate) {
	t.Helper()
	var out bytes.Buffer
	for _, certificate := range certificates {
		if err := pem.Encode(&out, &pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
}

// requestOperatorIssuingCertificate runs mdm-issuing-request through the
// dispatcher and returns the parsed request it wrote.
func requestOperatorIssuingCertificate(t *testing.T, directory string) *x509.CertificateRequest {
	t.Helper()
	var stdout bytes.Buffer
	if err := run(t.Context(), []string{"mdm-issuing-request", directory}, &stdout); err != nil {
		t.Fatalf("mdm-issuing-request: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatal("mdm-issuing-request wrote to stdout")
	}
	raw, err := os.ReadFile(filepath.Join(directory, "issuing-request.pem")) // #nosec G304 -- synthetic request in the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE REQUEST" || len(bytes.TrimSpace(rest)) != 0 {
		t.Fatal("mdm-issuing-request did not write one PEM certificate request")
	}
	request, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || request.CheckSignature() != nil {
		t.Fatal("mdm-issuing-request wrote a request that does not verify")
	}
	return request
}

// installOperatorHierarchy takes a new directory from request to installed
// runtime material under the synthetic authority, and returns the runtime
// reference and the issuing certificate.
func installOperatorHierarchy(t *testing.T, ca issuingOperatorCA, directory string) (string, *x509.Certificate) {
	t.Helper()
	request := requestOperatorIssuingCertificate(t, directory)
	issuing := ca.certify(t, request.Subject, request.PublicKey, request.Extensions)
	certificatePath := directory + "-certificate.pem"
	chainPath := directory + "-chain.pem"
	writeOperatorCertificates(t, certificatePath, issuing)
	// Root first: the order an operator's export uses must not matter.
	writeOperatorCertificates(t, chainPath, ca.root, ca.intermediate)
	var stdout bytes.Buffer
	if err := run(t.Context(), []string{"mdm-issuing-install", directory, certificatePath, chainPath}, &stdout); err != nil {
		t.Fatalf("mdm-issuing-install: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatal("mdm-issuing-install wrote to stdout")
	}
	return filepath.Join(directory, "runtime.json"), issuing
}

func TestMDMIssuingRequestAndInstallUnderOperatorCA(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ca := newIssuingOperatorCA(t)

	// A certificate for another key is refused and leaves nothing to load.
	mismatched := filepath.Join(base, "mismatched")
	request := requestOperatorIssuingCertificate(t, mismatched)
	for _, name := range []string{"issuing-key.pem", "issuing-request.pem"} {
		info, err := os.Stat(filepath.Join(mismatched, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("%s is not a private regular file", name)
		}
	}
	if info, err := os.Stat(mismatched); err != nil || info.Mode().Perm() != 0700 {
		t.Fatal("issuing request directory is not private")
	}
	if err := run(t.Context(), []string{"mdm-issuing-request", mismatched}, &bytes.Buffer{}); err == nil {
		t.Fatal("mdm-issuing-request replaced an existing directory")
	}
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	writeOperatorCertificates(t, mismatched+"-certificate.pem", ca.certify(t, request.Subject, &otherKey.PublicKey, request.Extensions))
	writeOperatorCertificates(t, mismatched+"-chain.pem", ca.intermediate, ca.root)
	if err := run(t.Context(), []string{"mdm-issuing-install", mismatched, mismatched + "-certificate.pem", mismatched + "-chain.pem"}, &bytes.Buffer{}); err == nil {
		t.Fatal("mdm-issuing-install accepted a certificate for another key")
	}
	if _, err := os.Lstat(filepath.Join(mismatched, "runtime.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("refused install left runtime material behind")
	}

	directory := filepath.Join(base, "issuing")
	reference, issuing := installOperatorHierarchy(t, ca, directory)
	// The request asked for an issuing CA of path length zero that can serve
	// the SCEP transport, and the authority copied exactly that.
	const wantUsage = x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment
	if !issuing.IsCA || !issuing.BasicConstraintsValid || !issuing.MaxPathLenZero || issuing.KeyUsage != wantUsage {
		t.Fatalf("issuing request asked for CA=%t pathLengthZero=%t usage=%v", issuing.IsCA, issuing.MaxPathLenZero, issuing.KeyUsage)
	}
	env, err := os.ReadFile(filepath.Join(directory, "reference.env")) // #nosec G304 -- synthetic output in the test's temporary directory.
	if err != nil || string(env) != "BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE="+reference+"\nBREWMDM_MDM_SCEP_CA_SECRET_VERSION=1\n" {
		t.Fatalf("reference.env does not name the installed runtime material: %v", err)
	}
	if info, err := os.Stat(reference); err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		t.Fatal("runtime.json is not a private regular file")
	}
	authority, err := enrol.LoadAuthority(reference, "1", enrol.NewPostgresIdentityStore(nil))
	if err != nil {
		t.Fatalf("installed runtime material does not load: %v", err)
	}
	if !authority.Certificate.Equal(issuing) || !authority.Root.Equal(ca.root) {
		t.Fatal("installed runtime material does not hold the issued certificate under the operator root")
	}

	// A profile signed with it carries the whole chain and verifies to the
	// operator's root alone.
	payload := []byte("enrollment profile exact bytes")
	raw, err := (mdmEnrollmentSigner{authority}).Sign(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.root)
	if err := signed.VerifyWithChain(roots); err != nil {
		t.Fatalf("profile signature does not verify to the operator root: %v", err)
	}
	if !bytes.Equal(signed.Content, payload) || len(signed.Certificates) != 3 {
		t.Fatalf("profile signature carries %d certificates, want the issuing certificate, the intermediate and the root", len(signed.Certificates))
	}

	if err := run(t.Context(), []string{"mdm-issuing-install", directory, directory + "-certificate.pem", directory + "-chain.pem"}, &bytes.Buffer{}); err == nil {
		t.Fatal("mdm-issuing-install replaced installed runtime material")
	}
}

// mountedOperatorRuntime is one serving start of the MDM routes on the
// fixture database, reached only through an in-process transport.
type mountedOperatorRuntime struct {
	origin    string
	client    *http.Client
	authority *enrol.SCEPAuthority
	renewal   *enrol.IdentityRenewal
}

func mountOperatorRuntime(t *testing.T, pool *pgxpool.Pool) mountedOperatorRuntime {
	t.Helper()
	ctx := t.Context()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	manager, factory, err := mdmImportCrypto(ctx, process, pool)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := newMDMRuntime(process, pool, manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMRoutes(router, *routes); err != nil {
		t.Fatal(err)
	}
	origin := process.MDMDeviceOrigin()
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != origin {
			return nil, errors.New("unexpected mounted fixture origin")
		}
		out := httptest.NewRecorder()
		router.ServeHTTP(out, r)
		return out.Result(), nil
	})}
	mounted := routes.SCEP.(*mdmSCEPHandler)
	return mountedOperatorRuntime{origin: origin, client: client, authority: mounted.authority, renewal: mounted.renewal}
}

// operatorRuntimeDevice is a synthetic device holding one issued identity.
type operatorRuntimeDevice struct {
	udid                   string
	certificate            *x509.Certificate
	key                    crypto.PrivateKey
	connectURL, checkinURL string
}

func (device operatorRuntimeDevice) transport(runtime mountedOperatorRuntime) *protocol.Transport {
	return protocol.NewTransport(protocol.WithClient(runtime.client), protocol.WithSignMessage(), protocol.WithMDMURLs(device.connectURL, device.checkinURL),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) {
			return device.certificate, device.key, nil
		}))
}

// connectStatus polls the command queue as the device, signed with its
// identity, and returns the HTTP status the mounted runtime gave.
func (device operatorRuntimeDevice) connectStatus(t *testing.T, runtime mountedOperatorRuntime) int {
	t.Helper()
	body, err := plist.Marshal(map[string]any{"UDID": device.udid, "Status": "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	response, err := device.transport(runtime).DoReportResultsAndFetchNext(t.Context(), bytes.NewReader(body))
	if err != nil {
		t.Fatal("mounted Connect request failed")
	}
	defer func() { _ = response.Body.Close() }()
	status, reply := mountedHostResponse(t, response)
	clear(reply)
	return status
}

// enrolOperatorRuntimeDevice issues a host profile with the operator command,
// requires it to be signed by exactly the given chain, redeems its challenge
// over SCEP and completes Authenticate and TokenUpdate.
func enrolOperatorRuntimeDevice(t *testing.T, runtime mountedOperatorRuntime, directory, certificatePath, udid string, token []byte, chain []*x509.Certificate) operatorRuntimeDevice {
	t.Helper()
	output := filepath.Join(directory, udid+".mobileconfig")
	if err := issueHostRenewalFixtureProfile(t, certificatePath, output); err != nil {
		t.Fatalf("host profile issuance: %v", err)
	}
	raw, err := os.ReadFile(output) // #nosec G304 -- private synthetic CLI output in the test's temporary directory.
	if err != nil {
		t.Fatal(err)
	}
	defer clear(raw)
	installed, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal("CLI output was not a signed profile")
	}
	defer clear(installed.Content)
	if !enrol.VerifyProfile(enrol.Profile{Signed: raw, Payload: installed.Content}, chain, time.Now()) {
		t.Fatal("CLI profile was not signed by the mounted authority with its whole chain")
	}
	challenge, identityUUID := hostRenewalFixtureProfileIdentity(t, installed.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType    string
			ServerURL      string
			CheckInURL     string
			Topic          string
			PayloadContent struct{ URL string }
		}
	}
	if plist.Unmarshal(installed.Content, &profile) != nil {
		t.Fatal("could not decode the CLI profile")
	}
	device := operatorRuntimeDevice{udid: udid}
	var scepURL, topic string
	for _, item := range profile.PayloadContent {
		switch item.PayloadType {
		case "com.apple.mdm":
			device.connectURL, device.checkinURL, topic = item.ServerURL, item.CheckInURL, item.Topic
		case "com.apple.security.scep":
			scepURL = item.PayloadContent.URL
		}
	}
	if scepURL != runtime.origin+"/mdm/v1/scep" || device.connectURL != runtime.origin+"/mdm/v1/connect" || device.checkinURL != runtime.origin+"/mdm/v1/checkin" || topic == "" {
		t.Fatal("signed profile did not carry the fixture's mounted coordinates")
	}
	device.certificate, device.key = redeemMountedHostChallenge(t, runtime.client, scepURL, chain, challenge, identityUUID)
	for _, message := range []map[string]any{
		{"MessageType": "Authenticate", "UDID": udid, "Topic": topic},
		{"MessageType": "TokenUpdate", "UDID": udid, "Topic": topic, "PushMagic": "synthetic-operator-hierarchy", "Token": token},
	} {
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		response, err := device.transport(runtime).DoCheckIn(t.Context(), bytes.NewReader(body))
		if err != nil {
			t.Fatal("mounted check-in request failed")
		}
		status, reply := mountedHostResponse(t, response)
		_ = response.Body.Close()
		clear(reply)
		if status != http.StatusOK {
			t.Fatalf("mounted %v for %s: status=%d", message["MessageType"], udid, status)
		}
	}
	return device
}

// The server starts on runtime material installed under an operator's
// authority, a device enrols over SCEP with a profile signed to the operator's
// root, and a device enrolled under the earlier hierarchy keeps authenticating:
// the identity ledger admits a device, not the chain.
func TestMDMOperatorHierarchyMountedEnrolmentAfterHierarchyChange(t *testing.T) {
	h, directory, _, certificatePath := hostRenewalFixture(t)
	ca := newIssuingOperatorCA(t)
	operatorReference, issuing := installOperatorHierarchy(t, ca, filepath.Join(directory, "operator"))
	pool := h.ApplicationPool()

	// Serving start one: the hierarchy mdm-bootstrap made.
	bootstrapped := mountOperatorRuntime(t, pool)
	if bootstrapped.authority.Root.Equal(ca.root) {
		t.Fatal("fixture started on the operator hierarchy")
	}
	first := enrolOperatorRuntimeDevice(t, bootstrapped, directory, certificatePath, "operator-hierarchy-first", []byte{1, 2, 3},
		[]*x509.Certificate{bootstrapped.authority.Certificate, bootstrapped.authority.Root})
	if status := first.connectStatus(t, bootstrapped); status != http.StatusOK {
		t.Fatalf("device enrolled under the bootstrapped hierarchy: Connect status=%d", status)
	}

	// Serving start two: the same database, the issuing CA now under the
	// operator's authority.
	t.Setenv("BREWMDM_MDM_SCEP_CA_SECRET_REFERENCE", operatorReference)
	operator := mountOperatorRuntime(t, pool)
	chain := []*x509.Certificate{issuing, ca.intermediate, ca.root}
	if !operator.authority.Certificate.Equal(issuing) || !operator.authority.Root.Equal(ca.root) {
		t.Fatal("second start did not load the operator hierarchy")
	}
	response, err := operator.client.Get(operator.origin + "/mdm/v1/scep?operation=GetCACert")
	if err != nil {
		t.Fatal(err)
	}
	status, body := mountedHostResponse(t, response)
	_ = response.Body.Close()
	if status != http.StatusOK {
		t.Fatalf("GetCACert status=%d", status)
	}
	offered, err := pkcs7.Parse(body)
	if err != nil || len(offered.Certificates) != len(chain) {
		t.Fatalf("GetCACert did not return the issuing certificate and its chain: %v", err)
	}
	for n := range chain {
		if !offered.Certificates[n].Equal(chain[n]) {
			t.Fatalf("GetCACert certificate %d is %q, want %q", n, offered.Certificates[n].Subject.CommonName, chain[n].Subject.CommonName)
		}
	}

	// The identity issued under the earlier hierarchy still authenticates; a
	// certificate that was never issued does not.
	if status := first.connectStatus(t, operator); status != http.StatusOK {
		t.Fatalf("identity issued under the earlier hierarchy: Connect status=%d after the change", status)
	}
	strangerCertificate, strangerKey := runtimeUserTokenSigner(t)
	stranger := operatorRuntimeDevice{udid: first.udid, certificate: strangerCertificate, key: strangerKey, connectURL: first.connectURL, checkinURL: first.checkinURL}
	if status := stranger.connectStatus(t, operator); status == http.StatusOK {
		t.Fatal("a certificate that was never issued authenticated")
	}

	// A new device enrols under the operator hierarchy.
	second := enrolOperatorRuntimeDevice(t, operator, directory, certificatePath, "operator-hierarchy-second", []byte{4, 5, 6}, chain)
	roots := x509.NewCertPool()
	roots.AddCert(ca.root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(issuing)
	intermediates.AddCert(ca.intermediate)
	if _, err := second.certificate.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("device identity does not chain to the operator root: %v", err)
	}
	if status := second.connectStatus(t, operator); status != http.StatusOK {
		t.Fatalf("device enrolled under the operator hierarchy: Connect status=%d", status)
	}
}
