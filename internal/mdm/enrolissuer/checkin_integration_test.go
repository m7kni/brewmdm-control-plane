package enrolissuer

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

const fixtureTopic = "com.apple.mgmt.fixture-topic"

// ledgerVerifier admits a device as the server does: the message signature is
// checked, then the signer must be a live identity in the ledger.
type ledgerVerifier struct {
	signature  *mdm.SignatureVerifier
	identities *enrol.PostgresIdentityStore
}

func (verifier ledgerVerifier) VerifyRequest(request *http.Request, body []byte) (*x509.Certificate, error) {
	certificate, err := verifier.signature.VerifyRequest(request, body)
	if err != nil {
		return nil, err
	}
	if err := verifier.identities.AuthorizeIssuedCertificate(request.Context(), certificate); err != nil {
		if errors.Is(err, enrol.ErrIdentityRefused) {
			return nil, mdm.ErrInvalidMDMSignature
		}
		return nil, err
	}
	return certificate, nil
}

// deviceEndpoints serves the production check-in and connect handlers over
// the fixture's database.
func (f *databaseFixture) deviceEndpoints(t *testing.T) *httptest.Server {
	t.Helper()
	signature, err := mdm.NewSignatureVerifier(5 * time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	pool := f.h.ApplicationPool()
	verifier := ledgerVerifier{signature: signature, identities: f.identities}
	service := checkin.NewPostgresService(pool, nil)
	service.RequireIssuedIdentity()
	mux := http.NewServeMux()
	mux.Handle(mdm.CheckInPath, checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: service}))
	mux.Handle(mdm.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: verifier, Service: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true)}))
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server
}

// managedDevice is a device that signs its MDM messages with one identity.
type managedDevice struct {
	udid        string
	certificate *x509.Certificate
	transport   *protocol.Transport
}

func newManagedDevice(server *httptest.Server, udid string, certificate *x509.Certificate, key crypto.PrivateKey) managedDevice {
	return managedDevice{udid: udid, certificate: certificate, transport: protocol.NewTransport(
		protocol.WithClient(server.Client()), protocol.WithSignMessage(), protocol.WithMDMURLs(server.URL+mdm.ConnectPath, server.URL+mdm.CheckInPath),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }),
	)}
}

func (device managedDevice) send(t *testing.T, stage string, want int, message map[string]any, deliver func(context.Context, io.Reader) (*http.Response, error)) {
	t.Helper()
	message["UDID"] = device.udid
	body, err := plist.Marshal(message)
	if err != nil {
		t.Fatal(err)
	}
	response, err := deliver(t.Context(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != want {
		t.Fatalf("%s from %s = HTTP %d, want %d", stage, device.udid, response.StatusCode, want)
	}
}

func (device managedDevice) authenticate(t *testing.T, want int) {
	t.Helper()
	device.send(t, "Authenticate", want, map[string]any{"MessageType": "Authenticate", "Topic": fixtureTopic}, device.transport.DoCheckIn)
}

func (device managedDevice) tokenUpdate(t *testing.T, want int) {
	t.Helper()
	device.send(t, "TokenUpdate", want, map[string]any{"MessageType": "TokenUpdate", "Topic": fixtureTopic, "PushMagic": "synthetic-magic", "Token": []byte{1, 2, 3}}, device.transport.DoCheckIn)
}

func (device managedDevice) poll(t *testing.T, want int) {
	t.Helper()
	device.send(t, "command poll", want, map[string]any{"Status": "Idle"}, device.transport.DoReportResultsAndFetchNext)
}

func (device managedDevice) enrol(t *testing.T) {
	t.Helper()
	device.authenticate(t, http.StatusOK)
	device.tokenUpdate(t, http.StatusOK)
	device.poll(t, http.StatusOK)
}

// ledgerDeviceSide is the device SCEP endpoint over the real ledger.
func (f *databaseFixture) ledgerDeviceSide(t *testing.T) *deviceSide {
	t.Helper()
	device := newDeviceSide(t, f.relay)
	device.authority.Challenges, device.authority.Revocations, device.authority.Recorder = f.identities, f.identities, f.identities
	return device
}

// identity takes a new profile and redeems it over SCEP, whichever CA the
// profile was reserved for.
func (f *databaseFixture) identity(t *testing.T, device *deviceSide) *x509.Certificate {
	t.Helper()
	challenge, commonName := f.profile(t)
	return device.leaf(t, device.send(t, deviceRequest(t, device.key, commonName, challenge, nil)))
}

func (f *databaseFixture) recordedIssuer(t *testing.T, certificate *x509.Certificate) string {
	t.Helper()
	digest := sha256.Sum256(certificate.Raw)
	var issuer string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COALESCE(issuer_id::text,'built-in') FROM mdm_scep_identities WHERE certificate_sha256=$1 AND revoked_at IS NULL`, digest[:]).Scan(&issuer); err != nil {
		t.Fatal(err)
	}
	return issuer
}

// A device whose certificate came from the operator's CA is a managed device
// like any other: it authenticates and polls for commands. The CA may offer
// AES or only triple DES.
func TestExternalIdentityAuthenticatesAndPolls(t *testing.T) {
	for name, row := range map[string]struct {
		capabilities string
		reply        enrol.SCEPEnvelopeCipher
		wire         asn1.ObjectIdentifier
	}{
		"a CA with AES":             {aesCapabilities, enrol.SCEPEnvelopeAES128, wireAES128CBC},
		"a CA with only triple DES": {"POSTPKIOperation\nDES3\nSHA-512\nSHA-1\n", enrol.SCEPEnvelopeTripleDES, wireTripleDES},
	} {
		t.Run(name, func(t *testing.T) {
			f := newDatabaseFixture(t)
			f.bindReservations(t)
			f.ca.configure(func(ca *syntheticCA) { ca.capabilities, ca.replyCipher = row.capabilities, row.reply })
			issuer := f.activate(t)
			side, server := f.ledgerDeviceSide(t), f.deviceEndpoints(t)

			leaf := f.identity(t, side)
			if _, _, cipher, _ := f.ca.lastRequest(); !cipher.Equal(row.wire) {
				t.Fatalf("the request to the CA used cipher %v, want %v", cipher, row.wire)
			}
			if err := leaf.CheckSignatureFrom(f.pki.issuing); err != nil {
				t.Fatalf("the operator's CA did not issue the identity: %v", err)
			}
			if recorded := f.recordedIssuer(t, leaf); recorded != issuer.String() {
				t.Fatalf("identity recorded under %s, want %s", recorded, issuer)
			}
			device := newManagedDevice(server, "external-device", leaf, side.key)
			device.enrol(t)

			// The ledger admits the device, not the operator's CA: a certificate
			// from the same CA that BrewMDM never recorded is refused.
			unrecorded := certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: leaf.Subject.CommonName}, KeyUsage: x509.KeyUsageDigitalSignature}, f.pki.issuing, &side.key.PublicKey, f.pki.issuingKey)
			stranger := newManagedDevice(server, device.udid, unrecorded, side.key)
			stranger.poll(t, http.StatusBadRequest)
			stranger.authenticate(t, http.StatusBadRequest)
		})
	}
}

// Changing the issuer changes only where new identities come from. A device
// already enrolled, and one that holds its certificate but has not checked in
// yet, both keep working after an activation and after a deactivation.
func TestIssuedIdentitiesOutliveAnIssuerChange(t *testing.T) {
	f := newDatabaseFixture(t)
	f.bindReservations(t)
	side, server := f.ledgerDeviceSide(t), f.deviceEndpoints(t)
	pair := func(prefix, issuer string) (enrolled, waiting managedDevice) {
		t.Helper()
		enrolled = newManagedDevice(server, prefix+"-enrolled", f.identity(t, side), side.key)
		waiting = newManagedDevice(server, prefix+"-waiting", f.identity(t, side), side.key)
		for _, device := range []managedDevice{enrolled, waiting} {
			if recorded := f.recordedIssuer(t, device.certificate); recorded != issuer {
				t.Fatalf("%s is recorded under %s, want %s", device.udid, recorded, issuer)
			}
		}
		enrolled.enrol(t)
		return enrolled, waiting
	}
	stillWork := func(enrolled, waiting managedDevice) {
		t.Helper()
		enrolled.poll(t, http.StatusOK)
		enrolled.tokenUpdate(t, http.StatusOK)
		waiting.enrol(t)
	}

	builtInEnrolled, builtInWaiting := pair("built-in", "built-in")
	issuer := f.activate(t)
	stillWork(builtInEnrolled, builtInWaiting)

	externalEnrolled, externalWaiting := pair("external", issuer.String())
	retired, err := f.service.Deactivate(f.ctx, f.owner)
	if err != nil || uuid.MustParse(retired.ID) != issuer || retired.State != StateRetired {
		t.Fatalf("deactivation = %+v, %v", retired, err)
	}
	stillWork(externalEnrolled, externalWaiting)
	builtInEnrolled.poll(t, http.StatusOK)

	// New identities are back with the built-in CA.
	if recorded := f.recordedIssuer(t, f.identity(t, side)); recorded != "built-in" {
		t.Fatalf("an identity issued after deactivation is recorded under %s", recorded)
	}
}
