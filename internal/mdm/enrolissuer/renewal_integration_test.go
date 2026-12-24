package enrolissuer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"

	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
)

const day = 24 * time.Hour

// builtInProfileSigner signs profiles as the built-in CA, as production does.
type builtInProfileSigner struct{ side *deviceSide }

func (signer builtInProfileSigner) Sign(_ context.Context, payload []byte) ([]byte, error) {
	signed, err := pkcs7.NewSignedData(payload)
	if err != nil {
		return nil, err
	}
	signed.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	chain := signer.side.authority.SigningChain()
	if err := signed.AddSignerChain(chain[0], signer.side.authority.Key, chain[1:], pkcs7.SignerInfoConfig{}); err != nil {
		return nil, err
	}
	return signed.Finish()
}

// renewalFixture is the server's renewal path over the real database: the
// production identity store, check-in service, command queue, sweep and relay,
// with a synthetic operator CA.
type renewalFixture struct {
	*databaseFixture
	side    *deviceSide
	server  *httptest.Server
	renewal *enrol.IdentityRenewal
}

func newRenewalFixture(t *testing.T) *renewalFixture {
	t.Helper()
	f := newDatabaseFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var instance string
	must(pool.QueryRow(f.ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&instance))
	wrapping := sha256.Sum256([]byte("synthetic renewal fixture wrapping"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	must(err)
	manager, err := brewcrypto.NewInstanceDEKManager(instance, brewcrypto.NewEnvelopeStore(pool), keys, rand.Reader)
	must(err)
	must(manager.Prepare(f.ctx))
	factory, err := brewcrypto.NewTxCipherFactory(instance, keys)
	must(err)
	credentials, err := ade.NewCredentialPreparation(pool, factory, instance)
	must(err)
	verifier, err := machineinfo.NewVerifier()
	must(err)
	core, err := adebridge.NewBridgeCore(credentials, verifier)
	must(err)
	f.identities, err = enrol.NewADEIdentityStore(pool, core, credentials)
	must(err)
	f.relay, err = f.service.Relay(f.identities)
	must(err)
	f.bindReservations(t)
	escrow, err := checkin.NewEscrowPreparation(pool, factory, instance)
	must(err)
	service, err := checkin.NewADEPostgresService(pool, core, credentials, escrow)
	must(err)
	signature, err := mdm.NewSignatureVerifier(5 * time.Minute)
	must(err)

	out := &renewalFixture{databaseFixture: f, side: f.ledgerDeviceSide(t)}
	out.renewal = enrol.NewIdentityRenewal(pool, &out.side.authority, builtInProfileSigner{out.side}, nil)
	devices := ledgerVerifier{signature: signature, identities: f.identities}
	mux := http.NewServeMux()
	mux.Handle(mdm.CheckInPath, checkin.NewHandler(checkin.HandlerConfig{Verifier: devices, Service: service}))
	mux.Handle(mdm.ConnectPath, command.NewHandler(command.HandlerConfig{Verifier: devices,
		Service: command.NewPostgresQueue(pool).WithRequireIssuedIdentity(true).WithSecretMaterialiser(out.renewal)}))
	out.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
		defer cancel()
		mux.ServeHTTP(w, r.WithContext(ctx))
	}))
	t.Cleanup(out.server.Close)
	return out
}

// request sends one SCEP message to the device endpoint, signed by signer with
// the device's key.
func (f *renewalFixture) request(t *testing.T, kind scep.MessageType, signer *x509.Certificate, commonName, challenge string) *httptest.ResponseRecorder {
	t.Helper()
	message, err := scep.NewCSRRequest(deviceRequest(t, f.side.key, commonName, challenge, nil), &scep.PKIMessage{
		MessageType: kind, Recipients: []*x509.Certificate{f.side.authority.Certificate}, SignerCert: signer, SignerKey: f.side.key,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	f.side.authority.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(message.Raw)))
	return response
}

func (f *renewalFixture) redeem(t *testing.T, challenge, commonName string) *x509.Certificate {
	t.Helper()
	return f.side.leaf(t, f.request(t, scep.PKCSReq, f.side.certificate, commonName, challenge))
}

// enrolled is a managed device with the profile it was given at enrolment.
type enrolled struct {
	managedDevice
	profile []byte
}

// enrolDevice issues a profile as production does, keeps its renewal template,
// and takes a device through SCEP, Authenticate and TokenUpdate. The profile
// may only install profiles, so that nothing but a renewal is queued.
func (f *renewalFixture) enrolDevice(t *testing.T, udid string) enrolled {
	t.Helper()
	var profile enrol.Profile
	if err := pgx.BeginFunc(f.ctx, f.h.ApplicationPool(), func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(f.ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		issuance, lineage, err := enrol.ReserveProfileIssuance(f.ctx, tx, 3, now)
		if err != nil {
			return err
		}
		config := profileConfig(t, issuance)
		if profile, err = enrol.Generate(f.ctx, config, payloadSigner{}); err != nil {
			return err
		}
		return enrol.RetainRenewalProfile(f.ctx, tx, lineage, config)
	}); err != nil {
		t.Fatal(err)
	}
	challenge, commonName := scepPayload(t, profile.Payload)
	device := enrolled{newManagedDevice(f.server, udid, f.redeem(t, challenge, commonName), f.side.key), profile.Payload}
	device.authenticate(t, http.StatusOK)
	device.tokenUpdate(t, http.StatusOK)
	return device
}

// age makes the ledger hold the device's identity as issued that much earlier.
// Its expiry is the certificate's own and does not move.
func (f *renewalFixture) age(t *testing.T, device enrolled, by time.Duration) {
	t.Helper()
	digest := sha256.Sum256(device.certificate.Raw)
	f.exec(t, `UPDATE mdm_scep_identities SET issued_at=issued_at-make_interval(secs=>$2) WHERE certificate_sha256=$1`, digest[:], by.Seconds())
}

func (f *renewalFixture) sweep(t *testing.T) {
	t.Helper()
	if err := f.renewal.Sweep(f.ctx); err != nil {
		t.Fatal(err)
	}
}

// queued counts the replacements queued for the device's current identity.
func (f *renewalFixture) queued(t *testing.T, device enrolled) int {
	t.Helper()
	digest := sha256.Sum256(device.certificate.Raw)
	return f.scalar(t, `SELECT count(*) FROM mdm_identity_renewal_attempts WHERE predecessor_sha256=$1`, digest[:])
}

// nextCommand polls for a command and answers the reply's body.
func (device enrolled) nextCommand(t *testing.T) []byte {
	t.Helper()
	body, err := plist.Marshal(map[string]any{"UDID": device.udid, "Status": "Idle"})
	if err != nil {
		t.Fatal(err)
	}
	response, err := device.transport.DoReportResultsAndFetchNext(t.Context(), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	reply, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("command poll from %s = HTTP %d, %v", device.udid, response.StatusCode, err)
	}
	return reply
}

// offered polls for the replacement profile and answers its content. The device
// must accept the profile as an update of the one it has.
func (f *renewalFixture) offered(t *testing.T, device enrolled) []byte {
	t.Helper()
	var offer struct {
		Command struct {
			RequestType string
			Payload     []byte
		}
	}
	if body := device.nextCommand(t); plist.Unmarshal(body, &offer) != nil || offer.Command.RequestType != "InstallProfile" {
		t.Fatalf("%s was sent no replacement profile (%d bytes)", device.udid, len(body))
	}
	signed, err := pkcs7.Parse(offer.Command.Payload)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: offer.Command.Payload, Payload: signed.Content}, f.side.authority.SigningChain(), time.Now()) {
		t.Fatalf("the replacement profile is not signed by the built-in CA: %v", err)
	}
	if err := enrol.CheckReplacement(device.profile, signed.Content); err != nil {
		t.Fatalf("the device would refuse the replacement profile: %v", err)
	}
	return signed.Content
}

// adopt moves the device to the successor. The earlier identity works until the
// successor authenticates, and from then on only the successor is accepted.
func (f *renewalFixture) adopt(t *testing.T, device enrolled, successor *x509.Certificate, profile []byte) enrolled {
	t.Helper()
	next := enrolled{newManagedDevice(f.server, device.udid, successor, f.side.key), profile}
	device.tokenUpdate(t, http.StatusOK)
	next.authenticate(t, http.StatusOK)
	next.poll(t, http.StatusOK)
	device.poll(t, http.StatusBadRequest)
	before, after := sha256.Sum256(device.certificate.Raw), sha256.Sum256(successor.Raw)
	if f.scalar(t, `SELECT count(*) FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_identity_renewal_attempts r ON r.enrolment_id=e.id AND r.successor_sha256=a.certificate_sha256
 JOIN mdm_scep_identities old ON old.certificate_sha256=r.predecessor_sha256 AND old.revoked_at IS NOT NULL
 WHERE e.device_channel_id=$1 AND e.enabled AND r.predecessor_sha256=$2 AND a.certificate_sha256=$3`, device.udid, before[:], after[:]) != 1 {
		t.Fatalf("%s: the successor did not supersede the earlier identity on the same enrolment", device.udid)
	}
	return next
}

// Renewals follow the issuer that is active when the profile is delivered. One
// device moves from the built-in CA to the operator's, on to the operator's
// next configuration with its new challenge, and back to the built-in CA after
// deactivation. It stays the same enrolment throughout.
func TestIdentityRenewalFollowsTheActiveIssuer(t *testing.T) {
	f := newRenewalFixture(t)
	f.side.authority.CertificateLifetime = 30 * day
	device := f.enrolDevice(t, "renewing-device")
	f.side.authority.CertificateLifetime = 0
	f.age(t, device, 31*day)
	external := func(content []byte, wantChallenge string) string {
		t.Helper()
		challenge, token := scepPayload(t, content)
		if challenge != wantChallenge || !enrol.ExternalToken(token) {
			t.Fatalf("the replacement does not have the external shape: carries the CA challenge %t, token subject %t", challenge == wantChallenge, enrol.ExternalToken(token))
		}
		return token
	}

	// Built-in to external.
	first := f.activate(t)
	f.ca.configure(func(ca *syntheticCA) { ca.lifetime = 60 * day })
	f.sweep(t)
	content := f.offered(t, device)
	token := external(content, testChallenge)
	successor := f.redeem(t, testChallenge, token)
	if err := successor.CheckSignatureFrom(f.pki.issuing); err != nil {
		t.Fatalf("the successor is not from the operator's CA: %v", err)
	}
	if recorded := f.recordedIssuer(t, successor); recorded != first.String() {
		t.Fatalf("the successor is recorded under %s, want %s", recorded, first)
	}
	facts := 0
	for _, fact := range f.facts(t, first) {
		if fact.event == "mdm.enrolment.external-identity-issued" {
			facts++
		}
	}
	if facts != 1 {
		t.Fatalf("issuance facts = %d, want 1", facts)
	}
	refused(t, f.request(t, scep.PKCSReq, f.side.certificate, token, testChallenge), http.StatusForbidden)
	device = f.adopt(t, device, successor, content)

	// To the operator's next configuration. The new challenge needs escaping in
	// a profile, and nothing is known yet about the lifetime it will give.
	const rotated = "rotated <operator> & challenge"
	draft := f.input()
	draft.Challenge = rotated
	if _, err := f.service.SaveDraft(f.ctx, f.owner, draft); err != nil {
		t.Fatal(err)
	}
	result, view, err := f.service.Activate(f.ctx, f.owner)
	if err != nil || result != ResultOK || view.ID == first.String() {
		t.Fatalf("second activation = %q, %+v, %v", result, view, err)
	}
	second := uuid.MustParse(view.ID)
	f.ca.configure(func(ca *syntheticCA) { ca.accepts, ca.lifetime = rotated, 61*day })
	f.age(t, device, 61*day)
	f.sweep(t)
	content = f.offered(t, device)
	successor = f.redeem(t, rotated, external(content, rotated))
	if recorded := f.recordedIssuer(t, successor); recorded != second.String() {
		t.Fatalf("the successor is recorded under %s, want %s", recorded, second)
	}
	device = f.adopt(t, device, successor, content)

	// Back to the built-in CA.
	if _, err := f.service.Deactivate(f.ctx, f.owner); err != nil {
		t.Fatal(err)
	}
	issued := f.ca.issuedCount()
	f.age(t, device, 62*day)
	f.sweep(t)
	content = f.offered(t, device)
	challenge, commonName := scepPayload(t, content)
	if len(challenge) != 43 || enrol.ExternalToken(commonName) {
		t.Fatal("after deactivation the replacement is not for the built-in CA")
	}
	successor = f.redeem(t, challenge, commonName)
	if recorded := f.recordedIssuer(t, successor); recorded != "built-in" || f.ca.issuedCount() != issued {
		t.Fatalf("after deactivation the successor is recorded under %s, and the operator's CA issued %d more", recorded, f.ca.issuedCount()-issued)
	}
	f.adopt(t, device, successor, content)
}

// A CA whose certificates run for less than the renewal window would make every
// identity due the moment it is issued. The sweep waits for half of the
// identity's life, and asks for nothing while the CA could not extend it.
func TestIdentityRenewalWithAShortLivedIssuer(t *testing.T) {
	f := newRenewalFixture(t)
	f.side.authority.CertificateLifetime = 80 * day
	builtIn := f.enrolDevice(t, "eighty-days-left")
	f.side.authority.CertificateLifetime = 0
	f.age(t, builtIn, 100*day)
	f.activate(t)
	f.ca.configure(func(ca *syntheticCA) { ca.lifetime = 60 * day })
	external := f.enrolDevice(t, "sixty-day-identity")
	expect := func(stage string, builtInWant, externalWant int) {
		t.Helper()
		f.sweep(t)
		if got := f.queued(t, builtIn); got != builtInWant {
			t.Fatalf("%s: replacements for the identity with eighty days left = %d, want %d", stage, got, builtInWant)
		}
		if got := f.queued(t, external); got != externalWant {
			t.Fatalf("%s: replacements for the sixty-day identity = %d, want %d", stage, got, externalWant)
		}
	}
	expect("on the first day", 0, 0)
	f.age(t, external, 55*day)
	expect("before half of its life", 0, 0)
	f.age(t, external, 10*day)
	expect("after half of its life", 0, 1)

	// The CA starts to give longer certificates, which the next one shows.
	f.ca.configure(func(ca *syntheticCA) { ca.lifetime = 120 * day })
	f.enrolDevice(t, "longer-identity")
	expect("once the CA can extend it", 1, 1)
}

// A device whose certificate came from the operator's CA cannot renew it by
// itself at BrewMDM's endpoint, which would sign with the built-in CA. The two
// CAs share a root here, so the chain alone would let the request in. A
// built-in identity still renews that way.
func TestExternalIdentityCannotRenewItself(t *testing.T) {
	f := newRenewalFixture(t)
	f.side.authority.Certificate = certify(t, authorityTemplate("Built-in device CA"), f.pki.issuing, &f.side.authority.Key.PublicKey, f.pki.issuingKey)
	f.side.authority.Intermediates, f.side.authority.Root = []*x509.Certificate{f.pki.issuing}, f.pki.root
	f.side.authority.CertificateLifetime = 30 * day
	builtIn := f.enrolDevice(t, "built-in-identity")
	f.side.authority.CertificateLifetime = 0
	f.activate(t)
	external := f.enrolDevice(t, "external-identity")
	identities := f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`)

	refused(t, f.request(t, scep.RenewalReq, external.certificate, external.certificate.Subject.CommonName, ""), http.StatusForbidden)
	if got := f.scalar(t, `SELECT count(*) FROM mdm_scep_identities`); got != identities {
		t.Fatalf("a refused renewal left %d more identities", got-identities)
	}
	external.poll(t, http.StatusOK)

	if response := f.request(t, scep.RenewalReq, builtIn.certificate, builtIn.certificate.Subject.CommonName, ""); response.Code != http.StatusOK {
		t.Fatalf("a built-in identity renewing itself = HTTP %d, want 200", response.Code)
	}
}
