package enrolissuer

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/smallstep/scep"
)

// What is on the wire to the CA, by object identifier.
var (
	wireAES128CBC = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 2}
	wireTripleDES = asn1.ObjectIdentifier{1, 2, 840, 113549, 3, 7}
	wireSHA256    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	wireSHA512    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}
)

// builtInChallenges is the built-in path's challenge store. It knows no
// challenge, so anything that reaches it is refused, and it remembers what
// reached it.
type builtInChallenges struct{ seen []string }

func (challenges *builtInChallenges) Consume(_ context.Context, challenge string) (bool, error) {
	challenges.seen = append(challenges.seen, challenge)
	return false, nil
}

type noRenewals struct{}

func (noRenewals) AuthorizeCertificate(context.Context, *x509.Certificate) error {
	return errors.New("no identity to renew")
}

// deviceSide is an enrolling device and the SCEP endpoint it talks to: the
// production handler, with the relay as its external path.
type deviceSide struct {
	authority   enrol.SCEPAuthority
	challenges  *builtInChallenges
	key         *rsa.PrivateKey
	certificate *x509.Certificate
}

func newDeviceSide(t *testing.T, relay *Relay) *deviceSide {
	t.Helper()
	builtInKey, key := testKey(t, keyBuiltIn), testKey(t, keyDevice)
	builtIn := certify(t, authorityTemplate("Built-in device CA"), nil, &builtInKey.PublicKey, builtInKey)
	challenges := &builtInChallenges{}
	return &deviceSide{
		authority: enrol.SCEPAuthority{
			Certificate: builtIn, Root: builtIn, Key: builtInKey, RenewalWindow: 24 * time.Hour,
			Challenges: challenges, Revocations: noRenewals{}, External: relay,
		},
		challenges: challenges, key: key,
		certificate: certify(t, &x509.Certificate{Subject: pkix.Name{CommonName: "enrolling device"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment}, nil, &key.PublicKey, key),
	}
}

// send posts one PKCSReq to the device endpoint, as a device would.
func (device *deviceSide) send(t *testing.T, request *x509.CertificateRequest) *httptest.ResponseRecorder {
	t.Helper()
	message, err := scep.NewCSRRequest(request, &scep.PKIMessage{
		MessageType: scep.PKCSReq, Recipients: []*x509.Certificate{device.authority.Certificate},
		SignerCert: device.certificate, SignerKey: device.key,
	})
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	device.authority.ServeHTTP(response, httptest.NewRequest(http.MethodPost, "https://mdm.example.test/mdm/v1/scep?operation=PKIOperation", bytes.NewReader(message.Raw)))
	return response
}

// enrol sends a request for the device's own key with the given token.
func (device *deviceSide) enrol(t *testing.T, token string) (*x509.CertificateRequest, *httptest.ResponseRecorder) {
	t.Helper()
	request := deviceRequest(t, device.key, token, testChallenge, nil)
	return request, device.send(t, request)
}

// leaf reads a reply as the device does: it must be signed by the endpoint the
// device enrolled with, and it decrypts with the device's key.
func (device *deviceSide) leaf(t *testing.T, response *httptest.ResponseRecorder) *x509.Certificate {
	t.Helper()
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/x-pki-message" {
		t.Fatalf("reply = %d %q %q", response.Code, response.Header().Get("Content-Type"), response.Body.String())
	}
	message, err := scep.ParsePKIMessage(response.Body.Bytes(), scep.WithCACerts([]*x509.Certificate{device.authority.Certificate}))
	if err != nil {
		t.Fatalf("the reply is not signed by the device endpoint: %v", err)
	}
	if message.MessageType != scep.CertRep || message.CertRepMessage == nil || message.PKIStatus != scep.SUCCESS {
		t.Fatalf("reply type = %q", message.MessageType)
	}
	if err := message.DecryptPKIEnvelope(device.certificate, device.key); err != nil {
		t.Fatal(err)
	}
	return message.Certificate
}

// refused checks a refusal: the status, no certificate and nothing of the
// CA's or the Owner's in what the device is told.
func refused(t *testing.T, response *httptest.ResponseRecorder, status int) {
	t.Helper()
	body := response.Body.String()
	if response.Code != status || strings.Contains(body, upstreamDetailCanary) || strings.Contains(body, testChallenge) || response.Header().Get("Content-Type") == "application/x-pki-message" {
		t.Fatalf("refusal = %d %q, want %d", response.Code, body, status)
	}
}

// A device that holds an external token gets a certificate from the
// operator's CA through the endpoint it already talks to. The CA sees the
// device's request unchanged; the device sees a reply from BrewMDM.
func TestRelayIssuesThroughTheOperatorCA(t *testing.T) {
	t.Parallel()
	for name, row := range map[string]struct {
		capabilities string
		registration bool
		replyCipher  enrol.SCEPEnvelopeCipher
		cipher       asn1.ObjectIdentifier
		digest       asn1.ObjectIdentifier
	}{
		"a CA with AES and SHA-256":            {aesCapabilities, false, enrol.SCEPEnvelopeAES128, wireAES128CBC, wireSHA256},
		"a CA with triple DES and SHA-512":     {"POSTPKIOperation\nDES3\nSHA-512\nSHA-1\n", false, enrol.SCEPEnvelopeTripleDES, wireTripleDES, wireSHA512},
		"a CA that names the standard set":     {"SCEPStandard\n", false, enrol.SCEPEnvelopeAES128, wireAES128CBC, wireSHA256},
		"a CA behind a registration authority": {aesCapabilities, true, enrol.SCEPEnvelopeAES128, wireAES128CBC, wireSHA256},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, row.capabilities)
			f.ca.configure(func(ca *syntheticCA) {
				ca.replyCipher = row.replyCipher
				if row.registration {
					ca.registrationKey = testKey(t, keyRegistration)
					ca.registration = certify(t, &x509.Certificate{
						Subject: pkix.Name{CommonName: "Operator registration authority"}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
					}, f.pki.issuing, &ca.registrationKey.PublicKey, f.pki.issuingKey)
				}
			})
			active := f.activate(t)
			device := newDeviceSide(t, f.relay)
			token := f.store.reserve(t)
			// Activation already read the CA's capabilities and certificates.
			tested := f.ca.total()

			request, response := device.enrol(t, token)
			leaf := device.leaf(t, response)
			key, ok := leaf.PublicKey.(*rsa.PublicKey)
			if !ok || !key.Equal(&device.key.PublicKey) || leaf.CheckSignatureFrom(f.pki.issuing) != nil || leaf.Subject.CommonName != token {
				t.Fatalf("leaf subject = %q issuer = %q", leaf.Subject, leaf.Issuer)
			}
			forwarded, challenge, cipher, digest := f.ca.lastRequest()
			if !bytes.Equal(forwarded, request.Raw) || challenge != testChallenge {
				t.Fatal("the CA did not get the device's request unchanged, with its own challenge")
			}
			if !cipher.Equal(row.cipher) || !digest.Equal(row.digest) {
				t.Fatalf("request to the CA used cipher %v and digest %v", cipher, digest)
			}
			if len(f.store.recorded) != 1 || !f.store.recorded[0].Equal(leaf) || !f.store.token(token).consumed || len(f.store.unrecorded) != 0 {
				t.Fatalf("recorded = %d, unrecorded = %d", len(f.store.recorded), len(f.store.unrecorded))
			}
			health := f.store.activeHealth()
			if health.LastIssuedAt.IsZero() || health.LastIssuedLifetime != leaf.NotAfter.Sub(leaf.NotBefore) || health.ConsecutiveFailures != 0 || f.store.active.ID.String() != active.ID {
				t.Fatalf("health = %+v", health)
			}
			if len(device.challenges.seen) != 0 {
				t.Fatalf("an external token reached the built-in challenge store: %q", device.challenges.seen)
			}
			if operations, _ := f.ca.seen(); len(operations) != tested+3 || operations[tested+2] != "PKIOperation" {
				t.Fatalf("operations = %v", operations)
			}

			// The token is spent: the same device asking again reaches no CA.
			_, again := device.enrol(t, token)
			refused(t, again, http.StatusForbidden)
			if f.ca.total() != tested+3 || len(f.store.recorded) != 1 {
				t.Fatalf("a spent token made %d calls to the CA", f.ca.total()-tested-3)
			}

			// A second enrolment reuses what is known about the CA.
			second := f.store.reserve(t)
			_, response = device.enrol(t, second)
			if other := device.leaf(t, response); other.Equal(leaf) || len(f.store.recorded) != 2 {
				t.Fatalf("second enrolment recorded %d certificates", len(f.store.recorded))
			}
			if f.ca.total() != tested+4 || f.ca.count("PKIOperation") != 2 {
				operations, _ := f.ca.seen()
				t.Fatalf("operations = %v", operations)
			}
		})
	}
}

// Whatever goes wrong at the CA, the device gets no certificate, the token
// stays unspent and the Owner can see why. A certificate the CA issued but
// BrewMDM refused is noted so it can be revoked.
func TestRelayRefusesWhatTheCAReturns(t *testing.T) {
	t.Parallel()
	for mode, row := range map[string]struct {
		cause      string
		operations int
		unrecorded int
	}{
		"status":             {CodeHTTPStatus, 0, 0},
		"pending":            {CodePending, 1, 0},
		"failure":            {CodeRejected, 1, 0},
		"garbage":            {CodeBadReply, 1, 0},
		"oversize":           {CodeBadReply, 1, 0},
		"stranger-signed":    {CodeBadReply, 1, 0},
		"wrong-nonce":        {CodeBadReply, 1, 0},
		"wrong-transaction":  {CodeBadReply, 1, 0},
		"wrong-key":          {CodeLeafKey, 1, 1},
		"ca-leaf":            {CodeLeafShape, 1, 1},
		"no-signature-usage": {CodeLeafShape, 1, 1},
		"short-lived":        {CodeLeafValidity, 1, 1},
		"not-yet-valid":      {CodeLeafValidity, 1, 1},
		"expired":            {CodeLeafValidity, 1, 1},
		"foreign-issuer":     {CodeLeafChain, 1, 1},
	} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, aesCapabilities)
			f.activate(t)
			device := newDeviceSide(t, f.relay)
			token := f.store.reserve(t)
			f.ca.set(mode)

			_, response := device.enrol(t, token)
			refused(t, response, http.StatusServiceUnavailable)
			if f.ca.count("PKIOperation") != row.operations {
				t.Fatalf("certificate requests = %d", f.ca.count("PKIOperation"))
			}
			health := f.store.activeHealth()
			if health.LastFailureCause != row.cause || health.ConsecutiveFailures != 1 || health.LastFailureAt.IsZero() || !health.LastIssuedAt.IsZero() {
				t.Fatalf("health = %+v, want cause %q", health, row.cause)
			}
			if len(f.store.recorded) != 0 || f.store.token(token).consumed || len(device.challenges.seen) != 0 {
				t.Fatal("a refused certificate was recorded, spent the token or fell back to the built-in CA")
			}
			if len(f.store.unrecorded) != row.unrecorded {
				t.Fatalf("unrecorded = %+v", f.store.unrecorded)
			}
			for _, leaf := range f.store.unrecorded {
				if leaf.Cause != UnrecordedRefused || leaf.IssuerID != f.store.active.ID || len(leaf.Serial) == 0 || leaf.NotAfter.IsZero() || leaf.SHA256 == [32]byte{} {
					t.Fatalf("unrecorded leaf = %+v", leaf)
				}
			}
		})
	}
}

// One token gets one attempt at the CA an interval, so a device that retries
// cannot make BrewMDM hammer the CA; after the interval the same token works.
func TestRelayLimitsAttemptsPerToken(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	f.activate(t)
	device := newDeviceSide(t, f.relay)
	token := f.store.reserve(t)
	clock := time.Now()
	f.store.mu.Lock()
	f.store.now = func() time.Time { return clock }
	f.store.mu.Unlock()

	f.ca.set("pending")
	_, response := device.enrol(t, token)
	refused(t, response, http.StatusServiceUnavailable)
	f.ca.set("")
	calls := f.ca.total()

	_, response = device.enrol(t, token)
	refused(t, response, http.StatusTooManyRequests)
	if f.ca.total() != calls || len(f.store.recorded) != 0 {
		t.Fatalf("a retry inside the interval made %d calls to the CA", f.ca.total()-calls)
	}

	clock = clock.Add(time.Duration(testLimits(t).TokenAttemptIntervalSeconds) * time.Second) // #nosec G115 -- the limits reader keeps it below MaxInt32.
	_, response = device.enrol(t, token)
	leaf := device.leaf(t, response)
	if len(f.store.recorded) != 1 || !f.store.recorded[0].Equal(leaf) || f.store.activeHealth().ConsecutiveFailures != 0 {
		t.Fatalf("recorded = %d, health = %+v", len(f.store.recorded), f.store.activeHealth())
	}
}

// Nothing reaches the CA unless the request holds a live token and asks only
// for what the profile told the device to ask for.
func TestRelayReachesNoCAWithoutALiveTokenAndAnAllowedRequest(t *testing.T) {
	t.Parallel()
	for name, row := range map[string]struct {
		arrange func(*testing.T, *fixture, string)
		change  func(*x509.CertificateRequest)
		status  int
		builtIn int
	}{
		"a token that was never reserved": {
			arrange: func(_ *testing.T, f *fixture, token string) { delete(f.store.tokens, sha256Of(token)) },
			status:  http.StatusForbidden, builtIn: 1,
		},
		"a token that has expired": {
			arrange: func(_ *testing.T, f *fixture, token string) {
				f.store.token(token).expires = time.Now().Add(-time.Second)
			},
			status: http.StatusForbidden, builtIn: 1,
		},
		"a token whose issuer was deactivated": {
			arrange: func(t *testing.T, f *fixture, _ string) {
				if _, err := f.service.Deactivate(context.Background(), testOwner); err != nil {
					t.Fatal(err)
				}
			},
			status: http.StatusForbidden, builtIn: 1,
		},
		"a request for a DNS name": {
			change: func(request *x509.CertificateRequest) { request.DNSNames = []string{"mdm.example.test"} },
			status: http.StatusForbidden,
		},
		"a request for an email address": {
			change: func(request *x509.CertificateRequest) { request.EmailAddresses = []string{"owner@example.com"} },
			status: http.StatusForbidden,
		},
		"a request with a longer subject": {
			change: func(request *x509.CertificateRequest) { request.Subject.Organization = []string{"Example"} },
			status: http.StatusForbidden,
		},
		"every upstream slot in use": {
			arrange: func(_ *testing.T, f *fixture, _ string) {
				for range cap(f.relay.slots) {
					f.relay.slots <- struct{}{}
				}
			},
			status: http.StatusTooManyRequests,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t, aesCapabilities)
			f.activate(t)
			device := newDeviceSide(t, f.relay)
			token := f.store.reserve(t)
			calls := f.ca.total()
			if row.arrange != nil {
				row.arrange(t, f, token)
			}
			response := device.send(t, deviceRequest(t, device.key, token, testChallenge, row.change))
			refused(t, response, row.status)
			if f.ca.total() != calls {
				operations, _ := f.ca.seen()
				t.Fatalf("the CA was reached: %v", operations)
			}
			if len(device.challenges.seen) != row.builtIn || len(f.store.recorded) != 0 || len(f.store.unrecorded) != 0 {
				t.Fatalf("built-in challenges = %q, recorded = %d", device.challenges.seen, len(f.store.recorded))
			}
			// A refusal before the CA costs the token nothing.
			if live := f.store.tokens[sha256Of(token)]; live != nil && (live.consumed || !live.attemptedAt.IsZero()) {
				t.Fatalf("token = %+v", live)
			}
		})
	}
}

// A certificate that cannot be recorded is never delivered: the ledger is what
// lets BrewMDM recognise the device later.
func TestRelayDeliversNothingItCouldNotRecord(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	f.activate(t)
	device := newDeviceSide(t, f.relay)
	token := f.store.reserve(t)
	f.store.recordErr = errors.New("ledger unavailable")

	_, response := device.enrol(t, token)
	refused(t, response, http.StatusServiceUnavailable)
	if f.ca.issuedCount() != 1 || len(f.store.recorded) != 0 || f.store.token(token).consumed {
		t.Fatalf("issued = %d, recorded = %d", f.ca.issuedCount(), len(f.store.recorded))
	}
	if len(f.store.unrecorded) != 1 || f.store.unrecorded[0].Cause != UnrecordedRecordFailed || f.store.unrecorded[0].IssuerID != f.store.active.ID {
		t.Fatalf("unrecorded = %+v", f.store.unrecorded)
	}
}

// Requests that carry no external token keep using the built-in path.
func TestRelayLeavesBuiltInRequestsAlone(t *testing.T) {
	t.Parallel()
	f := newFixture(t, aesCapabilities)
	f.activate(t)
	device := newDeviceSide(t, f.relay)
	calls := f.ca.total()
	response := device.send(t, deviceRequest(t, device.key, "BrewMDM Device", "a-built-in-challenge", nil))
	refused(t, response, http.StatusForbidden)
	if len(device.challenges.seen) != 1 || device.challenges.seen[0] != "a-built-in-challenge" || f.ca.total() != calls {
		t.Fatalf("built-in challenges = %q, CA calls = %d", device.challenges.seen, f.ca.total()-calls)
	}
}
