package enrolissuer

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
)

// serialBytesMaximum is the longest certificate serial number X.509 allows
// (RFC 5280, on the serial number field).
const serialBytesMaximum = 20

// Relay signs device enrolment requests through the active issuer's CA. It is
// the external half of the SCEP handler (enrol.ExternalIssuance) and tells the
// profile reservation which issuer a new profile is for
// (enrol.ExternalReserver).
type Relay struct {
	service  *Service
	recorder Recorder
	// slots bounds simultaneous upstream requests, so a CA that hangs cannot
	// tie up the server.
	slots chan struct{}

	mu    sync.Mutex
	known map[uuid.UUID]knownAuthority
}

type knownAuthority struct {
	authority authority
	readAt    time.Time
}

var (
	_ enrol.ExternalIssuance = (*Relay)(nil)
	_ enrol.ExternalReserver = (*Relay)(nil)
	_ enrol.LeafSigner       = operatorCA{}
)

// Relay builds the relay of this service.
func (service *Service) Relay(recorder Recorder) (*Relay, error) {
	if service == nil || recorder == nil {
		return nil, errors.New("enrolment issuer service and recorder are required")
	}
	return &Relay{
		service: service, recorder: recorder,
		slots: make(chan struct{}, service.limits.UpstreamConcurrentRequests),
		known: map[uuid.UUID]knownAuthority{},
	}, nil
}

// ActiveExternalIssuer answers the active issuer and its CA challenge for one
// profile reservation.
func (relay *Relay) ActiveExternalIssuer(ctx context.Context, tx pgx.Tx) (enrol.ExternalReservation, bool, error) {
	issuer, active, err := relay.service.store.ActiveForReservation(ctx, tx)
	if err != nil || !active {
		return enrol.ExternalReservation{}, false, err
	}
	connection, err := relay.service.openInTx(ctx, tx, issuer)
	if err != nil {
		return enrol.ExternalReservation{}, false, err
	}
	return enrol.ExternalReservation{IssuerID: issuer.ID, CAChallenge: connection.Challenge}, true, nil
}

// Admit reports whether token is a live external token. It makes no outbound
// call, so a request that is not admitted never reaches the CA.
func (relay *Relay) Admit(ctx context.Context, token string) (bool, error) {
	if !enrol.ExternalToken(token) {
		return false, nil
	}
	_, live, err := relay.service.store.TokenIssuer(ctx, sha256.Sum256([]byte(token)))
	return live, err
}

func refusal(outcome string) error { return &enrol.ExternalRefusal{Outcome: outcome} }

// Issue relays one admitted request. Nothing is sent to the CA until the
// request has passed the allow-list, a request slot is free and the token's
// attempt has been claimed.
func (relay *Relay) Issue(ctx context.Context, token string, request *x509.CertificateRequest) (enrol.ExternalIssued, error) {
	if !enrol.ExternalRequestAllowed(token, request) {
		return enrol.ExternalIssued{}, refusal(enrol.ExternalOutcomeRequest)
	}
	select {
	case relay.slots <- struct{}{}:
		defer func() { <-relay.slots }()
	default:
		return enrol.ExternalIssued{}, refusal(enrol.ExternalOutcomeInterval)
	}
	service := relay.service
	digest := sha256.Sum256([]byte(token))
	issuer, live, err := service.store.TokenIssuer(ctx, digest)
	if err != nil {
		return enrol.ExternalIssued{}, err
	}
	if !live {
		return enrol.ExternalIssued{}, refusal(enrol.ExternalOutcomeRequest)
	}
	claimed, err := service.store.ClaimAttempt(ctx, digest, time.Duration(service.limits.TokenAttemptIntervalSeconds)*time.Second) // #nosec G115 -- the limits reader keeps it below MaxInt32.
	if err != nil {
		return enrol.ExternalIssued{}, err
	}
	if !claimed {
		return enrol.ExternalIssued{}, refusal(enrol.ExternalOutcomeInterval)
	}
	certificate, err := operatorCA{relay: relay, issuer: issuer}.Sign(ctx, request)
	var failure *Failure
	if errors.As(err, &failure) {
		relay.forget(issuer.ID)
		relay.settle(ctx, func(ctx context.Context) error { return service.store.RecordFailure(ctx, issuer.ID, failure.Code) })
		return enrol.ExternalIssued{}, refusal(failure.Code)
	}
	if err != nil {
		return enrol.ExternalIssued{}, err
	}
	relay.settle(ctx, func(ctx context.Context) error {
		return service.store.RecordIssued(ctx, issuer.ID, certificate.NotAfter.Sub(certificate.NotBefore))
	})
	return enrol.ExternalIssued{IssuerID: issuer.ID, Certificate: certificate}, nil
}

// operatorCA is the enrol.LeafSigner of one external issuer: the operator's
// own CA, reached through the relay.
type operatorCA struct {
	relay  *Relay
	issuer Issuer
}

// Sign makes the upstream calls and checks the certificate that comes back.
// Its error is a *Failure when the CA or its certificate is at fault.
func (signer operatorCA) Sign(ctx context.Context, request *x509.CertificateRequest) (*x509.Certificate, error) {
	relay, issuer := signer.relay, signer.issuer
	service := relay.service
	anchor, err := storedTrust(issuer)
	if err != nil {
		return nil, err
	}
	connection, err := service.open(ctx, issuer)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, service.timeout())
	defer cancel()
	ca, err := relay.authority(ctx, issuer.ID, connection, anchor)
	if err != nil {
		return nil, err
	}
	returned, err := service.upstream.enrol(ctx, connection, ca, request)
	if err != nil {
		return nil, err
	}
	leaf, code := relay.check(anchor, ca, returned, request)
	if code == "" {
		return leaf, nil
	}
	// The CA issued something BrewMDM will not deliver: the certificate for
	// the device's key when there is one, otherwise whatever end-entity
	// certificates the reply carried.
	if leaf != nil {
		relay.unrecorded(ctx, issuer.ID, leaf, UnrecordedRefused)
		return nil, fail(code)
	}
	for _, certificate := range returned {
		if !certificate.IsCA {
			relay.unrecorded(ctx, issuer.ID, certificate, UnrecordedRefused)
		}
	}
	return nil, fail(code)
}

// authority answers the CA's capabilities and trusted certificates, read
// again once the cached copy is older than the limit.
func (relay *Relay) authority(ctx context.Context, issuer uuid.UUID, connection Connection, anchor trust) (authority, error) {
	service := relay.service
	now := service.now()
	relay.mu.Lock()
	known, ok := relay.known[issuer]
	relay.mu.Unlock()
	if ok && now.Sub(known.readAt) < time.Duration(service.limits.CACertificateCacheSeconds)*time.Second && !now.Before(known.readAt) { // #nosec G115 -- the limits reader keeps it below MaxInt32.
		return known.authority, nil
	}
	read, err := service.upstream.discover(ctx, connection, anchor)
	if err != nil {
		return authority{}, err
	}
	relay.mu.Lock()
	relay.known[issuer] = knownAuthority{authority: read, readAt: now}
	relay.mu.Unlock()
	return read, nil
}

func (relay *Relay) forget(issuer uuid.UUID) {
	relay.mu.Lock()
	delete(relay.known, issuer)
	relay.mu.Unlock()
}

// check applies BrewMDM's own rules to what the CA returned. The CA is the
// operator's, but BrewMDM decides what it hands to a device: the certificate
// must carry the device's key, be an end-entity certificate usable for
// signatures, chain to the uploaded anchor, be valid now and last long enough
// to be worth enrolling with. A refusal still answers the certificate issued
// for the device's key, when there is one, so it can be noted for revocation.
func (relay *Relay) check(anchor trust, ca authority, returned []*x509.Certificate, request *x509.CertificateRequest) (*x509.Certificate, string) {
	service := relay.service
	requested, ok := request.PublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, CodeLeafKey
	}
	var leaf *x509.Certificate
	for _, certificate := range returned {
		if key, ok := certificate.PublicKey.(*rsa.PublicKey); ok && key.Equal(requested) {
			leaf = certificate
			break
		}
	}
	if leaf == nil {
		return nil, CodeLeafKey
	}
	if uint64(len(leaf.Raw)) > service.limits.CertificateBytes || leaf.IsCA || (leaf.KeyUsage != 0 && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0) ||
		leaf.SerialNumber == nil || leaf.SerialNumber.Sign() <= 0 || len(leaf.SerialNumber.Bytes()) > serialBytesMaximum {
		return leaf, CodeLeafShape
	}
	now := service.now()
	skew := time.Duration(service.limits.LeafClockSkewSeconds) * time.Second                                                                 // #nosec G115 -- the limits reader keeps it below MaxInt32.
	if now.Add(skew).Before(leaf.NotBefore) || leaf.NotAfter.Sub(now) < time.Duration(service.limits.LeafLifetimeDaysMinimum)*24*time.Hour { // #nosec G115 -- the limits reader keeps it below MaxInt32.
		return leaf, CodeLeafValidity
	}
	at := now
	if at.Before(leaf.NotBefore) {
		at = leaf.NotBefore
	}
	links := append(append([]*x509.Certificate(nil), returned...), ca.certificates...)
	if !anchor.chains(leaf, links, at) {
		return leaf, CodeLeafChain
	}
	return leaf, ""
}

// Record consumes the token and records the certificate. A certificate that
// is not recorded is never delivered, and is noted so the Owner can revoke it.
func (relay *Relay) Record(ctx context.Context, token string, issued enrol.ExternalIssued) (bool, error) {
	accepted, err := relay.recorder.ConsumeAndRecordExternal(ctx, token, issued.IssuerID, issued.Certificate)
	if err != nil || !accepted {
		relay.unrecorded(ctx, issued.IssuerID, issued.Certificate, UnrecordedRecordFailed)
	}
	return accepted, err
}

// Abandon notes a certificate that was issued but will not be delivered.
func (relay *Relay) Abandon(ctx context.Context, issued enrol.ExternalIssued) {
	relay.unrecorded(ctx, issued.IssuerID, issued.Certificate, UnrecordedRecordFailed)
}

// serialBytes is a certificate's serial number, or one zero byte when it is
// outside what the record can hold: the fingerprint alone then identifies it.
func serialBytes(certificate *x509.Certificate) []byte {
	serial := certificate.SerialNumber.Bytes()
	if len(serial) == 0 || len(serial) > serialBytesMaximum {
		return []byte{0}
	}
	return serial
}

func (relay *Relay) unrecorded(ctx context.Context, issuer uuid.UUID, certificate *x509.Certificate, cause string) {
	if certificate == nil || certificate.SerialNumber == nil {
		return
	}
	leaf := UnrecordedLeaf{IssuerID: issuer, SHA256: sha256.Sum256(certificate.Raw), Serial: serialBytes(certificate), NotAfter: certificate.NotAfter, Cause: cause}
	relay.settle(ctx, func(ctx context.Context) error { return relay.service.store.NoteUnrecorded(ctx, leaf) })
}

// settle writes a fact about a finished upstream exchange. The device may
// already have gone away, so the write does not share the request's
// cancellation. A failed write loses a health or revocation note, never an
// identity, so it does not fail the request.
func (relay *Relay) settle(ctx context.Context, write func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), relay.service.timeout())
	defer cancel()
	_ = write(ctx)
}
