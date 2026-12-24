package enrol

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"net/http"
	"sync/atomic"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/smallstep/scep"
)

// LeafSigner turns an admitted device request into an identity certificate.
// The built-in signer is SCEPAuthority; an external issuer signs through the
// operator's CA.
type LeafSigner interface {
	Sign(ctx context.Context, request *x509.CertificateRequest) (*x509.Certificate, error)
}

var _ LeafSigner = SCEPAuthority{}

// Sign issues from the built-in CA.
func (authority SCEPAuthority) Sign(_ context.Context, request *x509.CertificateRequest) (*x509.Certificate, error) {
	return authority.issue(request)
}

// externalTokenLength is the length of the one-time token of an external
// reservation: 16 random bytes as lowercase hexadecimal. It rides in the
// subject common name, because the SCEP challenge field of the signed request
// carries the CA's own challenge.
const externalTokenLength = 32

// ExternalToken reports whether value has the shape of an external token. The
// shape decides nothing: the token must still be a live reservation.
func ExternalToken(value string) bool {
	if len(value) != externalTokenLength {
		return false
	}
	for _, character := range []byte(value) {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}

// ExternalReservation names the external issuer one profile is reserved for,
// with the CA challenge its SCEP payload carries.
type ExternalReservation struct {
	IssuerID    uuid.UUID
	CAChallenge string
}

// ExternalReserver answers, inside the reservation transaction, the external
// issuer that new SCEP identities come from. It holds the issuer against a
// concurrent activation until the reservation commits.
type ExternalReserver interface {
	ActiveExternalIssuer(ctx context.Context, tx pgx.Tx) (ExternalReservation, bool, error)
}

var boundExternalReserver atomic.Pointer[ExternalReserver]

// BindExternalReserver is called once by composition, before any listener
// starts. Until it is, every reservation uses the built-in issuers.
func BindExternalReserver(reserver ExternalReserver) {
	if reserver == nil {
		boundExternalReserver.Store(nil)
		return
	}
	boundExternalReserver.Store(&reserver)
}

func externalReserver() ExternalReserver {
	if bound := boundExternalReserver.Load(); bound != nil {
		return *bound
	}
	return nil
}

// ExternalIssued is a certificate the operator's CA issued for one token and
// BrewMDM has checked but not yet recorded.
type ExternalIssued struct {
	IssuerID    uuid.UUID
	Certificate *x509.Certificate
}

// ExternalIssuance relays an admitted request to the operator's CA. SCEPAuthority
// keeps the device-facing SCEP transport: it decrypts the request and signs the
// reply with the built-in issuing certificate.
type ExternalIssuance interface {
	// Admit reports whether token is an unconsumed, unexpired token reserved
	// for an issuer that is still active. It makes no outbound call.
	Admit(ctx context.Context, token string) (bool, error)
	// Issue applies the request allow-list, claims the upstream attempt, asks
	// the CA to sign and checks the certificate it returns. A refusal is an
	// *ExternalRefusal.
	Issue(ctx context.Context, token string, request *x509.CertificateRequest) (ExternalIssued, error)
	// Record consumes the token and records the certificate in the identity
	// ledger in one transaction. A certificate that cannot be recorded is
	// noted for revocation at the CA.
	Record(ctx context.Context, token string, issued ExternalIssued) (bool, error)
	// Abandon notes a certificate that was issued but will not be delivered.
	Abandon(ctx context.Context, issued ExternalIssued)
}

// ExternalRefusal is why the external path refused one request. Outcome is
// from a closed set: "request" (outside the allow-list), "interval" (a second
// attempt too soon), or an upstream outcome ExternalUpstreamCause knows.
type ExternalRefusal struct{ Outcome string }

func (refusal *ExternalRefusal) Error() string { return "external SCEP issuance refused" }

const (
	ExternalOutcomeRequest  = "request"
	ExternalOutcomeInterval = "interval"
)

var oidCommonName = asn1.ObjectIdentifier{2, 5, 4, 3}
var oidKeyUsageExtension = asn1.ObjectIdentifier{2, 5, 29, 15}

// ExternalRequestAllowed is the request allow-list of the external path: the
// subject is exactly one common name equal to the token, and the request asks
// for no subject alternative name and no extension other than key usage. An
// enrolling device therefore cannot ask the operator's CA for names it should
// not have.
func ExternalRequestAllowed(token string, request *x509.CertificateRequest) bool {
	if request == nil || !ExternalToken(token) || len(request.Subject.Names) != 1 || !request.Subject.Names[0].Type.Equal(oidCommonName) {
		return false
	}
	if name, ok := request.Subject.Names[0].Value.(string); !ok || name != token || request.Subject.CommonName != token {
		return false
	}
	if len(request.DNSNames) != 0 || len(request.EmailAddresses) != 0 || len(request.IPAddresses) != 0 || len(request.URIs) != 0 {
		return false
	}
	for _, extension := range request.Extensions {
		if !extension.Id.Equal(oidKeyUsageExtension) {
			return false
		}
	}
	return true
}

// relayExternal serves a PKCSReq whose subject common name is a live external
// token. It reports false, having written nothing, when the request is not for
// the external path; the caller then continues on the challenge password.
func (authority SCEPAuthority) relayExternal(response http.ResponseWriter, request *http.Request, message *scep.PKIMessage, raw []byte) bool {
	if authority.External == nil || message.MessageType != scep.PKCSReq || message.CSR == nil {
		return false
	}
	token := message.CSR.Subject.CommonName
	if !ExternalToken(token) {
		return false
	}
	refuse := func(body string, status int, cause obs.Cause) {
		writeSCEPRefusal(response, request, obs.SCEPOperationPKI, obs.SCEPMessagePKCSReq, body, status, cause)
	}
	admitted, err := authority.External.Admit(request.Context(), token)
	if err != nil {
		refuse("SCEP challenge service unavailable", http.StatusServiceUnavailable, obs.CauseSCEPChallengeUnavailable)
		return true
	}
	if !admitted {
		return false
	}
	issued, err := authority.External.Issue(request.Context(), token, message.CSR)
	if err != nil {
		status, cause := externalRefusal(err)
		refuse("SCEP certificate issuance unavailable", status, cause)
		return true
	}
	reply, err := SCEPSuccessReply(authority.Certificate, authority.Key, message, raw, issued.Certificate)
	if err != nil {
		authority.External.Abandon(request.Context(), issued)
		refuse("SCEP certificate issuance unavailable", http.StatusServiceUnavailable, obs.CauseSCEPIssuance)
		return true
	}
	accepted, err := authority.External.Record(request.Context(), token, issued)
	if err != nil {
		writeSCEPPersistenceRefusal(response, request, obs.SCEPOperationPKI, obs.SCEPMessagePKCSReq, "SCEP identity persistence unavailable", http.StatusServiceUnavailable, obs.CauseSCEPPersistence, err)
		return true
	}
	if !accepted {
		refuse("SCEP challenge rejected", http.StatusForbidden, obs.CauseSCEPChallengeRejected)
		return true
	}
	response.Header().Set("Content-Type", "application/x-pki-message")
	_, _ = response.Write(reply)
	return true
}

// externalRefusal maps a refusal of the external path to its status and
// closed cause. An error outside the vocabulary is an unavailable issuer.
func externalRefusal(err error) (int, obs.Cause) {
	var refusal *ExternalRefusal
	if !errors.As(err, &refusal) {
		return http.StatusServiceUnavailable, obs.CauseSCEPIssuance
	}
	switch refusal.Outcome {
	case ExternalOutcomeRequest:
		return http.StatusForbidden, obs.CauseSCEPExternalRequest
	case ExternalOutcomeInterval:
		return http.StatusTooManyRequests, obs.CauseSCEPExternalInterval
	}
	if cause, ok := ExternalUpstreamCause(refusal.Outcome); ok {
		return http.StatusServiceUnavailable, cause
	}
	return http.StatusServiceUnavailable, obs.CauseSCEPIssuance
}

// ExternalUpstreamCause answers the refusal cause of one upstream outcome, the
// closed set of mdm_enrolment_issuer_health.last_failure_cause. An outcome
// outside the set has none.
func ExternalUpstreamCause(outcome string) (obs.Cause, bool) {
	switch outcome {
	case "dns":
		return obs.CauseSCEPUpstreamDNS, true
	case "connect":
		return obs.CauseSCEPUpstreamConnect, true
	case "tls":
		return obs.CauseSCEPUpstreamTLS, true
	case "timeout":
		return obs.CauseSCEPUpstreamTimeout, true
	case "http-status":
		return obs.CauseSCEPUpstreamHTTPStatus, true
	case "not-scep":
		return obs.CauseSCEPUpstreamNotSCEP, true
	case "capabilities":
		return obs.CauseSCEPUpstreamCapabilities, true
	case "ca-untrusted":
		return obs.CauseSCEPUpstreamCAUntrusted, true
	case "rejected":
		return obs.CauseSCEPUpstreamRejected, true
	case "pending":
		return obs.CauseSCEPUpstreamPending, true
	case "bad-reply":
		return obs.CauseSCEPUpstreamBadReply, true
	case "leaf-key":
		return obs.CauseSCEPUpstreamLeafKey, true
	case "leaf-chain":
		return obs.CauseSCEPUpstreamLeafChain, true
	case "leaf-validity":
		return obs.CauseSCEPUpstreamLeafValidity, true
	case "leaf-shape":
		return obs.CauseSCEPUpstreamLeafShape, true
	}
	return "", false
}
