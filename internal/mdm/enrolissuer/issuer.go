// Package enrolissuer manages the external enrolment identity issuer: an
// operator's own certificate authority, reached over SCEP, that signs device
// enrolment identities in place of the built-in CA.
//
// Devices never talk to that CA. They enrol against BrewMDM, which checks its
// own single-use token, relays the request, checks the certificate that comes
// back and records it in the identity ledger. This package holds the Owner
// configuration, the connection test, the upstream SCEP client and the relay.
// Persistence sits behind Store and Recorder.
package enrolissuer

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
)

var (
	ErrForbidden   = errors.New("enrolment issuer authority is unavailable")
	ErrInvalid     = errors.New("enrolment issuer request is invalid")
	ErrNotFound    = errors.New("enrolment issuer is not found")
	ErrConflict    = errors.New("enrolment issuer state conflict")
	ErrUnavailable = errors.New("enrolment issuer service is unavailable")
)

// InvalidError names the input that made a request invalid, never its value.
type InvalidError struct {
	Parameter string
	// UnsupportedKeyAt counts certificates from one in the uploaded PEM.
	UnsupportedKeyAt int
}

func (err *InvalidError) Error() string {
	if err.UnsupportedKeyAt > 0 {
		return fmt.Sprintf("Certificate %d in the uploaded chain has an unsupported public key. Use RSA with 2048 to 4096 bits and an odd exponent from 3 to 65537, or ECDSA on P-256, P-384 or P-521.", err.UnsupportedKeyAt)
	}
	return ErrInvalid.Error()
}

// Is makes every InvalidError match ErrInvalid.
func (*InvalidError) Is(target error) bool { return target == ErrInvalid }

func invalid(parameter string) error { return &InvalidError{Parameter: parameter} }

// State is the lifecycle of one issuer record. It only moves forward: a draft
// is activated or discarded, and an active issuer is retired.
type State string

const (
	StateDraft   State = "draft"
	StateActive  State = "active"
	StateRetired State = "retired"
)

// Connection is what custody seals for one issuer: everything needed to reach
// its CA. The URL is sealed with the challenge because a SCEP URL can itself
// carry a secret path.
type Connection struct {
	URL          string `json:"url"`
	CAIdentifier string `json:"caIdentifier"`
	Challenge    string `json:"challenge"`
}

// Issuer is one stored issuer record. A record is immutable apart from its
// state, so a change of connection or trust is a new record.
type Issuer struct {
	ID          uuid.UUID
	State       State
	DisplayName string
	// URLScheme and URLHost are the only parts of the URL kept in clear.
	URLScheme  string
	URLHost    string
	Connection brewcrypto.SealedMDMEnrolmentIssuerConnection
	// TrustAnchor is the DER of the self-signed root the Owner uploaded.
	TrustAnchor   []byte
	Intermediates [][]byte
	// TrustNotAfter is the earliest expiry in the uploaded chain.
	TrustNotAfter time.Time
	SavedAt       time.Time
	ActivatedAt   time.Time
}

// Health is what the relay last saw of one issuer's CA.
type Health struct {
	LastIssuedAt        time.Time
	LastIssuedLifetime  time.Duration
	LastFailureAt       time.Time
	LastFailureCause    string
	ConsecutiveFailures uint64
}

// Snapshot is the current draft and the current active issuer, either of
// which may be absent, with the health of the active one.
type Snapshot struct {
	Draft  *Issuer
	Active *Issuer
	Health Health
	// ExpiryWarningDays is the saved certificate expiry warning, the one the
	// fleet certificate report and its notice use.
	ExpiryWarningDays int64
}

// UnrecordedLeaf is a certificate the CA issued that is not in the identity
// ledger: the Owner should revoke it at the CA.
type UnrecordedLeaf struct {
	IssuerID uuid.UUID
	SHA256   [32]byte
	Serial   []byte
	NotAfter time.Time
	// Cause is UnrecordedRefused or UnrecordedRecordFailed.
	Cause string
}

const (
	// UnrecordedRefused: the certificate failed BrewMDM's checks.
	UnrecordedRefused = "refused-leaf"
	// UnrecordedRecordFailed: the certificate was good but could not be
	// recorded, so it was never delivered.
	UnrecordedRecordFailed = "record-failed"
)

// Why a certificate from an operator's CA should be revoked there, besides the
// two unrecorded causes above.
const (
	// RevocationSuperseded: the device has moved to a newer identity.
	RevocationSuperseded = "superseded"
	// RevocationRetired: the enrolment it belonged to was retired.
	RevocationRetired = "retired"
	// RevocationRevoked: BrewMDM stopped accepting it for another reason.
	RevocationRevoked = "revoked"
)

// RevocationDue is an unexpired certificate from an operator's CA that BrewMDM
// no longer accepts. It cannot revoke at that CA, so the Owner is told to.
type RevocationDue struct {
	SHA256     [32]byte
	Serial     []byte
	IssuerID   uuid.UUID
	IssuerName string
	ExpiresAt  time.Time
	Reason     string
}

// RevocationCursor is the last certificate of the page before.
type RevocationCursor struct {
	ExpiresAt time.Time
	SHA256    [32]byte
}

// Store persists issuers. Its Owner methods each run in one transaction that
// authorises the session before it reads or writes and appends the audit
// event of a change. Read needs the secrets capability. Authorize, SaveDraft,
// Activate, DiscardDraft and Retire need the mutation authority: a person's
// session with a recent confirmation, or an agent credential that carries the
// capability. Errors are this package's sentinel errors.
type Store interface {
	Read(ctx context.Context, session auth.Session) (Snapshot, error)
	// RevocationsDue lists at most limit certificates to revoke at the
	// operator's CA, the longest-lived first, after the cursor when one is
	// given. It needs the same capability as Read.
	RevocationsDue(ctx context.Context, session auth.Session, after *RevocationCursor, limit int) ([]RevocationDue, error)
	// Authorize checks the mutation authority and changes nothing.
	Authorize(ctx context.Context, session auth.Session) error
	// SaveDraft replaces the draft, if any, with this one.
	SaveDraft(ctx context.Context, session auth.Session, draft Issuer) (Issuer, error)
	// Activate makes the named draft the active issuer and retires the one it
	// replaces, whose id it returns (uuid.Nil when there was none).
	Activate(ctx context.Context, session auth.Session, draft uuid.UUID) (Issuer, uuid.UUID, error)
	// DiscardDraft removes the named draft issuer without touching the active
	// issuer. It returns ErrConflict when there is no draft or a different one.
	DiscardDraft(ctx context.Context, session auth.Session, draft uuid.UUID) (Issuer, error)
	// Retire retires the active issuer; new identities return to the built-in CA.
	Retire(ctx context.Context, session auth.Session) (Issuer, error)

	// ActiveForReservation reads the active issuer inside a profile
	// reservation and holds it against a concurrent change until tx ends.
	ActiveForReservation(ctx context.Context, tx pgx.Tx) (Issuer, bool, error)
	// TokenIssuer answers the issuer of an unconsumed, unexpired external
	// token, provided that issuer is still active.
	TokenIssuer(ctx context.Context, tokenSHA256 [32]byte) (Issuer, bool, error)
	// ClaimAttempt records an upstream attempt for the token unless one was
	// recorded within interval.
	ClaimAttempt(ctx context.Context, tokenSHA256 [32]byte, interval time.Duration) (bool, error)
	RecordIssued(ctx context.Context, issuer uuid.UUID, lifetime time.Duration) error
	// RecordFailure extends the run of failures and gives one notice when the
	// run reaches the limit. RecordIssued ends the run.
	RecordFailure(ctx context.Context, issuer uuid.UUID, cause string) error
	// NoteUnrecorded gives one notice for each certificate it keeps.
	NoteUnrecorded(ctx context.Context, leaf UnrecordedLeaf) error
}

// Recorder consumes an external token and records its certificate in the
// identity ledger, in one transaction, with the same enrolment checks as the
// built-in path. It reports false when the token was no longer usable or its
// issuer is no longer active.
type Recorder interface {
	ConsumeAndRecordExternal(ctx context.Context, token string, issuer uuid.UUID, certificate *x509.Certificate) (bool, error)
}

// Custody seals and opens an issuer's connection under the instance key.
type Custody interface {
	SealMDMEnrolmentIssuerConnection(ctx context.Context, recordID string, plaintext []byte) (brewcrypto.SealedMDMEnrolmentIssuerConnection, error)
	OpenMDMEnrolmentIssuerConnection(ctx context.Context, recordID string, sealed brewcrypto.SealedMDMEnrolmentIssuerConnection) ([]byte, error)
	OpenMDMEnrolmentIssuerConnectionInTx(ctx context.Context, tx pgx.Tx, recordID string, sealed brewcrypto.SealedMDMEnrolmentIssuerConnection) ([]byte, error)
}
