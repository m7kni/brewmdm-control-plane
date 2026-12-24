package activationlock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// Server-created codes live in their own sealed custody
// (mdm_activation_lock_server_codes), never in the device-code escrow, and the
// serving role reaches it only through the scoped database functions. The
// plaintext domain differs from the device code's, so neither envelope opens
// as the other.
var serverPlaintextDomain = []byte("brewmdm.mdm-activation-lock-server-bypass-code/v1:")

var (
	// ErrServerBindingStale: the enrolment is not, or is no longer, an
	// eligible organisation-owned ADE iPhone or iPad with the named binding.
	ErrServerBindingStale = errors.New("activation lock server code binding is not current")
	// ErrServerCodeExists: the device already has a server code, or the
	// confirmation was already used.
	ErrServerCodeExists = errors.New("activation lock server code already exists")
)

// ServerBinding is the device, enrolment, ADE and Apple Business binding a
// server code is admitted under, as the database derives it.
type ServerBinding struct {
	Channel                  string
	AuthenticationGeneration uuid.UUID
	ProductFamily            string
	ADEServerID              string
	ADECredentialVersion     uuid.UUID
	Serial                   string
	OrgDeviceID              string
	ListingGeneration        int64
	LinkageGeneration        int64
}

func (ServerBinding) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[activation lock server binding redacted]")
}

// ReadServerBinding reads the current binding for an enrolment under this
// instance's Apple Business device management service. An ineligible
// enrolment is ErrServerBindingStale.
func ReadServerBinding(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, linkageServer string) (ServerBinding, error) {
	var b ServerBinding
	err := tx.QueryRow(ctx, `SELECT device_channel_id,authentication_generation,product_family,ade_server_id,ade_credential_version,serial_number,org_device_id,listing_generation,linkage_generation
FROM mdm_activation_lock_server_binding($1,$2)`, enrolment, linkageServer).
		Scan(&b.Channel, &b.AuthenticationGeneration, &b.ProductFamily, &b.ADEServerID, &b.ADECredentialVersion, &b.Serial, &b.OrgDeviceID, &b.ListingGeneration, &b.LinkageGeneration)
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerBinding{}, ErrServerBindingStale
	}
	return b, err
}

// SealServerCode seals one server code under the instance DEK for its record
// id. Call it outside any transaction: the DEK read uses the pool.
func SealServerCode(ctx context.Context, custody mdmboundary.EscrowCustody, id uuid.UUID, code *ServerBypassCode) (mdmboundary.EscrowCiphertext, error) {
	if custody == nil || id == uuid.Nil || code == nil || !ValidCode(code.code) {
		return mdmboundary.EscrowCiphertext{}, ErrCodeInvalid
	}
	plaintext := append(append(make([]byte, 0, len(serverPlaintextDomain)+len(code.code)), serverPlaintextDomain...), code.code...)
	defer clear(plaintext)
	sealed, err := mdmboundary.SealEscrow(ctx, custody, id.String(), plaintext)
	if err != nil || sealed.DEKGeneration != 1 || sealed.AADVersion != 1 {
		return mdmboundary.EscrowCiphertext{}, mdmboundary.ErrEscrowUnavailable
	}
	return sealed, nil
}

// ServerAdmission is everything the admission commits before Apple is called.
// SettingRevision selects the authority: zero is the person who confirmed, named
// by the Owner fields whatever their role, and any other value is the enrolment
// setting at that revision, with no Owner fields.
type ServerAdmission struct {
	CodeID          uuid.UUID
	ConfirmationID  uuid.UUID
	EnrolmentID     uuid.UUID
	LinkageServerID string
	Binding         ServerBinding
	OwnerUserID     uuid.UUID
	OwnerSessionID  uuid.UUID
	OwnerAuthority  [32]byte
	SettingRevision int64
	Sealed          mdmboundary.EscrowCiphertext
}

// AdmitServerCode commits nothing itself: it writes the sealed code and its
// first, unresolved admission in tx, and the caller must commit tx before any
// provider call. The database refuses a binding that is no longer current.
func AdmitServerCode(ctx context.Context, tx pgx.Tx, a ServerAdmission) (time.Time, error) {
	var admitted time.Time
	if a.SettingRevision != 0 {
		if a.OwnerUserID != uuid.Nil || a.OwnerSessionID != uuid.Nil || a.OwnerAuthority != [32]byte{} {
			return admitted, ErrInvalid
		}
		err := tx.QueryRow(ctx, `SELECT mdm_activation_lock_server_code_admit_by_setting($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			a.CodeID, a.ConfirmationID, a.EnrolmentID, a.LinkageServerID, a.Binding.AuthenticationGeneration,
			a.Binding.ADECredentialVersion, a.Binding.Serial, a.SettingRevision,
			a.Sealed.Nonce, a.Sealed.Ciphertext, a.Sealed.Tag).Scan(&admitted)
		return admitted, serverCustodyError(err)
	}
	err := tx.QueryRow(ctx, `SELECT mdm_activation_lock_server_code_admit($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
		a.CodeID, a.ConfirmationID, a.EnrolmentID, a.LinkageServerID, a.Binding.AuthenticationGeneration,
		a.Binding.ADECredentialVersion, a.Binding.Serial, a.OwnerUserID, a.OwnerSessionID, a.OwnerAuthority[:],
		a.Sealed.Nonce, a.Sealed.Ciphertext, a.Sealed.Tag).Scan(&admitted)
	return admitted, serverCustodyError(err)
}

// ServerRetry is a reconfirmed retry of an attempt whose outcome was unknown.
type ServerRetry struct {
	ServerCodeID         uuid.UUID
	Serial               string
	ADECredentialVersion uuid.UUID
	AdmittedAt           time.Time
}

// RetryServerAttempt admits a successor of an unknown attempt on the same
// sealed code and the same binding, in tx.
func RetryServerAttempt(ctx context.Context, tx pgx.Tx, confirmation, previous, enrolment uuid.UUID, linkageServer string) (ServerRetry, error) {
	var r ServerRetry
	err := tx.QueryRow(ctx, `SELECT server_code_id,serial_number,ade_credential_version,admitted_at FROM mdm_activation_lock_server_attempt_retry($1,$2,$3,$4)`,
		confirmation, previous, enrolment, linkageServer).Scan(&r.ServerCodeID, &r.Serial, &r.ADECredentialVersion, &r.AdmittedAt)
	return r, serverCustodyError(err)
}

// ServerOutcome is how one admission settled.
type ServerOutcome string

const (
	ServerOutcomeEnabled ServerOutcome = "enabled"
	ServerOutcomeRefused ServerOutcome = "refused"
	ServerOutcomeUnknown ServerOutcome = "unknown"
)

// OutcomeOf reads Apple's answer conservatively. Only Apple's own
// response_status settles an attempt as enabled or refused; any error, sent or
// not, is unknown, which keeps the code and permits a reconfirmed retry.
func OutcomeOf(result ade.ActivationLockResult, err error) ServerOutcome {
	switch {
	case err != nil || result.Status == "":
		return ServerOutcomeUnknown
	case result.Locked():
		return ServerOutcomeEnabled
	default:
		return ServerOutcomeRefused
	}
}

// SettleServerAttempt records an admission's outcome once. False means it was
// already settled.
func SettleServerAttempt(ctx context.Context, tx pgx.Tx, confirmation uuid.UUID, outcome ServerOutcome) (bool, error) {
	switch outcome {
	case ServerOutcomeEnabled, ServerOutcomeRefused, ServerOutcomeUnknown:
	default:
		return false, ErrInvalid
	}
	var settled bool
	err := tx.QueryRow(ctx, `SELECT mdm_activation_lock_server_attempt_settle($1,$2)`, confirmation, string(outcome)).Scan(&settled)
	return settled, err
}

// ServerEnvelope is one enrolment's sealed server code and its latest attempt.
type ServerEnvelope struct {
	ID                       uuid.UUID
	AuthenticationGeneration uuid.UUID
	Sealed                   mdmboundary.EscrowCiphertext
	SealedAt                 time.Time
	LatestConfirmation       uuid.NullUUID
	LatestOutcome            *ServerOutcome
	LatestSettledAt          *time.Time
}

// ReadServerEnvelope reads the enrolment's sealed server code, ErrNotFound
// when it has none. Open it with OpenServerEnvelope outside the transaction.
func ReadServerEnvelope(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (ServerEnvelope, error) {
	var e ServerEnvelope
	var outcome *string
	err := tx.QueryRow(ctx, `SELECT server_code_id,authentication_generation,nonce,ciphertext,tag,sealed_at,latest_confirmation_id,latest_outcome,latest_settled_at
FROM mdm_activation_lock_server_code_open($1)`, enrolment).
		Scan(&e.ID, &e.AuthenticationGeneration, &e.Sealed.Nonce, &e.Sealed.Ciphertext, &e.Sealed.Tag, &e.SealedAt, &e.LatestConfirmation, &outcome, &e.LatestSettledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return ServerEnvelope{}, ErrNotFound
	}
	if err != nil {
		return ServerEnvelope{}, err
	}
	e.Sealed.DEKGeneration, e.Sealed.AADVersion = 1, 1
	e.SealedAt = e.SealedAt.UTC()
	if outcome != nil {
		o := ServerOutcome(*outcome)
		e.LatestOutcome = &o
	}
	return e, nil
}

// OpenServerEnvelope authenticates the record id and the server-code domain
// and returns a code copy the caller must clear.
func OpenServerEnvelope(ctx context.Context, custody mdmboundary.EscrowCustody, e ServerEnvelope) ([]byte, error) {
	plaintext, err := mdmboundary.OpenEscrow(ctx, custody, e.ID.String(), e.Sealed)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)
	if !bytes.HasPrefix(plaintext, serverPlaintextDomain) || len(plaintext)-len(serverPlaintextDomain) != ServerBypassCodeSize {
		return nil, mdmboundary.ErrEscrowUnavailable
	}
	return append([]byte(nil), plaintext[len(serverPlaintextDomain):]...), nil
}

func serverCustodyError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "55000":
			return ErrServerBindingStale
		case "23503":
			// The predecessor was not an unknown outcome, or already has a successor.
			return ErrConflict
		case "23505":
			return ErrServerCodeExists
		}
	}
	return err
}
