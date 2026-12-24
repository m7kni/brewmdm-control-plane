package iosdestructive

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Preflight is the secret-free, transaction-bound eligibility snapshot for one
// iOS destructive command on one active device-channel enrolment. It is the
// read half of the BMC-0118.01 intent preflight; it authorises nothing.
type Preflight struct {
	Command         string
	EnrolmentID     uuid.UUID
	DeviceChannelID string
	Target          schema.Target
	IssuedRights    int64
	// UnlockEscrowID identifies the escrowed UnlockToken row a ClearPasscode
	// would be materialised from. It is an identity, never the token.
	UnlockEscrowID uuid.UUID
	// OSFact is the state of the observation behind Target.OSVersion. When it
	// is not fresh and the persisted version is below a Lock or Erase floor,
	// Target carries that floor instead: an unfresh fact proves nothing.
	OSFact OSFact
}

// ReadPreflight evaluates, inside the caller's transaction, every server-side
// precondition this package owns: an enabled, checked-in, unretired enrolment;
// the iOS command gate; the right issued with that enrolment; and, for
// ClearPasscode, an escrowed UnlockToken for the same device channel. The
// caller owns locking and authority and must repeat this read under its locks
// at commit. The OS version is classified against its bound observation and
// the maximum age in destructive-os-fact-limits.v1.json (design section 3.2):
// only a fresh fact can refuse a Lock or Erase on version grounds.
// Refusals are *Refusal values; other errors are infrastructure.
func ReadPreflight(ctx context.Context, tx pgx.Tx, command string, enrolment uuid.UUID) (Preflight, error) {
	if tx == nil || enrolment == uuid.Nil {
		return Preflight{}, refuse(CodeInvalidRequest)
	}
	switch command {
	case CommandDeviceLock, CommandEraseDevice, CommandClearPasscode:
	default:
		return Preflight{}, refuse(CodeInvalidRequest)
	}
	var channel string
	var enabled, checkedOut bool
	err := tx.QueryRow(ctx, `SELECT device_channel_id,enabled,checked_out FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel, &enabled, &checkedOut)
	if errors.Is(err, pgx.ErrNoRows) {
		return Preflight{}, refuse(CodeEnrolmentInactive)
	}
	if err != nil {
		return Preflight{}, err
	}
	if !enabled || checkedOut {
		return Preflight{}, refuse(CodeEnrolmentInactive)
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return Preflight{}, refuse(CodeEnrolmentInactive)
	} else if err != nil {
		return Preflight{}, err
	}
	target, observation, err := validationtarget.ReadWithOSObservation(ctx, tx, enrolment)
	if errors.Is(err, pgx.ErrNoRows) {
		return Preflight{}, refuse(CodeEnrolmentInactive)
	}
	if err != nil {
		return Preflight{}, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return Preflight{}, err
	}
	fact := ClassifyOSFact(observation, now)
	if err = Eligible(command, target); err != nil {
		if !errors.Is(err, &Refusal{Code: CodeCommandUnavailable}) {
			return Preflight{}, err
		}
		raised, ok := unprovenCommandTarget(command, target, fact)
		if !ok {
			return Preflight{}, err
		}
		target = raised
	}
	var rights int64
	err = tx.QueryRow(ctx, `SELECT rights_mask FROM mdm_issued_access_rights WHERE enrolment_id=$1`, enrolment).Scan(&rights)
	if errors.Is(err, pgx.ErrNoRows) {
		return Preflight{}, refuse(CodeAccessRightMissing)
	}
	if err != nil {
		return Preflight{}, err
	}
	if err = RequireIssuedAccessRight(command, target, rights); err != nil {
		return Preflight{}, err
	}
	result := Preflight{Command: command, EnrolmentID: enrolment, DeviceChannelID: channel, Target: target, IssuedRights: rights, OSFact: fact}
	if command == CommandClearPasscode {
		// Only the identity is read: ciphertext never leaves the escrow table
		// on this path. An epoch-starting Authenticate deletes unlock escrow
		// with the generation rotation, so a row present here was escrowed by
		// the current enrolment; delivery re-reads it under its own locks.
		err = tx.QueryRow(ctx, `SELECT id FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock'`, channel).Scan(&result.UnlockEscrowID)
		if errors.Is(err, pgx.ErrNoRows) {
			return Preflight{}, refuse(CodeUnlockTokenUnavailable)
		}
		if err != nil {
			return Preflight{}, err
		}
	}
	return result, nil
}
