package recoverylock

import (
	"context"
	"errors"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/escrowcustody"
)

// openVersion is the custody row a selected command was queued for.
type openVersion struct {
	id, enrolment uuid.UUID
	channel       string
	generation    pgtype.UUID
	operation     string
	currentFrom   pgtype.UUID
	sealed        bool
}

// Materialise builds SetRecoveryLock or VerifyRecoveryLock inside the
// selecting transaction from the custody version the command was queued for.
// The version must still be open, belong to this enrolment, and belong to the
// device's current Authenticate generation; a rotation or clear presents the
// version it was requested against, which must still be current. Any refusal,
// including a password that does not open, is mdmcommand.ErrSecretUnavailable
// and parks the entry: the device is never sent a placeholder and never
// blocked on a retry loop. The returned body goes only into the authenticated
// response.
func (s *Service) Materialise(ctx context.Context, tx pgx.Tx, d mdmcommand.SecretDelivery) ([]byte, error) {
	if s == nil || s.custody == nil || tx == nil || d.EnrolmentID == uuid.Nil || d.CommandID == uuid.Nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	commandUUID, err := canonicalid.Read(d.CommandUUID)
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var column, state string
	switch d.RequestType {
	case commandSet:
		column, state = "command_id", StatePending
	case commandVerify:
		column, state = "verify_command_id", StateVerifying
	default:
		return nil, mdmcommand.ErrSecretUnavailable
	}
	var v openVersion
	err = tx.QueryRow(ctx, `SELECT c.id, c.enrolment_id, c.device_channel_id, c.authentication_generation, c.operation, c.current_from_id, c.ciphertext IS NOT NULL
FROM mdm_recovery_lock_custody c WHERE c.`+column+`=$1 AND c.state=$2 FOR SHARE`, d.CommandID, state).Scan(&v.id, &v.enrolment, &v.channel, &v.generation, &v.operation, &v.currentFrom, &v.sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return nil, err
	}
	if v.enrolment != d.EnrolmentID {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	if err = escrowcustody.RequireCurrentGeneration(ctx, tx, v.enrolment, v.channel, v.generation); err != nil {
		return nil, err
	}
	command := map[string]any{"RequestType": d.RequestType}
	var secrets [][]byte
	defer func() {
		for _, secret := range secrets {
			clear(secret)
		}
	}()
	open := func(id uuid.UUID) (string, error) {
		held, err := readSealed(ctx, tx, id, v.channel)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", mdmcommand.ErrSecretUnavailable
		}
		if err != nil {
			return "", err
		}
		password, err := openPassword(ctx, s.custody, held.id, held.sealed)
		if err != nil {
			return "", mdmcommand.ErrSecretUnavailable
		}
		secrets = append(secrets, password)
		return string(password), nil
	}
	switch d.RequestType {
	case commandSet:
		if v.operation == OperationClear {
			command["NewPassword"] = ""
		} else {
			if !v.sealed {
				return nil, mdmcommand.ErrSecretUnavailable
			}
			if command["NewPassword"], err = open(v.id); err != nil {
				return nil, err
			}
		}
		if v.currentFrom.Valid {
			var current bool
			if err = tx.QueryRow(ctx, `SELECT state='current' FROM mdm_recovery_lock_custody WHERE id=$1 AND device_channel_id=$2 AND authentication_generation=$3 AND enrolment_id=$4 FOR SHARE`, v.currentFrom, v.channel, v.generation, v.enrolment).Scan(&current); errors.Is(err, pgx.ErrNoRows) || err == nil && !current {
				return nil, mdmcommand.ErrSecretUnavailable
			} else if err != nil {
				return nil, err
			}
			if command["CurrentPassword"], err = open(uuid.UUID(v.currentFrom.Bytes)); err != nil {
				return nil, err
			}
		}
	case commandVerify:
		if command["Password"], err = open(v.id); err != nil {
			return nil, err
		}
	}
	body, err := plist.Marshal(map[string]any{"CommandUUID": commandUUID.String(), "Command": command})
	if err != nil {
		return nil, mdmcommand.ErrSecretUnavailable
	}
	return body, nil
}

// ObserveSecretResult settles the custody version an authenticated,
// in-flight SetRecoveryLock or VerifyRecoveryLock answer belongs to. A
// SetRecoveryLock acknowledgement is never treated as proof: a set or
// rotation queues VerifyRecoveryLock for the new password, and only a
// verified answer makes the version current (and supersedes the one it
// replaced). A refusal leaves the previous version current. A verification
// that is refused or not confirmed leaves the version uncertain: the device
// may hold either password, so neither is relied on until it is verified.
// An acknowledged clear retires the password it removed rather than
// superseding it: it stays revealable until the device reports the lock off.
// An adoption changes nothing on the device: a verified answer makes the
// adopted copy current, and anything else fails it.
func (s *Service) ObserveSecretResult(ctx context.Context, tx pgx.Tx, r mdmcommand.SecretResult) error {
	if s == nil || tx == nil || r.CommandID == uuid.Nil || r.EnrolmentID == uuid.Nil || r.DeviceChannelID == "" || r.ReceivedAt.IsZero() {
		return nil
	}
	now := r.ReceivedAt.UTC()
	var column, state string
	switch r.RequestType {
	case commandSet:
		column, state = "command_id", StatePending
	case commandVerify:
		column, state = "verify_command_id", StateVerifying
	default:
		return nil
	}
	var id uuid.UUID
	var operation string
	err := tx.QueryRow(ctx, `SELECT id, operation FROM mdm_recovery_lock_custody WHERE `+column+`=$1 AND state=$2 AND device_channel_id=$3 AND enrolment_id=$4 FOR UPDATE`, r.CommandID, state, r.DeviceChannelID, r.EnrolmentID).Scan(&id, &operation)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	acknowledged := r.Status == "Acknowledged"
	switch {
	case r.RequestType == commandSet && !acknowledged:
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateFailed, now)
	case r.RequestType == commandSet && operation == OperationClear:
		if err = retireCurrent(ctx, tx, r.DeviceChannelID, now); err != nil {
			return err
		}
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateCleared, now)
	case r.RequestType == commandSet:
		return s.queueVerification(ctx, tx, id, r.EnrolmentID, operation, now)
	case acknowledged && passwordVerified(r.Reply):
		if err = supersedeOthers(ctx, tx, r.DeviceChannelID, id, now); err != nil {
			return err
		}
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateCurrent, now)
	case operation == OperationAdopt:
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateFailed, now)
	default:
		return s.resolve(ctx, tx, id, r.EnrolmentID, operation, StateUncertain, now)
	}
}

// queueVerification queues VerifyRecoveryLock for an acknowledged set or
// rotation. The result transaction already holds the enrolment's target
// mutation lock, which serialises queue positions.
func (s *Service) queueVerification(ctx context.Context, tx pgx.Tx, id, enrolment uuid.UUID, operation string, now time.Time) error {
	commandID, commandUUID := uuid.New(), uuid.New()
	if err := enqueuePlaceholder(ctx, tx, enrolment, commandID, commandUUID, commandVerify, now, commandorigin.Automatic("verify reported recovery lock")); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE mdm_recovery_lock_custody SET state='verifying', verify_command_id=$2, updated_at=$3 WHERE id=$1 AND state='pending' AND operation=$4`, id, commandID, now, operation)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	return nil
}

// passwordVerified reads the top-level PasswordVerified boolean of a
// VerifyRecoveryLock reply. Anything else is not a confirmation.
func passwordVerified(reply []byte) bool {
	if len(reply) == 0 {
		return false
	}
	var parsed struct {
		PasswordVerified *bool
	}
	if plist.Unmarshal(reply, &parsed) != nil || parsed.PasswordVerified == nil {
		return false
	}
	return *parsed.PasswordVerified
}
