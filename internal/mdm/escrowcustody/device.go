package escrowcustody

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
)

// DeviceFacts are the device channel's current generation and active
// device-channel enrolment (never a user-channel enrolment on the same
// device), read in the caller's transaction.
type DeviceFacts struct {
	Channel         string
	Generation      pgtype.UUID
	ActiveEnrolment uuid.UUID
}

func ReadDeviceFacts(ctx context.Context, tx pgx.Tx, channel string) (DeviceFacts, error) {
	facts := DeviceFacts{Channel: channel}
	if err := tx.QueryRow(ctx, `SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1`, channel).Scan(&facts.Generation); err != nil {
		return DeviceFacts{}, err
	}
	var active pgtype.UUID
	err := tx.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND user_channel_id IS NULL AND enabled AND NOT checked_out`, channel).Scan(&active)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return DeviceFacts{}, err
	}
	if active.Valid {
		facts.ActiveEnrolment = uuid.UUID(active.Bytes)
	}
	return facts, nil
}

// ReadGenerationStart returns when the device's current Authenticate
// generation began, if that is recorded.
func ReadGenerationStart(ctx context.Context, tx pgx.Tx, facts DeviceFacts) (time.Time, bool, error) {
	if !facts.Generation.Valid {
		return time.Time{}, false, nil
	}
	var at time.Time
	err := tx.QueryRow(ctx, `SELECT authenticated_at FROM mdm_activation_lock_authentications WHERE device_channel_id=$1 AND authentication_generation=$2`, facts.Channel, facts.Generation).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, false, nil
	}
	if err != nil {
		return time.Time{}, false, err
	}
	return at.UTC(), true, nil
}

// RequireCurrentGeneration refuses delivery for an enrolment that is no longer
// active or whose Authenticate generation the device has since replaced.
func RequireCurrentGeneration(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, channel string, generation pgtype.UUID) error {
	var current bool
	err := tx.QueryRow(ctx, `SELECT e.enabled AND NOT e.checked_out AND d.authentication_generation IS NOT DISTINCT FROM $3::uuid AND d.authentication_generation IS NOT NULL
FROM mdm_enrolments e JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id WHERE e.id=$1 AND e.device_channel_id=$2`, enrolment, channel, generation).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !current {
		return mdmcommand.ErrSecretUnavailable
	}
	if err != nil {
		return err
	}
	if err = mdmboundary.RequireActiveDeviceChannel(ctx, tx, channel); errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
		return mdmcommand.ErrSecretUnavailable
	} else if err != nil {
		return err
	}
	return nil
}
