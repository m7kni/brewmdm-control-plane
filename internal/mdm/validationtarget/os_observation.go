package validationtarget

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

// OSObservation is private control-plane provenance, NOT an age or eligibility
// guarantee. Its value and generation are bound to the scalar in the same read.
// SourceID copies the authentication generation, command ID or status report ID;
// it does not require retaining any transient source row.
type OSObservation struct {
	Value                    string
	ObservedAt               time.Time
	AuthenticationGeneration uuid.UUID
	SourceKind               string
	SourceID                 uuid.UUID
}

// ClearUnboundOSObservation runs under the ingress's physical/target scope lock,
// in the same transaction as projection (or authentication generation rotation).
// Omission preserves a still-bound witness, never renews it.
func ClearUnboundOSObservation(ctx context.Context, tx pgx.Tx, deviceID string) error {
	_, err := tx.Exec(ctx, `DELETE FROM mdm_device_os_observations observation
 USING mdm_devices device
 WHERE observation.device_channel_id=device.device_channel_id AND device.device_channel_id=$1
 AND (device.platform IS NULL OR observation.os_version IS DISTINCT FROM device.os_version
      OR observation.authentication_generation IS DISTINCT FROM device.authentication_generation)`, deviceID)
	return err
}

// RecordOSObservation is called only for an explicitly supplied and accepted
// event-local version, after physical projection under the same ingress lock.
// observedAt is the ingress's SERVER acceptance clock, never device input. It
// is clamped to the database clock, the one every age decision reads, so an
// application host running ahead of PostgreSQL cannot store an observation
// that the database then sees as dated in the future.
func RecordOSObservation(ctx context.Context, tx pgx.Tx, deviceID, value string, generation uuid.UUID, sourceKind string, sourceID uuid.UUID, observedAt time.Time) error {
	_, err := tx.Exec(ctx, `INSERT INTO mdm_device_os_observations
 (device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id)
 SELECT device_channel_id,os_version,LEAST($3::timestamptz,clock_timestamp()),authentication_generation,$4,$5
 FROM mdm_devices
 WHERE device_channel_id=$1 AND os_version=$2 AND platform IS NOT NULL
 AND authentication_generation=$6
 ON CONFLICT (device_channel_id) DO UPDATE SET
 os_version=EXCLUDED.os_version,observed_at=EXCLUDED.observed_at,
 authentication_generation=EXCLUDED.authentication_generation,
 source_kind=EXCLUDED.source_kind,source_id=EXCLUDED.source_id`, deviceID, value, observedAt, sourceKind, sourceID, generation)
	return err
}

// ReadWithOSObservation leaves existing target/eligibility semantics untouched.
// The single statement prevents a separately-read value or epoch from borrowing
// a witness. Missing, legacy and mismatched provenance is returned as nil; age
// and future-time refusal remain policy decisions for the caller, not this seam.
func ReadWithOSObservation(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, enrolmentID uuid.UUID) (schema.Target, *OSObservation, error) {
	var target schema.Target
	var value, kind pgtype.Text
	var observed pgtype.Timestamptz
	var generation, sourceID pgtype.UUID
	err := db.QueryRow(ctx, `SELECT COALESCE(target.operating_system,''),COALESCE(target.os_version,''),
 target.channel,target.enrollment,target.scope,COALESCE(target.platform,''),COALESCE(target.model_family,''),
 target.supervision_known,target.supervised,target.ade,target.shared_ipad,
 observation.os_version,observation.observed_at,observation.authentication_generation,observation.source_kind,observation.source_id
 FROM mdm_enrolment_validation_target target
 JOIN mdm_devices device ON device.device_channel_id=target.device_channel_id
 LEFT JOIN mdm_device_os_observations observation ON observation.device_channel_id=device.device_channel_id
 AND observation.os_version=target.os_version
 AND observation.authentication_generation=device.authentication_generation
 WHERE target.enrolment_id=$1`, enrolmentID).Scan(&target.OS, &target.OSVersion, &target.Channel, &target.Enrollment, &target.Scope, &target.Platform, &target.ModelFamily, &target.SupervisionKnown, &target.Supervised, &target.ADE, &target.SharedIPad, &value, &observed, &generation, &kind, &sourceID)
	if err != nil {
		return schema.Target{}, nil, err
	}
	if !observed.Valid {
		return target, nil, nil
	}
	return target, &OSObservation{Value: value.String, ObservedAt: observed.Time, AuthenticationGeneration: uuid.UUID(generation.Bytes), SourceKind: kind.String, SourceID: uuid.UUID(sourceID.Bytes)}, nil
}
