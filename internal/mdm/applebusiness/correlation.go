package applebusiness

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// Read errors are safe to classify.
var (
	ErrReadForbidden   = errors.New("apple business: read is forbidden")
	ErrReadUnavailable = errors.New("apple business: read is unavailable")
)

// ReadCapability exposes organisation device observations to fleet readers.
const ReadCapability = authz.FleetRead

// CorrelationState says whether an enrolment's organisation device is known.
type CorrelationState string

// An enrolment either correlates to exactly one organisation device through
// the instance's own linkage, or its organisation state is unknown.
const (
	CorrelationCorrelated CorrelationState = "correlated"
	CorrelationUnknown    CorrelationState = "unknown"
)

// EnrolmentObservation is the organisation view of one enrolment. When State
// is unknown every observation field is nil: an unlisted, unlinked or
// ambiguous device is unknown, never unlocked or ineligible.
type EnrolmentObservation struct {
	State              CorrelationState
	OrgDeviceID        OrgDeviceID
	ProductFamily      string
	ListedAt           *time.Time
	ActivationLock     *ActivationLockState
	MigrationCapable   *bool
	MigrationStatus    MigrationStatus
	MigrationDeadline  *time.Time
	DetailObservedAt   *time.Time
	LinkageCompletedAt *time.Time
}

// ActivationLockState is the last paired detail read for a correlated device.
type ActivationLockState struct {
	Locked bool
	Type   ActivationLockType
}

// ReadService reads organisation observations for one instance's server.
type ReadService struct {
	pool   *pgxpool.Pool
	server MDMServerID
}

// NewReadService binds the read to the instance's own device management
// service: a linkage recorded for any other server never correlates.
func NewReadService(pool *pgxpool.Pool, server MDMServerID) (*ReadService, error) {
	if pool == nil || !safeSegment(string(server)) {
		return nil, ErrInvalidInput
	}
	return &ReadService{pool: pool, server: server}, nil
}

// ForEnrolment correlates an enrolment without a bare serial join. All of
// these must hold, and exactly one organisation device may satisfy them:
//
//   - the enrolment is the active ADE bridge of the instance's current ADE
//     server token, which binds the serial to the device's own identity;
//   - an organisation device with that serial was listed by the latest
//     complete organisation listing (or a later pass);
//   - the same device was in the latest complete linkage of this instance's
//     own Apple Business device management service.
//
// Anything else is unknown.
func (s *ReadService) ForEnrolment(ctx context.Context, session auth.Session, enrolment uuid.UUID) (EnrolmentObservation, error) {
	if s == nil || ctx == nil || enrolment == uuid.Nil {
		return EnrolmentObservation{}, ErrReadForbidden
	}
	var out EnrolmentObservation
	err := store.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var now time.Time
		if tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now) != nil {
			return ErrReadUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, session, now, ReadCapability); err != nil {
			if errors.Is(err, auth.ErrSessionUnavailable) {
				return ErrReadForbidden
			}
			return ErrReadUnavailable
		}
		observation, err := ObservationTx(ctx, tx, s.server, enrolment)
		out = observation
		return err
	})
	if errors.Is(err, ErrReadForbidden) {
		return EnrolmentObservation{}, err
	}
	if err != nil {
		return EnrolmentObservation{}, ErrReadUnavailable
	}
	return out, nil
}

// ObservationTx is ForEnrolment's correlation for a caller that already holds a
// snapshot and has authorised the read.
func ObservationTx(ctx context.Context, tx pgx.Tx, server MDMServerID, enrolment uuid.UUID) (EnrolmentObservation, error) {
	if tx == nil || !safeSegment(string(server)) || enrolment == uuid.Nil {
		return EnrolmentObservation{}, ErrReadUnavailable
	}
	var out EnrolmentObservation
	rows, err := tx.Query(ctx, `SELECT d.org_device_id,d.product_family,d.listed_at,d.activation_lock_locked,d.activation_lock_type,
d.migration_capable,d.migration_status,d.migration_deadline,d.detail_observed_at,s.linkage_completed_at
FROM mdm_ade_enrolment_bridges b
JOIN mdm_instance_credentials c ON c.credential_kind='ade-token' AND c.server_uuid=b.server_id
JOIN apple_business_org_devices d ON d.serial_number=b.serial_number
JOIN apple_business_sync_state s ON s.singleton
WHERE b.actual_enrolment_id=$1 AND b.state='active'
  AND s.listing_complete_generation IS NOT NULL AND d.listed_generation>=s.listing_complete_generation
  AND s.linkage_server_id=$2 AND d.linked_server_id=$2 AND d.linked_generation>=s.linkage_complete_generation
ORDER BY d.org_device_id LIMIT 2`, enrolment, string(server))
	if err != nil {
		return EnrolmentObservation{}, ErrReadUnavailable
	}
	defer rows.Close()
	matches := 0
	for rows.Next() {
		matches++
		var id string
		var family, lockType, status *string
		var locked *bool
		var observation EnrolmentObservation
		if rows.Scan(&id, &family, &observation.ListedAt, &locked, &lockType, &observation.MigrationCapable, &status,
			&observation.MigrationDeadline, &observation.DetailObservedAt, &observation.LinkageCompletedAt) != nil {
			return EnrolmentObservation{}, ErrReadUnavailable
		}
		observation.State, observation.OrgDeviceID = CorrelationCorrelated, OrgDeviceID(id)
		if family != nil {
			observation.ProductFamily = *family
		}
		if locked != nil {
			observation.ActivationLock = &ActivationLockState{Locked: *locked}
			if lockType != nil {
				observation.ActivationLock.Type = ActivationLockType(*lockType)
			}
		}
		if status != nil {
			observation.MigrationStatus = MigrationStatus(*status)
		}
		out = observation
	}
	if rows.Err() != nil {
		return EnrolmentObservation{}, ErrReadUnavailable
	}
	if matches != 1 {
		return EnrolmentObservation{State: CorrelationUnknown}, nil
	}
	return out, nil
}
