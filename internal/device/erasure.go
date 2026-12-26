package device

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/commandanalyticsexport"
	"github.com/m7kni/brewmdm-control-plane/internal/export/retained"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrDeviceErasureForbidden   = errors.New("device erasure is forbidden")
	ErrDeviceErasureNotFound    = errors.New("device erasure target is not found")
	ErrDeviceErasureConflict    = errors.New("device erasure conflicts")
	ErrDeviceErasureUnavailable = errors.New("device erasure is unavailable")
	// ErrDeviceErasureRecoveryOpen refuses a device that pre-authorised
	// enrolment recovery still names. Maintenance releases the reference
	// when recovery ends.
	ErrDeviceErasureRecoveryOpen = errors.New("device erasure waits for pre-authorised enrolment recovery to end")
)

type erasureTargetBusy struct{}

func (erasureTargetBusy) Error() string       { return "revoked endpoint lock is busy during erasure" }
func (erasureTargetBusy) retryErasureTarget() {}

const (
	erasureTargetAttempts = 3
	erasureTargetRetry    = 50 * time.Millisecond
)

// ErasureRequest names one device. ConfirmDeviceName must exactly match its
// stored name, so a request built from a wrong id erases nothing.
type ErasureRequest struct {
	UserID            string
	SessionID         string
	DeviceID          string
	ConfirmDeviceName string
}

// ErasureReceipt identifies the actor and device of a committed erasure.
type ErasureReceipt struct {
	DeviceID       string
	ErasedByUserID string
	ErasedAt       time.Time
}

// ErasureService deletes one revoked device's record and collected data (#255).
// It keeps no receipt: a repeated request finds no device, and the audit event
// is the record that the erasure happened.
type ErasureService struct {
	pool     *pgxpool.Pool
	appender audit.Appender
}

// NewErasureService binds the database and transaction-scoped audit appender.
func NewErasureService(pool *pgxpool.Pool, appender audit.Appender) *ErasureService {
	return &ErasureService{pool: pool, appender: appender}
}

// Erase checks the actor's current erasure authority before it reads the target.
// In one transaction it locks the device, checks the typed name, refuses while
// pre-authorised recovery still names the device, deletes every device-scoped
// row through erase_revoked_device, refreshes the affected live package keys,
// and appends device.erased. Any refusal or failure rolls back every change.
func (service *ErasureService) Erase(ctx context.Context, request ErasureRequest) (ErasureReceipt, error) {
	if service == nil || service.pool == nil || service.appender == nil || ctx == nil {
		return ErasureReceipt{}, ErrDeviceErasureUnavailable
	}
	actorID, err := parseCanonicalUUID(request.UserID)
	if err != nil {
		return ErasureReceipt{}, ErrDeviceErasureForbidden
	}
	agent, delegated := auth.AdmittedAgent(ctx)
	var sessionID uuid.UUID
	if delegated {
		if request.SessionID != "" {
			return ErasureReceipt{}, ErrDeviceErasureForbidden
		}
	} else {
		sessionID, err = parseCanonicalUUID(request.SessionID)
		if err != nil {
			return ErasureReceipt{}, ErrDeviceErasureForbidden
		}
	}
	deviceID, err := parseCanonicalUUID(request.DeviceID)
	if err != nil {
		return ErasureReceipt{}, ErrDeviceErasureNotFound
	}
	var result ErasureReceipt
	attempt := func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrDeviceErasureUnavailable
		}
		// Only built-in Owners and Admins have app-data erasure authority.
		// A structural agent grant rechecks the live built-in Owner or Admin
		// issuer when the route operation declares AdministrativePresets();
		// device.destructive is for MDM commands and does not grant erasure here.
		var authorityErr error
		if delegated {
			authorityErr = auth.RequireAgentOperation(ctx, tx, actorID, "", false)
		} else {
			authorityErr = auth.RequireFreshOIDCDeviceErasureSession(ctx, tx, actorID, sessionID, now)
		}
		if authorityErr != nil {
			if errors.Is(authorityErr, auth.ErrSessionUnavailable) {
				return ErrDeviceErasureForbidden
			}
			return ErrDeviceErasureUnavailable
		}
		// Decline ineligible targets before taking the shared write lock. Do
		// not lock an endpoint here: a catalogue publisher already holding
		// that lock may need a foreign-key lock on the same endpoint.
		if err := validateErasureTarget(tx.QueryRow(ctx, `SELECT name,status FROM managed_endpoints WHERE id=$1`, deviceID), request.ConfirmDeviceName); err != nil {
			return err
		}
		if err := store.LockCatalogueAvailabilityReconciliation(ctx, tx); err != nil {
			return ErrDeviceErasureUnavailable
		}
		// Correlation can hold the revoked endpoint while waiting on an active
		// endpoint whose inventory is queued behind reconciliation. Never
		// wait on the revoked row while holding reconciliation.
		if err := validateErasureTarget(tx.QueryRow(ctx, `SELECT name,status FROM managed_endpoints WHERE id=$1 AND status='revoked' FOR UPDATE NOWAIT`, deviceID), request.ConfirmDeviceName); err != nil {
			var database *pgconn.PgError
			if errors.As(err, &database) && database.Code == "55P03" {
				return store.ExpectedRollback(erasureTargetBusy{})
			}
			return err
		}
		if err := refuseOpenPreauthorizedRecovery(ctx, tx, deviceID); err != nil {
			return err
		}
		if err := lockErasureChannels(ctx, tx, deviceID); err != nil {
			return ErrDeviceErasureUnavailable
		}
		serial, err := erasureSerialNumber(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		// The endpoint's current projection supplies the complete affected set.
		// Capture only these keys before the purge removes its source rows.
		var keys []byte
		var keyCount int
		if err := tx.QueryRow(ctx, `SELECT jsonb_agg(jsonb_build_object('kind', kind, 'tap_key', tap_key, 'token', token)), count(*)
			FROM device_homebrew_inventory_current_packages WHERE device_id=$1`, deviceID).Scan(&keys, &keyCount); err != nil {
			return ErrDeviceErasureUnavailable
		}
		if _, err := tx.Exec(ctx, `SELECT erase_revoked_device($1::uuid)`, deviceID); err != nil {
			return classifyErasure(err)
		}
		if err := retained.EraseDeviceContent(ctx, tx, deviceID); err != nil {
			return ErrDeviceErasureUnavailable
		}
		if err := commandanalyticsexport.EraseDeviceContent(ctx, tx, deviceID); err != nil {
			return ErrDeviceErasureUnavailable
		}
		if keyCount != 0 {
			if err := store.RepairInventoryPackageRollups(ctx, tx, keys, keyCount); err != nil {
				return ErrDeviceErasureUnavailable
			}
		}
		entry, err := audit.NewDeviceErased(actorID, deviceID, serial, now.UTC())
		auditCtx := ctx
		if delegated {
			auditCtx = audit.WithAgentUse(ctx, agent.AgentGrant.UseID)
		}
		if err != nil || service.appender.Append(auditCtx, tx, entry) != nil {
			return ErrDeviceErasureUnavailable
		}
		result = ErasureReceipt{DeviceID: deviceID.String(), ErasedByUserID: actorID.String(), ErasedAt: now.UTC()}
		return nil
	}
	for i := 1; ; i++ {
		err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, attempt)
		// Only an expected, successful rollback earns a retry. Do not unwrap
		// the outcome: WithTx joins it with any rollback failure.
		_, busy := err.(interface{ retryErasureTarget() })
		if !busy || i == erasureTargetAttempts {
			break
		}
		timer := time.NewTimer(erasureTargetRetry)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErasureReceipt{}, ErrDeviceErasureUnavailable
		case <-timer.C:
		}
	}
	if err != nil {
		for _, known := range []error{ErrDeviceErasureForbidden, ErrDeviceErasureNotFound, ErrDeviceErasureConflict, ErrDeviceErasureRecoveryOpen, ErrDeviceErasureUnavailable} {
			if errors.Is(err, known) {
				return ErasureReceipt{}, known
			}
		}
		return ErasureReceipt{}, ErrDeviceErasureUnavailable
	}
	return result, nil
}

// lockErasureChannels runs under the revoked endpoint lock. The erasure
// function clears current correlations and removes historical resolutions,
// including binds on channels that no longer point to this endpoint.
func lockErasureChannels(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	read := func() ([]string, error) {
		rows, err := tx.Query(ctx, `SELECT device_channel_id FROM mdm_agent_device_correlations WHERE agent_device_id=$1
 UNION SELECT device_channel_id FROM mdm_correlation_resolutions WHERE agent_device_id=$1
 UNION SELECT e.device_channel_id FROM mdm_layer_device_state s JOIN mdm_enrolments e ON e.id=s.enrolment_id
 WHERE s.correlation_agent_device_id=$1`, deviceID)
		if err != nil {
			return nil, err
		}
		channels, err := pgx.CollectRows(rows, pgx.RowTo[string])
		slices.Sort(channels)
		return channels, err
	}
	hints, err := read()
	if err != nil {
		return err
	}
	if err := mdm.LockCorrelationTargets(ctx, tx, nil, hints); err != nil {
		return err
	}
	current, err := read()
	if err != nil {
		return err
	}
	if !slices.Equal(hints, current) {
		return mdm.ErrTargetMutationSetChanged
	}
	return nil
}

// validateErasureTarget checks revocation and the typed name. Only the result
// from the second, locking read is authoritative for deletion.
func validateErasureTarget(row pgx.Row, confirmName string) error {
	var name, status string
	err := row.Scan(&name, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrDeviceErasureNotFound
	}
	if err != nil {
		return err
	}
	if !AllowsDeviceErasureTarget(name, confirmName, status) {
		return ErrDeviceErasureConflict
	}
	return nil
}

// Recovery only clears the live reference. The foreign key still protects
// the delete if a use starts after this read.
func refuseOpenPreauthorizedRecovery(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) error {
	var open bool
	if err := tx.QueryRow(ctx, `SELECT
		EXISTS (SELECT 1 FROM preauthorized_enrollment_authorization_uses WHERE endpoint_id=$1)`, deviceID).Scan(&open); err != nil {
		return ErrDeviceErasureUnavailable
	}
	if open {
		return ErrDeviceErasureRecoveryOpen
	}
	return nil
}

// erasureSerialNumber reads the serial number the device last reported, or the
// one its verified MDM correlation holds, for the audit fact. An empty result
// means none was reported.
func erasureSerialNumber(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (string, error) {
	var serial string
	if err := tx.QueryRow(ctx, `SELECT COALESCE(
		(SELECT NULLIF(observation.facts #>> '{hardware,serialNumber}', '') FROM device_fact_heads AS head
			JOIN device_fact_observations AS observation ON observation.id=head.observation_id AND observation.device_id=head.device_id
			WHERE head.device_id=$1),
		(SELECT NULLIF(mdm_device.serial_number, '') FROM mdm_agent_device_correlations AS correlation
			JOIN mdm_devices AS mdm_device ON mdm_device.device_channel_id=correlation.device_channel_id
			WHERE correlation.agent_device_id=$1 AND correlation.status='verified'
			ORDER BY correlation.evaluated_at DESC, correlation.device_channel_id LIMIT 1),
		'')`, deviceID).Scan(&serial); err != nil {
		return "", ErrDeviceErasureUnavailable
	}
	return serial, nil
}

// classifyErasure turns the function's own refusals, and a reference it does
// not know how to remove, into a conflict. The transaction then rolls back with
// every row in place.
func classifyErasure(err error) error {
	var database *pgconn.PgError
	if !errors.As(err, &database) {
		return ErrDeviceErasureUnavailable
	}
	switch database.Code {
	case "23503":
		return ErrDeviceErasureConflict
	case "23514":
		switch database.ConstraintName {
		case "device_erasure_recovery_open":
			return ErrDeviceErasureRecoveryOpen
		case "device_erasure_revoked", "device_erasure_mdm_enrolled", "device_erasure_brewfile_targeted", "device_erasure_work_pending":
			return ErrDeviceErasureConflict
		}
	}
	return ErrDeviceErasureUnavailable
}
