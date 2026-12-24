// Package aderefusal records uncorrelated minimum OS slots and the latest
// attributed ADE refusal. Neither observation grants enrolment authority.
package aderefusal

import (
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/retentionpolicy"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

var (
	ErrInvalid     = errors.New("ADE refusal is invalid")
	ErrUnavailable = errors.New("ADE refusal evidence is unavailable")
)

type Reason string

const (
	OSVersionUnavailable      Reason = "os-version-unavailable"
	UpdateNotSupported        Reason = "update-not-supported"
	UpdateDeviceIDUnavailable Reason = "update-device-id-unavailable"
	CatalogueUnavailable      Reason = "catalogue-unavailable"
	NoEligibleRelease         Reason = "no-eligible-release"
	SoftwareUpdateRequired    Reason = "software-update-required"
)

// Input deliberately has no arbitrary metadata or identity carrier. Empty
// observed/target versions represent absence, never uninterpreted claim text.
type Input struct {
	Reason              Reason
	MinimumOS           string
	ObservedOS          string
	TargetOS            string
	CatalogueSnapshotID uuid.UUID
}

type Attempt struct {
	AttemptID           uuid.UUID
	Reason              Reason
	ReceivedAt          time.Time
	MinimumOS           string
	ObservedOS          *string
	TargetOS            *string
	CatalogueSnapshotID *uuid.UUID
}

type Repository struct {
	pool         *pgxpool.Pool
	versionBytes int
}

// New requires the existing MachineInfo OS-version byte budget from its
// versioned limits authority. There is intentionally no storage default.
func New(pool *pgxpool.Pool, maximumOSVersionBytes int) *Repository {
	return &Repository{pool: pool, versionBytes: maximumOSVersionBytes}
}

var canonicalVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`)

func (r *Repository) valid(in Input) bool {
	validVersion := func(s string) bool { return len(s) > 0 && len(s) <= r.versionBytes && canonicalVersion.MatchString(s) }
	if r.versionBytes <= 0 || !validVersion(in.MinimumOS) || (in.ObservedOS != "" && !validVersion(in.ObservedOS)) || (in.TargetOS != "" && !validVersion(in.TargetOS)) {
		return false
	}
	switch in.Reason {
	case OSVersionUnavailable:
		return in.ObservedOS == "" && in.TargetOS == "" && in.CatalogueSnapshotID == uuid.Nil
	case UpdateNotSupported, UpdateDeviceIDUnavailable, CatalogueUnavailable:
		return in.ObservedOS != "" && in.TargetOS == "" && in.CatalogueSnapshotID == uuid.Nil
	case NoEligibleRelease:
		return in.ObservedOS != "" && in.TargetOS == "" && in.CatalogueSnapshotID != uuid.Nil
	case SoftwareUpdateRequired:
		return in.ObservedOS != "" && in.TargetOS != "" && in.CatalogueSnapshotID != uuid.Nil
	default:
		return false
	}
}

// Lock serializes replacement and deletion only. It never waits for another
// refusal transaction and must be acquired before observing database time.
func Lock(ctx context.Context, tx pgx.Tx) error {
	var acquired bool
	if tx == nil || tx.QueryRow(ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended('brewmdm.ade-minimum-refusals/v1',0))`).Scan(&acquired) != nil || !acquired {
		return ErrUnavailable
	}
	return nil
}

// Record commits a whole replacement before returning. The caller must use the
// original request context; no background work or renewal is performed here.
func (r *Repository) Record(ctx context.Context, in Input) (Attempt, error) {
	if r == nil || r.pool == nil || ctx == nil {
		return Attempt{}, ErrUnavailable
	}
	if !r.valid(in) {
		return Attempt{}, ErrInvalid
	}
	var result Attempt
	err := store.WithTx(ctx, r.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if err := Lock(ctx, tx); err != nil {
			return err
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if _, err := currentWindow(ctx, tx); err != nil {
			return err
		}
		id, err := uuid.NewRandom()
		if err != nil {
			return ErrUnavailable
		}
		var observed, target any
		var snapshot any
		if in.ObservedOS != "" {
			observed = in.ObservedOS
		}
		if in.TargetOS != "" {
			target = in.TargetOS
		}
		if in.CatalogueSnapshotID != uuid.Nil {
			snapshot = in.CatalogueSnapshotID
		}
		return tx.QueryRow(ctx, `INSERT INTO mdm_ade_minimum_refusal_slots(reason,attempt_id,received_at,minimum_os,observed_os,target_os,catalogue_snapshot_id)
   VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(reason) DO UPDATE SET
   attempt_id=EXCLUDED.attempt_id,received_at=EXCLUDED.received_at,minimum_os=EXCLUDED.minimum_os,
   observed_os=EXCLUDED.observed_os,target_os=EXCLUDED.target_os,catalogue_snapshot_id=EXCLUDED.catalogue_snapshot_id
   RETURNING attempt_id,reason,received_at,minimum_os,observed_os,target_os,catalogue_snapshot_id`,
			in.Reason, id, now.UTC(), in.MinimumOS, observed, target, snapshot).Scan(&result.AttemptID, &result.Reason, &result.ReceivedAt, &result.MinimumOS, &result.ObservedOS, &result.TargetOS, &result.CatalogueSnapshotID)
	})
	if err != nil {
		return Attempt{}, ErrUnavailable
	}
	return result, nil
}

func currentWindow(ctx context.Context, tx pgx.Tx) (time.Duration, error) {
	policy, err := retentionpolicy.CurrentInTransaction(ctx, tx)
	if err != nil {
		return 0, ErrUnavailable
	}
	snapshot, err := policy.Snapshot()
	if err != nil {
		return 0, ErrUnavailable
	}
	window, ok := snapshot.Window("transient-auth-device-state")
	if !ok || window <= 0 {
		return 0, ErrUnavailable
	}
	return window, nil
}

// ListInTransaction is a transaction-bound read primitive, not an owner API.
// Its caller must establish a repeatable-read transaction and fresh persisted
// FleetRead authority in that same transaction before exposing these records.
func (r *Repository) ListInTransaction(ctx context.Context, tx pgx.Tx) ([]Attempt, error) {
	if r == nil || tx == nil || ctx == nil {
		return nil, ErrUnavailable
	}
	window, err := currentWindow(ctx, tx)
	if err != nil {
		return nil, err
	}
	now, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return nil, ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT attempt_id,reason,received_at,minimum_os,observed_os,target_os,catalogue_snapshot_id FROM mdm_ade_minimum_refusal_slots WHERE received_at>$1 ORDER BY reason`, now.Add(-window))
	if err != nil {
		return nil, ErrUnavailable
	}
	defer rows.Close()
	result := make([]Attempt, 0)
	for rows.Next() {
		var a Attempt
		if rows.Scan(&a.AttemptID, &a.Reason, &a.ReceivedAt, &a.MinimumOS, &a.ObservedOS, &a.TargetOS, &a.CatalogueSnapshotID) != nil {
			return nil, ErrUnavailable
		}
		result = append(result, a)
	}
	if rows.Err() != nil {
		return nil, ErrUnavailable
	}
	return result, nil
}
