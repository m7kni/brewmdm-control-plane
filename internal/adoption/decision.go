package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The owner-selected source-evidence freshness bound, not a wire numeric limit.
const sourceFreshness = 7 * 24 * time.Hour

// SourceDecision is immutable history. Applicability describes only whether that
// same observation's evidence remains applicable, never policy compliance.
// Origin remains unknown even when positive managed-operation evidence exists:
// current inventory cannot correlate its version to a result post-state digest.
// No positive adoption/installation verdict is admitted by this source-only API.
type SourceDecision struct {
	ID, DeviceID                              uuid.UUID
	Package                                   Package
	ObservationID, FactsObservationID         uuid.UUID
	CollectedAt, FactsCollectedAt, DecidedAt  time.Time
	IncarnationID, VersionWindowID, WitnessID uuid.UUID
	Versions                                  []string
	Facts, Provenance                         json.RawMessage
	Origin, Compatibility, Applicability      string
}

// RecordSourceDecision requires an exact current observation and fresh source
// evidence. The caller still owns actor/session/target authority. A requested
// package identity grants no requirement, compatibility or adoption authority.
// Repeating an observation returns its existing immutable decision.
func RecordSourceDecision(ctx context.Context, tx pgx.Tx, deviceID, expectedObservationID uuid.UUID, p Package) (SourceDecision, error) {
	if tx == nil || deviceID == uuid.Nil || expectedObservationID == uuid.Nil || !p.valid() {
		return SourceDecision{}, ErrInvalid
	}
	var actual uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT observation_id FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&actual); err != nil {
		return SourceDecision{}, err
	}
	if actual != expectedObservationID {
		return SourceDecision{}, ErrObservationChanged
	}
	s, err := lockState(ctx, tx, deviceID, p)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !s.present) {
		var expectedPresent, otherTap bool
		if err := tx.QueryRow(ctx, `SELECT
		 EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages WHERE device_id=$1 AND kind=$2 AND token=$3 AND tap_key=$4),
		 EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages WHERE device_id=$1 AND kind=$2 AND token=$3 AND tap_key<>$4)`, deviceID, p.Kind, p.Token, p.Tap).Scan(&expectedPresent, &otherTap); err != nil {
			return SourceDecision{}, err
		}
		if expectedPresent {
			return SourceDecision{}, ErrWitnessUnavailable
		}
		if otherTap {
			return SourceDecision{}, ErrTapConflict
		}
		return SourceDecision{}, ErrNotPresent
	}
	if err != nil {
		return SourceDecision{}, err
	}
	if s.observation != actual {
		return SourceDecision{}, ErrObservationChanged
	}
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return SourceDecision{}, err
	}
	if s.collected.Before(now.Add(-sourceFreshness)) {
		return SourceDecision{}, ErrStale
	}
	id := uuid.New()
	if err := tx.QueryRow(ctx, `INSERT INTO homebrew_package_source_decisions
 (id,device_id,kind,tap_key,token,observation_id,collected_at,decided_at,incarnation_id,version_window_id,witness_id,facts_observation_id,facts_collected_at,versions,facts,provenance,origin,compatibility)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'unknown','unproven')
 ON CONFLICT(device_id,kind,tap_key,token,observation_id) DO NOTHING
 RETURNING id`, id, deviceID, p.Kind, p.Tap, p.Token, actual, s.collected, now, s.incarnation, s.window, s.witness, s.factsObservation, s.factsCollected, s.versions, s.facts, s.provenance).Scan(&id); err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return SourceDecision{}, err
		}
		if err := tx.QueryRow(ctx, `SELECT id FROM homebrew_package_source_decisions WHERE device_id=$1 AND kind=$2 AND tap_key=$3 AND token=$4 AND observation_id=$5`, deviceID, p.Kind, p.Tap, p.Token, actual).Scan(&id); err != nil {
			return SourceDecision{}, err
		}
	}
	return ReadSourceDecision(ctx, tx, deviceID, id)
}

// ReadSourceDecision needs no retained raw observation or operation receipt.
// A disappeared or changed-then-restored version never revives an old decision.
// deviceID is an explicit scope coordinate, not authorization by itself.
func ReadSourceDecision(ctx context.Context, tx pgx.Tx, deviceID, id uuid.UUID) (SourceDecision, error) {
	if tx == nil || deviceID == uuid.Nil || id == uuid.Nil {
		return SourceDecision{}, ErrInvalid
	}
	var d SourceDecision
	var versions []byte
	var present bool
	var incarnation, window uuid.UUID
	var currentCollected, now time.Time
	err := tx.QueryRow(ctx, `SELECT decision.id,decision.device_id,decision.kind,decision.tap_key,decision.token,decision.observation_id,decision.collected_at,decision.decided_at,
 decision.incarnation_id,decision.version_window_id,decision.witness_id,decision.facts_observation_id,decision.facts_collected_at,decision.versions,decision.facts,decision.provenance,decision.origin,decision.compatibility,
 state.present,state.incarnation_id,state.version_window_id,state.collected_at,clock_timestamp()
 FROM homebrew_package_source_decisions decision
 JOIN homebrew_package_incarnations state ON state.device_id=decision.device_id AND state.kind=decision.kind AND state.tap_key=decision.tap_key AND state.token=decision.token
 WHERE decision.device_id=$1 AND decision.id=$2`, deviceID, id).Scan(&d.ID, &d.DeviceID, &d.Package.Kind, &d.Package.Tap, &d.Package.Token, &d.ObservationID, &d.CollectedAt, &d.DecidedAt, &d.IncarnationID, &d.VersionWindowID, &d.WitnessID, &d.FactsObservationID, &d.FactsCollectedAt, &versions, &d.Facts, &d.Provenance, &d.Origin, &d.Compatibility, &present, &incarnation, &window, &currentCollected, &now)
	if err != nil {
		return SourceDecision{}, err
	}
	if err := json.Unmarshal(versions, &d.Versions); err != nil {
		return SourceDecision{}, err
	}
	switch {
	case !present:
		d.Applicability = "disappeared"
	case incarnation != d.IncarnationID:
		d.Applicability = "needs-fresh-decision"
	case window != d.VersionWindowID:
		d.Applicability = "version-changed"
	case d.CollectedAt.Before(now.Add(-sourceFreshness)) || currentCollected.Before(now.Add(-sourceFreshness)):
		d.Applicability = "stale"
	default:
		d.Applicability = "observed-version-window"
	}
	return d, nil
}
