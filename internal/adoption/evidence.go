// Package adoption preserves server-local package source evidence. These
// transaction-bound primitives grant no actor/session or policy authority.
// Unknown origin and unproven compatibility are not eligibility to adopt.
package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var (
	ErrObservationChanged = errors.New("package source observation changed")
	ErrWitnessUnavailable = errors.New("package source incarnation is not witnessed")
	ErrNotPresent         = errors.New("package source is not present")
	ErrTapConflict        = errors.New("package source tap differs from requested identity")
	ErrStale              = errors.New("package source evidence is stale")
	ErrInvalid            = errors.New("invalid package source coordinates")
)

// Package identifies an observed package, not a policy permission or requirement.
type Package struct{ Kind, Tap, Token string }

func (p Package) valid() bool { return (p.Kind == "formula" || p.Kind == "cask") && p.Token != "" }

type inventoryState struct {
	Package
	incarnation, window, witness  uuid.UUID
	observation, factsObservation uuid.UUID
	collected, factsCollected     time.Time
	present                       bool
	versions, facts, provenance   []byte
}

// CaptureOperationResult must run inside the authenticated result-acceptance
// transaction, after receipt insertion. Missing/failed receipts are refused.
// This records executed operations, never the cause of an installation.
func CaptureOperationResult(ctx context.Context, tx pgx.Tx, deviceID, operationID uuid.UUID) error {
	if tx == nil || deviceID == uuid.Nil || operationID == uuid.Nil {
		return ErrInvalid
	}
	tag, err := tx.Exec(ctx, `INSERT INTO homebrew_package_operation_evidence
 (device_id,operation_id,delivery_attempt_id,command_kind,package_kind,package_identity,result_digest,containment_report_digest,pre_state_digest,post_state_digest,accepted_at)
 SELECT receipt.endpoint_id,receipt.operation_id,receipt.delivery_attempt_id,operation.command_kind,operation.package_kind,operation.package_identity,
 receipt.result_digest,receipt.containment_report_digest,report.pre_state_digest,report.post_state_digest,receipt.accepted_at
 FROM operation_result_receipts receipt
 JOIN operations operation ON operation.id=receipt.operation_id
 JOIN homebrew_containment_reports report ON report.device_id=receipt.endpoint_id AND report.execution_id=receipt.operation_id AND report.request_digest=receipt.containment_report_digest
 WHERE receipt.endpoint_id=$1 AND receipt.operation_id=$2 AND receipt.terminal_state='succeeded'
 AND report.outcome IN ('executed-contained','executed-with-admitted-divergence')
 ON CONFLICT (device_id,operation_id) DO NOTHING`, deviceID, operationID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var replay bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM homebrew_package_operation_evidence evidence JOIN operation_result_receipts receipt ON receipt.endpoint_id=evidence.device_id AND receipt.operation_id=evidence.operation_id AND receipt.result_digest=evidence.result_digest WHERE evidence.device_id=$1 AND evidence.operation_id=$2 AND receipt.terminal_state='succeeded')`, deviceID, operationID).Scan(&replay); err != nil {
		return err
	}
	if !replay {
		return pgx.ErrNoRows
	}
	return nil
}

// OperationEvidence attests a positively accepted execution, not installation
// causality, policy compatibility, or a particular inventory incarnation.
type OperationEvidence struct {
	DeviceID, OperationID, DeliveryAttemptID  uuid.UUID
	CommandKind, PackageKind, PackageIdentity string
	ResultDigest, ContainmentReportDigest     []byte
	PreStateDigest                            string
	PostStateDigest                           *string
	AcceptedAt                                time.Time
	Stale                                     bool
}

func ReadOperationEvidence(ctx context.Context, tx pgx.Tx, deviceID, operationID uuid.UUID) (OperationEvidence, error) {
	if tx == nil || deviceID == uuid.Nil || operationID == uuid.Nil {
		return OperationEvidence{}, ErrInvalid
	}
	var e OperationEvidence
	var now time.Time
	err := tx.QueryRow(ctx, `SELECT device_id,operation_id,delivery_attempt_id,command_kind,package_kind,package_identity,result_digest,containment_report_digest,pre_state_digest,post_state_digest,accepted_at,clock_timestamp() FROM homebrew_package_operation_evidence WHERE device_id=$1 AND operation_id=$2`, deviceID, operationID).Scan(&e.DeviceID, &e.OperationID, &e.DeliveryAttemptID, &e.CommandKind, &e.PackageKind, &e.PackageIdentity, &e.ResultDigest, &e.ContainmentReportDigest, &e.PreStateDigest, &e.PostStateDigest, &e.AcceptedAt, &now)
	if err != nil {
		return OperationEvidence{}, err
	}
	e.Stale = e.AcceptedAt.Before(now.Add(-sourceFreshness))
	return e, nil
}

// CaptureInventory runs after projection, in the same transaction holding the
// inventory head lock. It witnesses only the real current head, including empty
// snapshots. Out-of-order observations must not call it. History compression is
// preserved: the exact head and package-facts observation remain separate.
func CaptureInventory(ctx context.Context, tx pgx.Tx, deviceID, observationID uuid.UUID) error {
	if tx == nil || deviceID == uuid.Nil || observationID == uuid.Nil {
		return ErrInvalid
	}
	var actual uuid.UUID
	var collected time.Time
	if err := tx.QueryRow(ctx, `SELECT observation_id,collected_at FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&actual, &collected); err != nil {
		return err
	}
	if actual != observationID {
		return ErrObservationChanged
	}
	rows, err := tx.Query(ctx, `SELECT package.kind,package.tap_key,package.token,package.observation_id,observation.collected_at,package.facts,
 CASE WHEN change.after_observation_id IS NOT NULL THEN jsonb_build_object('kind','package-change','afterObservationId',change.after_observation_id,'beforeObservationId',change.before_observation_id,'changeKind',change.change_kind,'beforeFacts',change.before_facts,'afterFacts',change.after_facts)
 ELSE jsonb_build_object('kind',CASE WHEN observation.projection_outcome='baseline' THEN 'baseline' ELSE 'carried-without-package-change' END) END
 FROM device_homebrew_inventory_current_packages package
 JOIN homebrew_inventory_observations observation ON observation.device_id=package.device_id AND observation.observation_id=package.observation_id
 LEFT JOIN device_homebrew_inventory_package_changes change ON change.device_id=package.device_id AND change.after_observation_id=package.observation_id AND change.kind=package.kind AND change.tap_key=package.tap_key AND change.token=package.token
 WHERE package.device_id=$1 ORDER BY package.kind,package.tap_key,package.token`, deviceID)
	if err != nil {
		return err
	}
	var current []inventoryState
	for rows.Next() {
		var s inventoryState
		if err := rows.Scan(&s.Kind, &s.Tap, &s.Token, &s.factsObservation, &s.factsCollected, &s.facts, &s.provenance); err != nil {
			rows.Close()
			return err
		}
		s.versions, err = observedVersions(s.Kind, s.facts)
		if err != nil {
			rows.Close()
			return err
		}
		current = append(current, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	previous, err := lockCurrentStates(ctx, tx, deviceID)
	if err != nil {
		return err
	}
	pending := make([]inventoryWrite, 0, len(current))
	for _, s := range current {
		old, found := previous[s.Package]
		transition := ""
		switch {
		case !found:
			transition = "first-witness"
			s.incarnation, s.window = uuid.New(), uuid.New()
		case !old.present:
			transition = "reappeared"
			s.incarnation, s.window = uuid.New(), uuid.New()
		default:
			// Normalized-history retention may remove a package-change row
			// while its facts observation is still current. Preserve the
			// already witnessed provenance, rather than downgrade it to an
			// apparent absence of change evidence on an unchanged heartbeat.
			if s.factsObservation == old.factsObservation {
				s.provenance = old.provenance
			}
			s.incarnation, s.window, s.witness = old.incarnation, old.window, old.witness
			equal, err := sameVersions(s.versions, old.versions)
			if err != nil {
				return err
			}
			if !equal {
				transition = "version-changed"
				s.window = uuid.New()
			}
		}
		pending = append(pending, writeFor(s, transition))
	}
	// Copy actual removal rows before normalized-history retention can delete them.
	rows, err = tx.Query(ctx, `SELECT state.kind,state.tap_key,state.token,state.incarnation_id,state.version_window_id,state.witness_id,
 state.facts_observation_id,state.facts_collected_at,state.facts,
 jsonb_build_object('kind','package-change','afterObservationId',change.after_observation_id,'beforeObservationId',change.before_observation_id,'changeKind',change.change_kind,'beforeFacts',change.before_facts,'afterFacts',change.after_facts)
 FROM homebrew_package_incarnations state
 JOIN device_homebrew_inventory_package_changes change ON change.device_id=state.device_id AND change.after_observation_id=$2 AND change.kind=state.kind AND change.tap_key=state.tap_key AND change.token=state.token AND change.change_kind='removed'
 WHERE state.device_id=$1 AND state.present AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages package WHERE package.device_id=state.device_id AND package.kind=state.kind AND package.tap_key=state.tap_key AND package.token=state.token)
 ORDER BY state.kind,state.tap_key,state.token`, deviceID, actual)
	if err != nil {
		return err
	}
	for rows.Next() {
		var s inventoryState
		if err := rows.Scan(&s.Kind, &s.Tap, &s.Token, &s.incarnation, &s.window, &s.witness, &s.factsObservation, &s.factsCollected, &s.facts, &s.provenance); err != nil {
			rows.Close()
			return err
		}
		s.versions = []byte("[]")
		pending = append(pending, writeFor(s, "removed"))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if err := saveInventory(ctx, tx, deviceID, actual, collected, pending); err != nil {
		return err
	}
	// Refuse an unaccounted disappearance rather than leave prior applicability
	// alive if a writer bypassed the inventory change ledger.
	var unaccounted bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM homebrew_package_incarnations state WHERE state.device_id=$1 AND state.present AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages package WHERE package.device_id=state.device_id AND package.kind=state.kind AND package.tap_key=state.tap_key AND package.token=state.token))`, deviceID).Scan(&unaccounted); err != nil {
		return err
	}
	if unaccounted {
		return fmt.Errorf("inventory disappearance lacks removal provenance: %w", ErrInvalid)
	}
	return nil
}

func lockState(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, p Package) (inventoryState, error) {
	s := inventoryState{Package: p}
	err := tx.QueryRow(ctx, `SELECT incarnation_id,version_window_id,witness_id,present,observation_id,collected_at,facts_observation_id,facts_collected_at,versions,facts,provenance
 FROM homebrew_package_incarnations WHERE device_id=$1 AND kind=$2 AND tap_key=$3 AND token=$4 FOR UPDATE`, deviceID, p.Kind, p.Tap, p.Token).Scan(&s.incarnation, &s.window, &s.witness, &s.present, &s.observation, &s.collected, &s.factsObservation, &s.factsCollected, &s.versions, &s.facts, &s.provenance)
	return s, err
}

// The head lock serialises captures for this Mac. Lock only the states
// represented in this snapshot, in package order.
func lockCurrentStates(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (map[Package]inventoryState, error) {
	rows, err := tx.Query(ctx, `SELECT kind,tap_key,token,s.incarnation_id,s.version_window_id,s.witness_id,
 s.present,s.facts_observation_id,s.versions,s.provenance
 FROM homebrew_package_incarnations s
 JOIN device_homebrew_inventory_current_packages USING(device_id,kind,tap_key,token)
 WHERE device_id=$1 ORDER BY kind,tap_key,token FOR UPDATE OF s`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	previous := make(map[Package]inventoryState)
	for rows.Next() {
		var s inventoryState
		if err := rows.Scan(&s.Kind, &s.Tap, &s.Token, &s.incarnation, &s.window, &s.witness, &s.present, &s.factsObservation, &s.versions, &s.provenance); err != nil {
			return nil, err
		}
		previous[s.Package] = s
	}
	return previous, rows.Err()
}

type inventoryWrite struct {
	Kind             string          `json:"kind"`
	Tap              string          `json:"tap_key"`
	Token            string          `json:"token"`
	Incarnation      uuid.UUID       `json:"incarnation_id"`
	Window           uuid.UUID       `json:"version_window_id"`
	Witness          uuid.UUID       `json:"witness_id"`
	Transition       string          `json:"transition_kind"`
	FactsObservation uuid.UUID       `json:"facts_observation_id"`
	FactsCollected   time.Time       `json:"facts_collected_at"`
	Versions         json.RawMessage `json:"versions"`
	Facts            json.RawMessage `json:"facts"`
	Provenance       json.RawMessage `json:"provenance"`
}

func writeFor(s inventoryState, transition string) inventoryWrite {
	if transition != "" {
		s.witness = uuid.New()
	}
	return inventoryWrite{Kind: s.Kind, Tap: s.Tap, Token: s.Token, Incarnation: s.incarnation, Window: s.window,
		Witness: s.witness, Transition: transition, FactsObservation: s.factsObservation, FactsCollected: s.factsCollected,
		Versions: s.versions, Facts: s.facts, Provenance: s.provenance}
}

// Use one set of rows for both writes. Only real transitions insert a
// witness. The other states keep their witness while moving to the new head.
func saveInventory(ctx context.Context, tx pgx.Tx, deviceID, observation uuid.UUID, collected time.Time, pending []inventoryWrite) error {
	if len(pending) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `WITH changes AS MATERIALIZED (
 SELECT * FROM jsonb_to_recordset($4::jsonb) AS x(kind text,tap_key text,token text,incarnation_id uuid,
 version_window_id uuid,witness_id uuid,transition_kind text,facts_observation_id uuid,
 facts_collected_at timestamptz,versions jsonb,facts jsonb,provenance jsonb)
 ), witnesses AS (
 INSERT INTO homebrew_package_inventory_witnesses
 (id,device_id,kind,tap_key,token,incarnation_id,version_window_id,transition_kind,observation_id,collected_at,facts_observation_id,facts_collected_at,versions,facts,provenance)
 SELECT witness_id,$1,kind,tap_key,token,incarnation_id,version_window_id,transition_kind,$2,$3,facts_observation_id,facts_collected_at,versions,facts,provenance
 FROM changes WHERE transition_kind <> ''
 )
 INSERT INTO homebrew_package_incarnations
 (device_id,kind,tap_key,token,incarnation_id,version_window_id,present,observation_id,collected_at,facts_observation_id,facts_collected_at,versions,facts,provenance,witness_id)
 SELECT $1,kind,tap_key,token,incarnation_id,version_window_id,transition_kind <> 'removed',$2,$3,facts_observation_id,facts_collected_at,versions,facts,provenance,witness_id
 FROM changes
 ON CONFLICT(device_id,kind,tap_key,token) DO UPDATE SET incarnation_id=excluded.incarnation_id,version_window_id=excluded.version_window_id,present=excluded.present,observation_id=excluded.observation_id,collected_at=excluded.collected_at,facts_observation_id=excluded.facts_observation_id,facts_collected_at=excluded.facts_collected_at,versions=excluded.versions,facts=excluded.facts,provenance=excluded.provenance,witness_id=excluded.witness_id`, deviceID, observation, collected, pending)
	return err
}

// Versions are a set of verbatim observed version strings, not a semantic range.
// Installation-request flags and unrelated facts do not change this window.
func observedVersions(kind string, facts []byte) ([]byte, error) {
	var parsed struct {
		Installed []struct {
			Version string `json:"version"`
		} `json:"installed"`
		InstalledVersion string `json:"installedVersion"`
	}
	if err := json.Unmarshal(facts, &parsed); err != nil {
		return nil, err
	}
	versions := []string{}
	if kind == "formula" {
		for _, v := range parsed.Installed {
			if v.Version == "" {
				return nil, ErrInvalid
			}
			versions = append(versions, v.Version)
		}
	} else if kind == "cask" && parsed.InstalledVersion != "" {
		versions = append(versions, parsed.InstalledVersion)
	} else {
		return nil, ErrInvalid
	}
	if len(versions) == 0 {
		return nil, ErrInvalid
	}
	slices.Sort(versions)
	return json.Marshal(slices.Compact(versions))
}
func sameVersions(a, b []byte) (bool, error) {
	var av, bv []string
	if err := json.Unmarshal(a, &av); err != nil {
		return false, err
	}
	if err := json.Unmarshal(b, &bv); err != nil {
		return false, err
	}
	return slices.Equal(av, bv), nil
}
