package adoption

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-protocol/go/packageversion"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Requirement states. Adopted means a required package was already installed in
// the required tap and inside the policy version window, and the platform has
// no record of installing it, so it is taken under management as it stands:
// nothing is installed. Platform-installed means the platform installed that
// same incarnation. A conflict is never resolved here: it stays the recorded
// state until fresh inventory or a policy change makes it something else.
const (
	StateAbsent            = "absent"
	StateAdopted           = "adopted"
	StatePlatformInstalled = "platform-installed"
	StateConflict          = "conflict"
)

// Conflict reasons, each an operator decision.
const (
	ConflictWrongTap            = "wrong-tap"
	ConflictMixedTap            = "mixed-tap"
	ConflictTapUnverifiable     = "tap-unverifiable"
	ConflictOutOfWindow         = "out-of-window"
	ConflictVersionUnverifiable = "version-unverifiable"
)

type requirement struct {
	Package
	minimum *string
}

type requirementDecision struct {
	Kind        string     `json:"kind"`
	Tap         string     `json:"tap_key"`
	Token       string     `json:"token"`
	Minimum     *string    `json:"minimum_version"`
	State       string     `json:"state"`
	Conflict    string     `json:"conflict"`
	Incarnation *uuid.UUID `json:"incarnation_id"`
	Window      *uuid.UUID `json:"version_window_id"`
	Witness     *uuid.UUID `json:"witness_id"`
	InstalledBy *uuid.UUID `json:"install_execution_id"`
	Versions    []string   `json:"versions"`
	Taps        []string   `json:"taps"`
	Previous    *uuid.UUID `json:"previous_id"`
}

// EvaluateRequirements records the adoption state of every package the
// device's latest delivered policy requires. It runs in the inventory
// acceptance transaction, after CaptureInventory, holding the inventory head
// lock. It never creates or offers an operation. Stale inventory, or a device
// with no delivered policy, records nothing.
func EvaluateRequirements(ctx context.Context, tx pgx.Tx, deviceID, observationID uuid.UUID) error {
	if tx == nil || deviceID == uuid.Nil || observationID == uuid.Nil {
		return ErrInvalid
	}
	var actual uuid.UUID
	var collected, now time.Time
	if err := tx.QueryRow(ctx, `SELECT observation_id,collected_at,clock_timestamp() FROM device_homebrew_inventory_heads WHERE device_id=$1 FOR UPDATE`, deviceID).Scan(&actual, &collected, &now); err != nil {
		return err
	}
	if actual != observationID {
		return ErrObservationChanged
	}
	if collected.Before(now.Add(-sourceFreshness)) {
		return nil
	}
	policy, err := deliveredRequirements(ctx, tx, deviceID)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errPolicyUnreadable) {
		return nil
	}
	if err != nil {
		return err
	}
	requirements := policy.requirements
	kinds, taps, tokens := make([]string, len(requirements)), make([]string, len(requirements)), make([]string, len(requirements))
	for i, r := range requirements {
		kinds[i], taps[i], tokens[i] = r.Kind, r.Tap, r.Token
	}
	if len(requirements) != 0 {
		decisions, err := inventoryDecisions(ctx, tx, deviceID, requirements, kinds, taps, tokens)
		if err != nil {
			return err
		}
		if err := resolveHistory(ctx, tx, deviceID, policy, decisions); err != nil {
			return err
		}
		if err := recordRequirementDecisions(ctx, tx, deviceID, policy.revision, actual, collected, now, decisions); err != nil {
			return err
		}
	}
	// A package no longer required leaves the current view; its history stays.
	_, err = tx.Exec(ctx, `DELETE FROM homebrew_package_adoption_current current WHERE current.device_id=$1
 AND NOT EXISTS (SELECT 1 FROM unnest($2::text[],$3::text[],$4::text[]) AS required(kind,tap_key,token)
 WHERE required.kind=current.kind AND required.tap_key=current.tap_key AND required.token=current.token)`, deviceID, kinds, taps, tokens)
	return err
}

var errPolicyUnreadable = errors.New("delivered policy cannot be read")

// Stale reports whether the newest inventory that confirmed a decision is
// older than the source-evidence freshness bound, so that it no longer
// establishes the decision's state.
func Stale(confirmedCollectedAt, now time.Time) bool {
	return confirmedCollectedAt.Before(now.Add(-sourceFreshness))
}

type deliveredPolicy struct {
	revision, baseline int64
	requirements       []requirement
}

// deliveredRequirements reads the policy the device was last handed, not the
// one an owner may have activated since: adoption describes what the endpoint
// is enforcing.
func deliveredRequirements(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (deliveredPolicy, error) {
	var result deliveredPolicy
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT delivery.effective_revision,baseline.revision,baseline.canonical_payload
 FROM policy_delivery_records delivery JOIN policy_baselines baseline ON baseline.revision=delivery.baseline_revision
 WHERE delivery.endpoint_id=$1 ORDER BY delivery.effective_revision DESC LIMIT 1`, deviceID).Scan(&result.revision, &result.baseline, &raw); err != nil {
		return result, err
	}
	payload, err := decodePolicy(raw)
	if err != nil {
		return result, err
	}
	intent, err := policy.ReadUpgradeSafetyIntent(ctx, tx, result.baseline)
	if err != nil {
		return result, err
	}
	result.requirements = policyRequirements(payload, intent)
	return result, nil
}

func decodePolicy(raw []byte) (protocol.EffectivePolicyPayloadV2, error) {
	var payload protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		return payload, errPolicyUnreadable
	}
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
		return payload, errPolicyUnreadable
	}
	payload, _ = policyname.Stored(payload)
	return payload, nil
}

// policyRequirements is the version window: an upgrade-safety target version
// is the policy's lower bound for that package; no target means any installed
// version is inside the window. Advisory version locks grant no admission and
// do not narrow it.
func policyRequirements(payload protocol.EffectivePolicyPayloadV2, intent *policy.UpgradeSafetyIntent) []requirement {
	minimums := map[string]string{}
	if intent != nil {
		for _, entry := range intent.Packages {
			minimums[string(entry.Package.Kind)+"\x00"+entry.Package.Identity] = entry.TargetVersion
		}
	} else if payload.UpgradeSafety != nil {
		for _, entry := range payload.UpgradeSafety.Packages {
			minimums[string(entry.Package.Kind)+"\x00"+entry.Package.Identity] = entry.TargetVersion
		}
	}
	result := []requirement{}
	add := func(kind string, identities []string) {
		for _, identity := range identities {
			parts := strings.Split(identity, "/")
			if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
				continue
			}
			r := requirement{Package: Package{Kind: kind, Tap: parts[0] + "/" + parts[1], Token: parts[2]}}
			if minimum, ok := minimums[kind+"\x00"+identity]; ok {
				r.minimum = &minimum
			}
			result = append(result, r)
		}
	}
	add("formula", payload.Formulae.Required)
	add("cask", payload.Casks.Required)
	slices.SortFunc(result, func(a, b requirement) int {
		return strings.Compare(a.Kind+"\x00"+a.Tap+"\x00"+a.Token, b.Kind+"\x00"+b.Tap+"\x00"+b.Token)
	})
	return slices.CompactFunc(result, func(a, b requirement) bool { return a.Package == b.Package })
}

// Lock only required identities present in inventory. Ordinality preserves
// policyRequirements' package order regardless of database collation. The
// outer join keeps a missing witness distinct from an absent package.
func inventoryDecisions(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, requirements []requirement, kinds, taps, tokens []string) ([]requirementDecision, error) {
	rows, err := tx.Query(ctx, `WITH required AS (
 SELECT * FROM unnest($2::text[],$3::text[],$4::text[]) WITH ORDINALITY AS r(kind,tap_key,token,pos)
 ), locked AS (
 SELECT r.pos,s.present,s.incarnation_id,s.version_window_id,s.witness_id,s.versions
 FROM required r JOIN device_homebrew_inventory_current_packages p USING(kind,tap_key,token)
 JOIN homebrew_package_incarnations s USING(device_id,kind,tap_key,token)
 WHERE p.device_id=$1 ORDER BY r.pos FOR UPDATE OF s
 )
 SELECT r.pos,ARRAY(SELECT p.tap_key FROM device_homebrew_inventory_current_packages p
 WHERE p.device_id=$1 AND p.kind=r.kind AND p.token=r.token ORDER BY p.tap_key),
 COALESCE(s.present,false),s.incarnation_id,s.version_window_id,s.witness_id,s.versions
 FROM required r LEFT JOIN locked s USING(pos) ORDER BY r.pos`, deviceID, kinds, taps, tokens)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (requirementDecision, error) {
		var d requirementDecision
		var pos int
		var present bool
		if err := row.Scan(&pos, &d.Taps, &present, &d.Incarnation, &d.Window, &d.Witness, &d.Versions); err != nil {
			return d, err
		}
		r := requirements[pos-1]
		d.Kind, d.Tap, d.Token, d.Minimum = r.Kind, r.Tap, r.Token, r.minimum
		if !slices.Contains(d.Taps, r.Tap) {
			d.Versions = []string{}
			switch {
			case len(d.Taps) == 0:
				d.State = StateAbsent
			case slices.Contains(d.Taps, ""):
				d.State, d.Conflict = StateConflict, ConflictTapUnverifiable
			default:
				d.State, d.Conflict = StateConflict, ConflictWrongTap
			}
			return d, nil
		}
		if !present {
			return d, ErrWitnessUnavailable
		}
		d.Conflict = versionConflict(d)
		if d.Conflict != "" {
			d.State = StateConflict
		} else {
			d.State = StateAdopted
		}
		return d, nil
	})
}

func versionConflict(d requirementDecision) string {
	if len(d.Taps) > 1 {
		return ConflictMixedTap
	}
	if d.Minimum == nil {
		return ""
	}
	conflict := ""
	for _, version := range d.Versions {
		switch packageversion.ComparePackageVersionsV1(d.Kind, version, *d.Minimum).Relation {
		case packageversion.RelationGreaterV1, packageversion.RelationEqualV1:
		case packageversion.RelationLessV1:
			conflict = ConflictOutOfWindow
		default:
			return ConflictVersionUnverifiable
		}
	}
	return conflict
}

// A report is tied to an added incarnation only when its policy was first
// delivered between the last sighting without it and the first one with it.
// Report receipt time cannot establish that: an earlier report can be late.
// Otherwise keep established provenance or look for absence since the last
// removal, while the current pointer still exists.
func installEvidence(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, decisions []requirementDecision, since map[int]int64) error {
	rows, err := tx.Query(ctx, `WITH candidates AS (
 SELECT * FROM ROWS FROM (jsonb_to_recordset($2::jsonb) AS (kind text,tap_key text,token text,incarnation_id uuid,state text))
 WITH ORDINALITY AS r(kind,tap_key,token,incarnation_id,state,pos) WHERE state='adopted'
 )
 SELECT r.pos,start.collected_at,
 (SELECT report.execution_id FROM homebrew_inventory_observations seen
 JOIN homebrew_containment_reports report ON report.device_id=seen.device_id
 JOIN policy_delivery_records delivery ON delivery.endpoint_id=report.device_id AND delivery.effective_revision=report.effective_revision
 WHERE seen.device_id=$1 AND seen.observation_id=(start.provenance->>'afterObservationId')::uuid
 AND start.provenance->>'kind'='package-change' AND start.provenance->>'changeKind'='added'
 AND report.operation='install' AND report.target_kind=r.kind AND report.target_identity=r.tap_key||'/'||r.token
 AND report.outcome IN ('executed-contained','executed-with-admitted-divergence')
 AND delivery.delivered_at>(SELECT max(prior.last_seen_accepted_at) FROM homebrew_inventory_observations prior
 WHERE prior.device_id=seen.device_id AND prior.became_current AND prior.collected_at<seen.collected_at)
 AND delivery.delivered_at<seen.accepted_at ORDER BY delivery.delivered_at,report.execution_id LIMIT 1),
 EXISTS (SELECT 1 FROM homebrew_package_adoption_decisions d
 WHERE d.device_id=$1 AND d.kind=r.kind AND d.tap_key=r.tap_key AND d.token=r.token
 AND d.incarnation_id=r.incarnation_id AND d.state='platform-installed'),
 (SELECT max(d.effective_revision) FROM homebrew_package_adoption_decisions d
 JOIN homebrew_package_adoption_current c USING(device_id,kind,tap_key,token)
 WHERE d.device_id=$1 AND d.kind=r.kind AND d.tap_key=r.tap_key AND d.token=r.token AND d.incarnation_id IS NULL
 AND d.collected_at<start.collected_at AND NOT EXISTS (
 SELECT 1 FROM homebrew_package_inventory_witnesses removal WHERE removal.device_id=$1 AND removal.kind=r.kind
 AND removal.tap_key=r.tap_key AND removal.token=r.token AND removal.transition_kind='removed'
 AND removal.collected_at<=start.collected_at AND removal.collected_at>d.collected_at))
 FROM candidates r LEFT JOIN homebrew_package_inventory_witnesses start ON start.device_id=$1 AND start.kind=r.kind
 AND start.tap_key=r.tap_key AND start.token=r.token AND start.incarnation_id=r.incarnation_id
 AND start.transition_kind IN ('first-witness','reappeared')`, deviceID, decisions)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pos int
		var started *time.Time
		var execution *uuid.UUID
		var established bool
		var absence *int64
		if err := rows.Scan(&pos, &started, &execution, &established, &absence); err != nil {
			return err
		}
		d := &decisions[pos-1]
		switch {
		case execution != nil || established:
			d.State, d.InstalledBy = StatePlatformInstalled, execution
		case started == nil:
			return pgx.ErrNoRows
		case absence != nil:
			since[pos-1] = *absence
		}
	}
	return rows.Err()
}

// Only a matching absence (including a missing required tap) or an inferred
// install needs continuity. A witnessed install survives a policy change.
func resolveHistory(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, policy deliveredPolicy, decisions []requirementDecision) error {
	since := make(map[int]int64)
	if err := installEvidence(ctx, tx, deviceID, decisions, since); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `WITH required AS (
 SELECT * FROM ROWS FROM (jsonb_to_recordset($2::jsonb) AS (kind text,tap_key text,token text,state text,conflict text,
 incarnation_id uuid,version_window_id uuid,minimum_version text,taps jsonb,install_execution_id uuid))
 WITH ORDINALITY AS r(kind,tap_key,token,state,conflict,incarnation_id,version_window_id,minimum_version,taps,install_execution_id,pos)
 )
 SELECT r.pos,CASE WHEN d.state=r.state AND d.conflict IS NOT DISTINCT FROM NULLIF(r.conflict,'')
 AND d.incarnation_id IS NOT DISTINCT FROM r.incarnation_id AND d.version_window_id IS NOT DISTINCT FROM r.version_window_id
 AND d.minimum_version IS NOT DISTINCT FROM r.minimum_version AND d.observed_taps=r.taps
 AND d.install_execution_id IS NOT DISTINCT FROM r.install_execution_id THEN d.id END,d.effective_revision
 FROM required r JOIN homebrew_package_adoption_current c USING(kind,tap_key,token)
 JOIN homebrew_package_adoption_decisions d ON d.id=c.decision_id
 WHERE c.device_id=$1 ORDER BY r.pos FOR UPDATE OF c`, deviceID, decisions)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var pos int
		var id *uuid.UUID
		var revision int64
		if err := rows.Scan(&pos, &id, &revision); err != nil {
			return err
		}
		d := &decisions[pos-1]
		d.Previous = id
		if id != nil && d.Incarnation == nil && revision != policy.revision {
			since[pos-1] = revision
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(since) == 0 {
		return nil
	}
	if err := retainContinuous(ctx, tx, deviceID, policy, decisions, since); err != nil {
		return err
	}
	for i := range since {
		if decisions[i].Incarnation != nil {
			decisions[i].State = StatePlatformInstalled
			decisions[i].Previous = nil
		}
	}
	return nil
}

// For each baseline only its last delivery can add a break. The latest
// baseline already requires every candidate, so never decode it again.
func retainContinuous(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, policy deliveredPolicy, decisions []requirementDecision, since map[int]int64) error {
	oldest := policy.revision
	for _, revision := range since {
		oldest = min(oldest, revision)
	}
	if oldest == policy.revision {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT last_delivery.revision,b.canonical_payload FROM (
 SELECT baseline_revision,max(effective_revision) AS revision FROM policy_delivery_records
 WHERE endpoint_id=$1 AND effective_revision>$2 AND baseline_revision<>$3 GROUP BY baseline_revision
 ) last_delivery JOIN policy_baselines b ON b.revision=last_delivery.baseline_revision`, deviceID, oldest, policy.baseline)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var revision int64
		var raw []byte
		if err := rows.Scan(&revision, &raw); err != nil {
			return err
		}
		// An unreadable policy requires nothing for continuity purposes.
		required := make(map[Package]bool)
		if payload, err := decodePolicy(raw); err == nil {
			for _, r := range policyRequirements(payload, nil) {
				required[r.Package] = true
			}
		}
		for i, start := range since {
			if revision > start && !required[policy.requirements[i].Package] {
				if decisions[i].Incarnation == nil {
					decisions[i].Previous = nil
				}
				delete(since, i)
			}
		}
	}
	return rows.Err()
}

func recordRequirementDecisions(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, observation uuid.UUID, collected, now time.Time, decisions []requirementDecision) error {
	_, err := tx.Exec(ctx, `WITH changes AS MATERIALIZED (
 SELECT r.*,COALESCE(previous_id,gen_random_uuid()) AS id FROM ROWS FROM (jsonb_to_recordset($6::jsonb) AS (
 kind text,tap_key text,token text,minimum_version text,state text,conflict text,incarnation_id uuid,version_window_id uuid,
 witness_id uuid,versions jsonb,taps jsonb,install_execution_id uuid,previous_id uuid)) WITH ORDINALITY AS r
 ), inserted AS (
 INSERT INTO homebrew_package_adoption_decisions
 (id,device_id,kind,tap_key,token,effective_revision,minimum_version,observation_id,collected_at,decided_at,state,conflict,incarnation_id,version_window_id,witness_id,observed_versions,observed_taps,install_execution_id)
 SELECT id,$1,kind,tap_key,token,$2,minimum_version,$3,$4,$5,state,NULLIF(conflict,''),incarnation_id,version_window_id,witness_id,versions,taps,install_execution_id
 FROM changes WHERE previous_id IS NULL ORDER BY ordinality
 )
 INSERT INTO homebrew_package_adoption_current (device_id,kind,tap_key,token,decision_id,confirmed_observation_id,confirmed_collected_at)
 SELECT $1,kind,tap_key,token,id,$3,$4 FROM changes ORDER BY ordinality
 ON CONFLICT (device_id,kind,tap_key,token) DO UPDATE SET decision_id=excluded.decision_id,confirmed_observation_id=excluded.confirmed_observation_id,confirmed_collected_at=excluded.confirmed_collected_at`, deviceID, revision, observation, collected, now, decisions)
	return err
}
