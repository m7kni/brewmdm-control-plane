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
	state, conflict                           string
	incarnation, window, witness, installedBy *uuid.UUID
	versions, taps                            []string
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
	revision, requirements, err := deliveredRequirements(ctx, tx, deviceID)
	if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, errPolicyUnreadable) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range requirements {
		decision, err := decideRequirement(ctx, tx, deviceID, r)
		if err != nil {
			return err
		}
		if err := recordRequirementDecision(ctx, tx, deviceID, revision, actual, collected, now, r, decision); err != nil {
			return err
		}
	}
	// A package no longer required leaves the current view; its history stays.
	kinds, taps, tokens := make([]string, 0, len(requirements)), make([]string, 0, len(requirements)), make([]string, 0, len(requirements))
	for _, r := range requirements {
		kinds, taps, tokens = append(kinds, r.Kind), append(taps, r.Tap), append(tokens, r.Token)
	}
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

// deliveredRequirements reads the policy the device was last handed, not the
// one an owner may have activated since: adoption describes what the endpoint
// is enforcing.
func deliveredRequirements(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID) (int64, []requirement, error) {
	var revision, baselineRevision int64
	var raw []byte
	if err := tx.QueryRow(ctx, `SELECT delivery.effective_revision,baseline.revision,baseline.canonical_payload
 FROM policy_delivery_records delivery JOIN policy_baselines baseline ON baseline.revision=delivery.baseline_revision
 WHERE delivery.endpoint_id=$1 ORDER BY delivery.effective_revision DESC LIMIT 1`, deviceID).Scan(&revision, &baselineRevision, &raw); err != nil {
		return 0, nil, err
	}
	var payload protocol.EffectivePolicyPayloadV2
	if err := json.Unmarshal(raw, &payload); err != nil {
		return 0, nil, errPolicyUnreadable
	}
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
		return 0, nil, errPolicyUnreadable
	}
	payload, _ = policyname.Stored(payload)
	intent, err := policy.ReadUpgradeSafetyIntent(ctx, tx, baselineRevision)
	if err != nil {
		return 0, nil, err
	}
	return revision, policyRequirements(payload, intent), nil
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

func decideRequirement(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, r requirement) (requirementDecision, error) {
	rows, err := tx.Query(ctx, `SELECT tap_key FROM device_homebrew_inventory_current_packages WHERE device_id=$1 AND kind=$2 AND token=$3 ORDER BY tap_key`, deviceID, r.Kind, r.Token)
	if err != nil {
		return requirementDecision{}, err
	}
	taps, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return requirementDecision{}, err
	}
	d := requirementDecision{taps: taps, versions: []string{}}
	inRequiredTap := slices.Contains(taps, r.Tap)
	switch {
	case len(taps) == 0:
		d.state = StateAbsent
		return d, nil
	case !inRequiredTap && slices.Contains(taps, ""):
		d.state, d.conflict = StateConflict, ConflictTapUnverifiable
		return d, nil
	case !inRequiredTap:
		d.state, d.conflict = StateConflict, ConflictWrongTap
		return d, nil
	}
	s, err := lockState(ctx, tx, deviceID, r.Package)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && !s.present) {
		return requirementDecision{}, ErrWitnessUnavailable
	}
	if err != nil {
		return requirementDecision{}, err
	}
	if err := json.Unmarshal(s.versions, &d.versions); err != nil {
		return requirementDecision{}, err
	}
	d.incarnation, d.window, d.witness = &s.incarnation, &s.window, &s.witness
	if len(taps) > 1 {
		d.state, d.conflict = StateConflict, ConflictMixedTap
		return d, nil
	}
	if r.minimum != nil {
		for _, version := range d.versions {
			switch packageversion.ComparePackageVersionsV1(r.Kind, version, *r.minimum).Relation {
			case packageversion.RelationGreaterV1, packageversion.RelationEqualV1:
			case packageversion.RelationLessV1:
				if d.conflict == "" {
					d.conflict = ConflictOutOfWindow
				}
			default:
				d.conflict = ConflictVersionUnverifiable
			}
		}
		if d.conflict != "" {
			d.state = StateConflict
			return d, nil
		}
	}
	installedBy, err := platformInstall(ctx, tx, deviceID, r, s.incarnation)
	if err != nil {
		return requirementDecision{}, err
	}
	d.state, d.installedBy = StateAdopted, installedBy
	if installedBy != nil {
		d.state = StatePlatformInstalled
		return d, nil
	}
	inferred, err := installedWhileRequired(ctx, tx, deviceID, r, s.incarnation)
	if err != nil {
		return requirementDecision{}, err
	}
	if inferred {
		d.state = StatePlatformInstalled
	}
	return d, nil
}

// incarnationBounds returns when the witnessed incarnation began and the
// removal witness that ended the one before it, if any.
func incarnationBounds(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, r requirement, incarnation uuid.UUID) (time.Time, *time.Time, error) {
	var started time.Time
	var after *time.Time
	err := tx.QueryRow(ctx, `SELECT start.collected_at,
 (SELECT max(removal.collected_at) FROM homebrew_package_inventory_witnesses removal
  WHERE removal.device_id=start.device_id AND removal.kind=start.kind AND removal.tap_key=start.tap_key AND removal.token=start.token
  AND removal.transition_kind='removed' AND removal.collected_at<=start.collected_at)
 FROM homebrew_package_inventory_witnesses start
 WHERE start.device_id=$1 AND start.kind=$2 AND start.tap_key=$3 AND start.token=$4 AND start.incarnation_id=$5
 AND start.transition_kind IN ('first-witness','reappeared')`, deviceID, r.Kind, r.Tap, r.Token, incarnation).Scan(&started, &after)
	return started, after, err
}

// platformInstall finds a successfully executed platform install that is
// positively tied to the witnessed incarnation. Policy convergence and owner
// operations both run installs through the containment coordinator, so both
// leave a report, but the report carries no execution time and inventory
// carries no execution id, and the report's accepted_at is only when the
// server received it: a delayed report for an earlier incarnation would pass
// any test on it. The bound used instead is the policy revision the report
// executed under: the endpoint cannot have run it before the server first
// delivered that revision. So the report belongs to this incarnation only when
// that delivery came after the server last saw the endpoint without the
// package (the newest sighting of any earlier current inventory, which the
// recorded 'added' change says lacked it) and before the server first saw
// this incarnation. A start witness without that change record (a baseline,
// or carried history) correlates with no report, and provenance stays
// unproven: the package is not claimed as platform-installed on report
// evidence.
func platformInstall(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, r requirement, incarnation uuid.UUID) (*uuid.UUID, error) {
	var execution uuid.UUID
	err := tx.QueryRow(ctx, `SELECT report.execution_id
 FROM homebrew_package_inventory_witnesses start
 JOIN homebrew_inventory_observations seen ON seen.device_id=start.device_id AND seen.observation_id=(start.provenance->>'afterObservationId')::uuid
 CROSS JOIN LATERAL (SELECT max(prior.last_seen_accepted_at) AS last_seen_accepted_at FROM homebrew_inventory_observations prior
  WHERE prior.device_id=seen.device_id AND prior.became_current AND prior.collected_at<seen.collected_at) before
 JOIN homebrew_containment_reports report ON report.device_id=start.device_id
 JOIN policy_delivery_records delivery ON delivery.endpoint_id=report.device_id AND delivery.effective_revision=report.effective_revision
 WHERE start.device_id=$1 AND start.kind=$2 AND start.tap_key=$3 AND start.token=$4 AND start.incarnation_id=$5
 AND start.transition_kind IN ('first-witness','reappeared') AND start.provenance->>'kind'='package-change' AND start.provenance->>'changeKind'='added'
 AND report.operation='install' AND report.target_kind=$2 AND report.target_identity=$6
 AND report.outcome IN ('executed-contained','executed-with-admitted-divergence')
 AND delivery.delivered_at>before.last_seen_accepted_at AND delivery.delivered_at<seen.accepted_at
 ORDER BY delivery.delivered_at,report.execution_id LIMIT 1`, deviceID, r.Kind, r.Tap, r.Token, incarnation, r.Tap+"/"+r.Token).Scan(&execution)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &execution, nil
}

// installedWhileRequired is true when this ledger saw the required package
// missing from the required tap before this incarnation appeared, and the
// package stayed required from that sighting until now: the endpoint installs
// required packages itself, so the install is the platform's even when its
// report has not arrived yet. Absence seen in an earlier requirement period
// proves nothing: once the requirement lapsed, anyone could have installed it.
// The period is unbroken only while this device's current pointer for the
// package survives (removal deletes it) and every policy revision delivered
// after the absence decision's revision still requires the package (which
// also catches a requirement dropped and restored between two inventories).
// An incarnation already recorded as platform-installed keeps that provenance:
// it is a fact about that install, not about the requirement.
func installedWhileRequired(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, r requirement, incarnation uuid.UUID) (bool, error) {
	var established bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM homebrew_package_adoption_decisions
 WHERE device_id=$1 AND kind=$2 AND tap_key=$3 AND token=$4 AND incarnation_id=$5 AND state='platform-installed')`, deviceID, r.Kind, r.Tap, r.Token, incarnation).Scan(&established); err != nil {
		return false, err
	}
	if established {
		return true, nil
	}
	started, after, err := incarnationBounds(ctx, tx, deviceID, r, incarnation)
	if err != nil {
		return false, err
	}
	var revision int64
	err = tx.QueryRow(ctx, `SELECT decision.effective_revision FROM homebrew_package_adoption_decisions decision
 JOIN homebrew_package_adoption_current current ON current.device_id=decision.device_id AND current.kind=decision.kind AND current.tap_key=decision.tap_key AND current.token=decision.token
 WHERE decision.device_id=$1 AND decision.kind=$2 AND decision.tap_key=$3 AND decision.token=$4 AND decision.incarnation_id IS NULL
 AND decision.collected_at<$5 AND ($6::timestamptz IS NULL OR decision.collected_at>=$6)
 ORDER BY decision.effective_revision DESC,decision.collected_at DESC LIMIT 1`, deviceID, r.Kind, r.Tap, r.Token, started, after).Scan(&revision)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return requiredSince(ctx, tx, deviceID, r.Package, revision)
}

// requiredSince reports whether every policy revision delivered to the device
// after revision still requires the package. An unreadable revision counts as
// a break, so it never extends a requirement period.
func requiredSince(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, p Package, revision int64) (bool, error) {
	rows, err := tx.Query(ctx, `SELECT baseline.canonical_payload
 FROM policy_delivery_records delivery JOIN policy_baselines baseline ON baseline.revision=delivery.baseline_revision
 WHERE delivery.endpoint_id=$1 AND delivery.effective_revision>$2 ORDER BY delivery.effective_revision`, deviceID, revision)
	if err != nil {
		return false, err
	}
	payloads, err := pgx.CollectRows(rows, pgx.RowTo[[]byte])
	if err != nil {
		return false, err
	}
	for _, raw := range payloads {
		var payload protocol.EffectivePolicyPayloadV2
		if err := json.Unmarshal(raw, &payload); err != nil {
			return false, nil
		}
		if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
			return false, nil
		}
		payload, _ = policyname.Stored(payload)
		if !slices.ContainsFunc(policyRequirements(payload, nil), func(required requirement) bool { return required.Package == p }) {
			return false, nil
		}
	}
	return true, nil
}

func recordRequirementDecision(ctx context.Context, tx pgx.Tx, deviceID uuid.UUID, revision int64, observation uuid.UUID, collected, now time.Time, r requirement, d requirementDecision) error {
	versions, err := json.Marshal(d.versions)
	if err != nil {
		return err
	}
	taps, err := json.Marshal(d.taps)
	if err != nil {
		return err
	}
	var conflict *string
	if d.conflict != "" {
		conflict = &d.conflict
	}
	// Confirm matching evidence unless it only proved absence from the
	// required tap in an earlier requirement period. In that case replace the
	// pointer within this transaction with a decision from the new period.
	var previousRevision int64
	err = tx.QueryRow(ctx, `UPDATE homebrew_package_adoption_current current SET confirmed_observation_id=$5,confirmed_collected_at=$6
 FROM homebrew_package_adoption_decisions decision
 WHERE current.device_id=$1 AND current.kind=$2 AND current.tap_key=$3 AND current.token=$4 AND decision.id=current.decision_id
 AND decision.state=$7 AND decision.conflict IS NOT DISTINCT FROM $8 AND decision.incarnation_id IS NOT DISTINCT FROM $9
 AND decision.version_window_id IS NOT DISTINCT FROM $10 AND decision.minimum_version IS NOT DISTINCT FROM $11
 AND decision.observed_taps=$12::jsonb AND decision.install_execution_id IS NOT DISTINCT FROM $13
 RETURNING decision.effective_revision`,
		deviceID, r.Kind, r.Tap, r.Token, observation, collected, d.state, conflict, d.incarnation, d.window, r.minimum, taps, d.installedBy).Scan(&previousRevision)
	if err == nil {
		if d.incarnation != nil || previousRevision == revision {
			return nil
		}
		continuous, err := requiredSince(ctx, tx, deviceID, r.Package, previousRevision)
		if err != nil || continuous {
			return err
		}
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	id := uuid.New()
	if _, err := tx.Exec(ctx, `INSERT INTO homebrew_package_adoption_decisions
 (id,device_id,kind,tap_key,token,effective_revision,minimum_version,observation_id,collected_at,decided_at,state,conflict,incarnation_id,version_window_id,witness_id,observed_versions,observed_taps,install_execution_id)
 VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)`,
		id, deviceID, r.Kind, r.Tap, r.Token, revision, r.minimum, observation, collected, now, d.state, conflict, d.incarnation, d.window, d.witness, versions, taps, d.installedBy); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO homebrew_package_adoption_current (device_id,kind,tap_key,token,decision_id,confirmed_observation_id,confirmed_collected_at)
 VALUES($1,$2,$3,$4,$5,$6,$7)
 ON CONFLICT (device_id,kind,tap_key,token) DO UPDATE SET decision_id=excluded.decision_id,confirmed_observation_id=excluded.confirmed_observation_id,confirmed_collected_at=excluded.confirmed_collected_at`,
		deviceID, r.Kind, r.Tap, r.Token, id, observation, collected)
	return err
}
