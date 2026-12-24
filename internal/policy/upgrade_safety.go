package policy

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/policy/baseline"
	"github.com/m7kni/brewmdm-control-plane/internal/policyname"
	"github.com/m7kni/brewmdm-control-plane/internal/store/policydb"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/m7kni/brewmdm-protocol/go/upgradesafety"
)

// UpgradeSafetyIntent is the authored policy, not the signed device payload.
// Offsets are relative to when the device first qualifies for a deadline.
type UpgradeSafetyIntent struct {
	QuietHours protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours `json:"quietHours"`
	Packages   []UpgradeSafetyPackageIntent                            `json:"packages"`
}

// UpgradeSafetyPackageIntent does not accept a requirement ID or absolute time.
type UpgradeSafetyPackageIntent struct {
	Package               protocol.EffectivePolicyBundleV2PackageReference                     `json:"package"`
	TargetVersion         string                                                               `json:"targetVersion"`
	BlockingBehavior      protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehavior `json:"blockingBehavior"`
	BlockingProcesses     []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess       `json:"blockingProcesses"`
	DeadlineOffsetSeconds *uint64                                                              `json:"deadlineOffsetSeconds"`
}

// NewUpgradeSafetyAuthoring replaces only the authored safety rules, including
// an explicit empty set. The browser supplies no other policy terms. Activation
// validates the rules against the locked revision before asking for step-up.
func NewUpgradeSafetyAuthoring(intent UpgradeSafetyIntent) AuthoringInput {
	intent.Packages = slices.Clone(intent.Packages)
	for i := range intent.Packages {
		rule := &intent.Packages[i]
		rule.BlockingProcesses = slices.Clone(rule.BlockingProcesses)
		if rule.DeadlineOffsetSeconds != nil {
			value := *rule.DeadlineOffsetSeconds
			rule.DeadlineOffsetSeconds = &value
		}
	}
	return AuthoringInput{upgradeSafetyIntent: &intent, upgradeSafetyOnly: true}
}

func (input AuthoringInput) withUpgradeSafetyIntent(intent UpgradeSafetyIntent) (AuthoringInput, error) {
	if len(input.canonical) == 0 || input.payload.UpgradeSafety != nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	normalized, err := normalizeUpgradeSafetyIntent(input.payload, intent)
	if err != nil {
		return AuthoringInput{}, err
	}
	input.upgradeSafetyIntent = &normalized
	return input, nil
}

func normalizeUpgradeSafetyIntent(payload protocol.EffectivePolicyPayloadV2, intent UpgradeSafetyIntent) (UpgradeSafetyIntent, error) {
	if intent.Packages == nil {
		return UpgradeSafetyIntent{}, ErrActivationInvalid
	}
	intent.Packages = slices.Clone(intent.Packages)
	for i := range intent.Packages {
		intent.Packages[i].Package.Identity = policyname.Package(intent.Packages[i].Package.Identity)
	}
	slices.SortFunc(intent.Packages, func(a, b UpgradeSafetyPackageIntent) int {
		return strings.Compare(upgradePackageKey(a.Package), upgradePackageKey(b.Package))
	})
	for i := range intent.Packages {
		rule := &intent.Packages[i]
		if !upgradePackageRequired(payload, rule.Package) || strings.IndexByte(rule.TargetVersion, 0) >= 0 || rule.BlockingProcesses == nil {
			return UpgradeSafetyIntent{}, ErrActivationInvalid
		}
		if rule.DeadlineOffsetSeconds != nil {
			offset := *rule.DeadlineOffsetSeconds
			if offset > upgradesafety.MaximumUpgradeDeadlineHorizonSeconds {
				return UpgradeSafetyIntent{}, ErrActivationInvalid
			}
			rule.DeadlineOffsetSeconds = &offset
		}
		rule.BlockingProcesses = slices.Clone(rule.BlockingProcesses)
		slices.SortFunc(rule.BlockingProcesses, func(a, b protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess) int {
			return strings.Compare(a.Value, b.Value)
		})
	}
	payload.UpgradeSafety = largestUpgradeSafetyProjection(&intent)
	if _, err := protocol.CanonicalizeEffectivePolicyPayloadV2(payload); err != nil {
		return UpgradeSafetyIntent{}, ErrActivationInvalid
	}
	return intent, nil
}

// Check the largest signed member at authoring, including deadlines that may
// already exist even when the saved delay is null. None of these values is served.
func largestUpgradeSafetyProjection(intent *UpgradeSafetyIntent) *protocol.EffectivePolicyBundleV2UpgradeSafety {
	deadline := upgradesafety.MaximumUnixSeconds
	result := &protocol.EffectivePolicyBundleV2UpgradeSafety{QuietHours: intent.QuietHours, Packages: make([]protocol.EffectivePolicyBundleV2UpgradeSafetyPackage, 0, len(intent.Packages))}
	for _, rule := range intent.Packages {
		result.Packages = append(result.Packages, rule.project("00000000-0000-4000-8000-000000000000", &deadline))
	}
	return result
}

func (rule UpgradeSafetyPackageIntent) project(id string, deadline *uint64) protocol.EffectivePolicyBundleV2UpgradeSafetyPackage {
	return protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{
		Package: rule.Package, TargetVersion: rule.TargetVersion, BlockingBehavior: rule.BlockingBehavior,
		BlockingProcesses: rule.BlockingProcesses, UpgradeRequirementID: id, DeadlineAt: deadline,
	}
}

func upgradePackageKey(ref protocol.EffectivePolicyBundleV2PackageReference) string {
	return string(ref.Kind) + "\x00" + ref.Identity
}

func upgradePackageRequired(payload protocol.EffectivePolicyPayloadV2, ref protocol.EffectivePolicyBundleV2PackageReference) bool {
	_, found := slices.BinarySearch(upgradePackageSection(payload, ref).Required, ref.Identity)
	return found
}

func upgradePackageSection(payload protocol.EffectivePolicyPayloadV2, ref protocol.EffectivePolicyBundleV2PackageReference) protocol.EffectivePolicySectionV2 {
	switch ref.Kind {
	case protocol.EffectivePolicyBundleV2PackageReferenceKindFormula:
		return payload.Formulae
	case protocol.EffectivePolicyBundleV2PackageReferenceKindCask:
		return payload.Casks
	default:
		return protocol.EffectivePolicySectionV2{}
	}
}

// ReadUpgradeSafetyIntent reads the immutable authoring sidecar for this
// exact revision. A device delivery must not pick up a newer target. Packages
// have the names Homebrew reports; of two rules for one, the earlier deadline
// stands.
func ReadUpgradeSafetyIntent(ctx context.Context, tx pgx.Tx, revision int64) (*UpgradeSafetyIntent, error) {
	if revision == 0 {
		return nil, nil
	}
	var intent UpgradeSafetyIntent
	err := tx.QueryRow(ctx, `SELECT intent FROM policy_upgrade_safety_intents WHERE baseline_revision=$1`, revision).Scan(&intent)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil || len(intent.Packages) == 0 {
		return nil, ErrPolicyUnavailable
	}
	renamed := false
	for i := range intent.Packages {
		ref := &intent.Packages[i].Package
		short := policyname.Package(ref.Identity)
		renamed = renamed || short != ref.Identity
		ref.Identity = short
	}
	if renamed {
		slices.SortStableFunc(intent.Packages, func(a, b UpgradeSafetyPackageIntent) int {
			return cmp.Or(strings.Compare(upgradePackageKey(a.Package), upgradePackageKey(b.Package)), policyname.EarlierFirst(a.DeadlineOffsetSeconds, b.DeadlineOffsetSeconds))
		})
		intent.Packages = slices.CompactFunc(intent.Packages, func(a, b UpgradeSafetyPackageIntent) bool { return a.Package == b.Package })
	}
	return &intent, nil
}

// Bind the upgrade-only editor to the exact current fleet baseline without
// reconstructing any other terms from browser data or a lossy read model.
func upgradeSafetyAuthoringAtRevision(ctx context.Context, queries *policydb.Queries, revision int64, intent *UpgradeSafetyIntent) (AuthoringInput, error) {
	if revision <= 0 || intent == nil {
		return AuthoringInput{}, ErrActivationInvalid
	}
	baseline, err := queries.GetCurrentPolicyBaseline(ctx, revision)
	if err != nil {
		return AuthoringInput{}, publishFailure(err)
	}
	payload, canonical, err := projectEffectivePayloadV2(baseline, readerProjectionV1{upgradeSafety: true})
	if err != nil {
		return AuthoringInput{}, err
	}
	return (AuthoringInput{payload: payload, canonical: canonical}).withUpgradeSafetyIntent(*intent)
}

func publishUpgradeSafetyIntent(ctx context.Context, tx pgx.Tx, input AuthoringInput, previous, revision int64) (*UpgradeSafetyIntent, error) {
	intent := input.upgradeSafetyIntent
	if intent == nil && input.payload.UpgradeSafety == nil {
		prior, err := ReadUpgradeSafetyIntent(ctx, tx, previous)
		if err != nil {
			return nil, err
		}
		if prior != nil {
			prior.Packages = slices.DeleteFunc(prior.Packages, func(rule UpgradeSafetyPackageIntent) bool {
				return !upgradePackageRequired(input.payload, rule.Package)
			})
			intent = prior
		}
	}
	if intent == nil || len(intent.Packages) == 0 {
		return nil, nil
	}
	validated, err := normalizeUpgradeSafetyIntent(input.payload, *intent)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO policy_upgrade_safety_intents (baseline_revision,intent) VALUES ($1,$2::jsonb)`, revision, validated); err != nil {
		return nil, publishFailure(err)
	}
	return &validated, nil
}

func wrapUpgradeSafetyWrite(err error) error {
	if err != nil {
		return publishFailure(err)
	}
	return nil
}

// Prune on publication, not only on poll: a device can miss both a removal
// and re-add. The locked policy_state serialises pruning with first issue.
func prunePublishedUpgradeRequirements(ctx context.Context, tx pgx.Tx, queries *policydb.Queries, fleetRevision int64) error {
	rows, err := tx.Query(ctx, `SELECT DISTINCT device_id FROM policy_upgrade_requirements ORDER BY device_id`)
	if err != nil {
		return publishFailure(err)
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		return publishFailure(err)
	}
	if len(devices) == 0 {
		return nil
	}
	selections, err := baseline.SelectMany(ctx, tx, fleetRevision, devices)
	if err != nil {
		return ErrPolicyUnavailable
	}
	followers := make(map[int64][]uuid.UUID)
	for _, device := range devices {
		revision := selections[device].Revision
		if revision == 0 {
			return ErrPolicyNotFound
		}
		followers[revision] = append(followers[revision], device)
	}
	for _, revision := range slices.Sorted(maps.Keys(followers)) {
		selected, err := queries.GetCurrentPolicyBaseline(ctx, revision)
		if err != nil {
			return err
		}
		payload, _, err := projectEffectivePayloadV2(selected, readerProjectionV1{})
		if err != nil {
			return err
		}
		if err := pruneUpgradeRequirements(ctx, tx, followers[revision], payload); err != nil {
			return err
		}
	}
	return nil
}

func pruneUpgradeRequirements(ctx context.Context, tx pgx.Tx, devices []uuid.UUID, payload protocol.EffectivePolicyPayloadV2) error {
	_, err := tx.Exec(ctx, `DELETE FROM policy_upgrade_requirements WHERE device_id=ANY($1::uuid[]) AND NOT (
		(kind='formula' AND package_identity=ANY($2::text[])) OR (kind='cask' AND package_identity=ANY($3::text[])))`,
		devices, append([]string{}, payload.Formulae.Required...), append([]string{}, payload.Casks.Required...))
	return wrapUpgradeSafetyWrite(err)
}

// projectUpgradeSafety is called only by an authenticated capable reader,
// while policy_state and the device authority are locked. It never creates
// or modifies an operation. A missing report is not evidence of upgrade need.
func projectUpgradeSafety(ctx context.Context, tx pgx.Tx, device uuid.UUID, at time.Time, baselineRevision int64, payload protocol.EffectivePolicyPayloadV2) (*protocol.EffectivePolicyBundleV2UpgradeSafety, bool, error) {
	intent, err := ReadUpgradeSafetyIntent(ctx, tx, baselineRevision)
	if err != nil || intent == nil {
		return payload.UpgradeSafety, false, err
	}
	if payload.UpgradeSafety != nil {
		return nil, false, ErrPolicyUnavailable
	}
	// policyname.Stored drops a requirement that a prohibition overrides, and
	// its upgrade rule goes with it.
	intent.Packages = slices.DeleteFunc(intent.Packages, func(rule UpgradeSafetyPackageIntent) bool {
		return slices.Contains(upgradePackageSection(payload, rule.Package).Prohibited, rule.Package.Identity)
	})
	intentValue, err := normalizeUpgradeSafetyIntent(payload, *intent)
	observedAt := at.Unix()
	if err != nil || observedAt < 0 || observedAt > int64(upgradesafety.MaximumUnixSeconds-upgradesafety.MaximumUpgradeDeadlineHorizonSeconds) {
		return nil, false, ErrPolicyUnavailable
	}
	type candidate struct {
		Kind     string  `json:"kind"`
		Identity string  `json:"identity"`
		Tap      string  `json:"tap"`
		Token    string  `json:"token"`
		Target   string  `json:"target"`
		Offset   *uint64 `json:"offset_seconds"`
	}
	candidates := make([]candidate, 0, len(intentValue.Packages))
	rules := make(map[string]UpgradeSafetyPackageIntent, len(intentValue.Packages))
	for _, rule := range intentValue.Packages {
		cut := strings.LastIndexByte(rule.Package.Identity, '/')
		if cut <= 0 || cut == len(rule.Package.Identity)-1 {
			return nil, false, ErrPolicyUnavailable
		}
		candidates = append(candidates, candidate{string(rule.Package.Kind), rule.Package.Identity, rule.Package.Identity[:cut], rule.Package.Identity[cut+1:], rule.TargetVersion, rule.DeadlineOffsetSeconds})
		rules[upgradePackageKey(rule.Package)] = rule
	}
	raw, err := json.Marshal(candidates)
	if err != nil {
		return nil, false, ErrPolicyUnavailable
	}
	// Match the accepted package projection, not unverified catalogue metadata
	// or the raw inventory envelope. Ambiguous tap evidence cannot start a clock.
	// Include unchanged anchors without writing a new heap row on every poll.
	rows, err := tx.Query(ctx, `WITH eligible AS (
		SELECT rule.kind, rule.identity AS package_identity, rule.offset_seconds
		FROM jsonb_to_recordset($3::jsonb) AS rule(kind text, identity text, tap text, token text, target text, offset_seconds bigint)
		JOIN device_homebrew_inventory_current_packages AS package
		  ON package.device_id=$1 AND package.kind=rule.kind AND package.tap_key=rule.tap AND package.token=rule.token
		WHERE package.facts->'outdated'='true'::jsonb AND package.facts->'currentVersion'=to_jsonb(rule.target)
		  AND NOT package.facts @> jsonb_build_object('installedVersion',rule.target)
		  AND NOT package.facts @> jsonb_build_object('installed',jsonb_build_array(jsonb_build_object('version',rule.target)))
		  AND NOT EXISTS (SELECT 1 FROM device_homebrew_inventory_current_packages AS other
		                  WHERE other.device_id=$1 AND other.kind=rule.kind AND other.token=rule.token AND other.tap_key<>rule.tap)
	), changed AS (
		INSERT INTO policy_upgrade_requirements AS anchor (device_id,kind,package_identity,first_required_at,deadline_at)
		SELECT $1,kind,package_identity,$2::bigint,$2::bigint + offset_seconds FROM eligible
		ON CONFLICT (device_id,kind,package_identity) DO UPDATE
		SET deadline_at=GREATEST(anchor.first_required_at, EXCLUDED.first_required_at) + (EXCLUDED.deadline_at - EXCLUDED.first_required_at)
		WHERE anchor.deadline_at IS NULL AND EXCLUDED.deadline_at IS NOT NULL
		RETURNING kind,package_identity,requirement_id,deadline_at
	)
	SELECT * FROM changed
	UNION ALL
	SELECT anchor.kind,anchor.package_identity,anchor.requirement_id,anchor.deadline_at
	FROM policy_upgrade_requirements AS anchor JOIN eligible USING (kind,package_identity)
	WHERE anchor.device_id=$1 AND NOT EXISTS (
	    SELECT 1 FROM changed WHERE changed.kind=anchor.kind AND changed.package_identity=anchor.package_identity
	)`, device, observedAt, raw)
	if err != nil {
		return nil, false, ErrPolicyUnavailable
	}
	defer rows.Close()
	projected := &protocol.EffectivePolicyBundleV2UpgradeSafety{QuietHours: intentValue.QuietHours, Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{}}
	for rows.Next() {
		var kind, identity string
		var id uuid.UUID
		var deadline *int64
		if err := rows.Scan(&kind, &identity, &id, &deadline); err != nil || id == uuid.Nil {
			return nil, false, ErrPolicyUnavailable
		}
		rule, found := rules[kind+"\x00"+identity]
		if !found {
			return nil, false, ErrPolicyUnavailable
		}
		var deadlineAt *uint64
		if deadline != nil {
			if *deadline < 0 || *deadline > int64(upgradesafety.MaximumUnixSeconds) {
				return nil, false, ErrPolicyUnavailable
			}
			deadlineAt = new(uint64(*deadline)) // #nosec G115 -- bounded immediately above.
		}
		projected.Packages = append(projected.Packages, rule.project(id.String(), deadlineAt))
	}
	if rows.Err() != nil {
		return nil, false, ErrPolicyUnavailable
	}
	if len(projected.Packages) == 0 {
		return nil, true, nil
	}
	slices.SortFunc(projected.Packages, func(a, b protocol.EffectivePolicyBundleV2UpgradeSafetyPackage) int {
		return strings.Compare(upgradePackageKey(a.Package), upgradePackageKey(b.Package))
	})
	return projected, true, nil
}
