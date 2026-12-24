package pkgcatalogue

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue/observation"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-protocol/go/appobservation"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// Process observations can defer a native update but never verify installation.
const (
	ReportPendingApp = observation.ReportPendingApp
	ReportPatcher    = observation.ReportPatcher
	patcherReportAge = time.Hour
)

var ErrReportingScope = errors.New("app reporting scope is no longer current")

type PatcherReportingGrant = observation.PatcherReportingGrant

// PatcherReportingAuthority reads positive, uncontested title grants for this
// exact enrolment and authentication generation in the caller's snapshot.
// It must omit excluded, unapplied, conflicted and withdrawn titles.
type PatcherReportingAuthority func(context.Context, pgx.Tx, uuid.UUID, uuid.UUID) ([]PatcherReportingGrant, error)

// SetPatcherReportingAuthority sets the server-side rollout reader during
// composition. Until rollout owns a title, no patcher scope can be minted.
func (s *Service) SetPatcherReportingAuthority(read PatcherReportingAuthority) {
	s.patcherReporting = read
}

type ReportingScope = observation.ReportingScope

// ReportingScopePage lists a bounded page for the authenticated Mac alone.
type ReportingScopePage struct {
	ProtocolVersion uint64           `json:"protocolVersion"`
	Scopes          []ReportingScope `json:"scopes"`
	NextAfter       *uuid.UUID       `json:"nextAfter"`
}

// Use the existing target lock order and recheck agent authority inside the
// transaction. A consistent snapshot is used for generation, coverage, release
// and the scope row. Readback always resolves that binding again.
func (s *Service) withReportingDevice(ctx context.Context, token endpoint.SessionTokenDigest, use func(pgx.Tx, observation.ReportingDevice) error) error {
	var id uuid.UUID
	err := s.pool.QueryRow(ctx, `SELECT device_id FROM device_sessions WHERE token_digest=$1 AND status='active'`, []byte(token)).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForbidden
	}
	if err != nil {
		return err
	}
	enrolment, err := deviceEnrolment(ctx, s.pool, id)
	if err != nil {
		return err
	}
	return storepkg.WithTx(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead}, func(tx pgx.Tx) error {
		if enrolment != uuid.Nil {
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
			if err != nil {
				return err
			}
			if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
				return ErrReportingScope
			}
		}
		active, err := resolveDeviceSession(ctx, tx, token)
		if err != nil {
			return err
		}
		if active != id {
			return ErrForbidden
		}
		d, err := observation.ReadReportingDevice(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		if d.ID != active {
			return use(tx, observation.ReportingDevice{})
		}
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_agent_device_correlations WHERE id=$1 FOR SHARE`, d.Correlation); err != nil {
			return err
		}
		return use(tx, d)
	})
}

func (s *Service) patcherGrants(ctx context.Context, tx pgx.Tx, d observation.ReportingDevice) (map[uuid.UUID]PatcherReportingGrant, error) {
	if s.patcherReporting == nil {
		return nil, nil
	}
	grants, err := s.patcherReporting(ctx, tx, d.Enrolment, d.Generation)
	if err != nil {
		return nil, err
	}
	byItem := make(map[uuid.UUID]PatcherReportingGrant, len(grants))
	for _, g := range grants {
		if g.ItemID == uuid.Nil || g.Epoch == uuid.Nil || g.BundleIdentifier == "" || g.Label == "" || g.Release == "" || g.TargetVersion == "" {
			return nil, ErrReportingScope
		}
		if old, ok := byItem[g.ItemID]; ok && old != g {
			return nil, ErrReportingScope
		}
		byItem[g.ItemID] = g
	}
	return byItem, nil
}

// ListAppReportingScopes issues or reuses scope IDs for current authority.
// The cursor orders candidate titles, not grants: a page can be empty and
// still have a continuation when all candidates conflicted or lost approval.
func (s *Service) ListAppReportingScopes(ctx context.Context, token endpoint.SessionTokenDigest, after uuid.UUID) (ReportingScopePage, error) {
	out := ReportingScopePage{ProtocolVersion: appobservation.AppObservationReceiptsV1FormatVersion, Scopes: []ReportingScope{}}
	limits, err := LimitsV1()
	if err != nil {
		return out, err
	}
	err = s.withReportingDevice(ctx, token, func(tx pgx.Tx, d observation.ReportingDevice) error {
		if d.ID == uuid.Nil {
			return nil
		}
		patcher, err := s.patcherGrants(ctx, tx, d)
		if err != nil {
			return err
		}
		patcherItems := make([]uuid.UUID, 0, len(patcher))
		for id := range patcher {
			patcherItems = append(patcherItems, id)
		}
		rows, err := tx.Query(ctx, `SELECT item_id FROM (
 SELECT a.item_id FROM mdm_package_catalogue_assignments a WHERE `+effectiveAssignmentSQL+` AND `+observation.StandingCatalogueEnrolmentCoverage+`
 UNION SELECT unnest($3::uuid[]) AS item_id) candidates WHERE item_id>$1
 AND NOT EXISTS (SELECT 1 FROM mdm_package_catalogue_items i WHERE i.id=candidates.item_id AND i.delivery_route='definitions') ORDER BY item_id LIMIT $4`, after, d.Enrolment, patcherItems, limits.ReconcileEnrolments+1)
		if err != nil {
			return err
		}
		items, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		if len(items) > limits.ReconcileEnrolments {
			items = items[:limits.ReconcileEnrolments]
			out.NextAfter = &items[len(items)-1]
		}
		for _, item := range items {
			scope, binding, err := observation.ResolveReportingScope(ctx, tx, d, item, patcher[item])
			if err != nil {
				return err
			}
			if binding == nil {
				continue
			}
			if err := ensureReportingScope(ctx, tx, d.Enrolment, &scope, binding); err != nil {
				return err
			}
			// Attach display data after resolving the scope. Starting the
			// clock or renaming a title must not invalidate an observation.
			if scope.Kind == ReportPendingApp {
				var due time.Time
				err := tx.QueryRow(ctx, `SELECT i.display_name, clock.due_at
 FROM mdm_package_catalogue_update_deadlines clock
 JOIN mdm_package_catalogue_assignments a ON a.id=clock.assignment_id AND a.item_id=clock.item_id
 JOIN mdm_package_catalogue_items i ON i.id=a.item_id
 WHERE clock.enrolment_id=$2 AND clock.authentication_generation=$3
 AND `+effectiveAssignmentSQL+` AND `+observation.StandingCatalogueCoverage, item, d.Enrolment, d.Generation).Scan(&scope.Title, &due)
				if err == nil {
					scope.DeadlineAt = due.Unix()
				} else if !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
			}
			out.Scopes = append(out.Scopes, scope)
		}
		return nil
	})
	return out, err
}

func ensureReportingScope(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, scope *ReportingScope, binding []byte) error {
	var existing []byte
	var issued time.Time
	err := tx.QueryRow(ctx, `SELECT scope_id,binding,issued_at FROM mdm_app_reporting WHERE enrolment_id=$1 AND item_id=$2`, enrolment, scope.ItemID).
		Scan(&scope.ScopeID, &existing, &issued)
	if err == nil && bytes.Equal(existing, binding) {
		scope.IssuedAt = issued.Unix()
		return nil
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	scope.ScopeID = uuid.New()
	err = tx.QueryRow(ctx, `INSERT INTO mdm_app_reporting (enrolment_id,item_id,scope_id,binding,issued_at)
 VALUES ($1,$2,$3,$4,clock_timestamp()) ON CONFLICT (enrolment_id,item_id) DO UPDATE
 SET scope_id=EXCLUDED.scope_id,binding=EXCLUDED.binding,issued_at=EXCLUDED.issued_at,
 sampled_at=NULL,observed_at=NULL,fact=NULL,installed_team=NULL,sample_digest=NULL,ambiguous=false RETURNING issued_at`, enrolment, scope.ItemID, scope.ScopeID, binding).Scan(&issued)
	scope.IssuedAt = issued.Unix()
	return err
}

// AcceptAppReport decodes exactly one pinned receipt family and changes only
// the latest observation for its exact, still-authorised scope.
func (s *Service) AcceptAppReport(ctx context.Context, token endpoint.SessionTokenDigest, kind string, raw []byte) error {
	r, err := decodeAppReport(kind, raw)
	if err != nil {
		return err
	}
	return s.withReportingDevice(ctx, token, func(tx pgx.Tx, d observation.ReportingDevice) error {
		if d.ID == uuid.Nil {
			return ErrReportingScope
		}
		var item uuid.UUID
		var existing, sampleDigest []byte
		var issued time.Time
		var sampled, observed *time.Time
		var team *string
		var ambiguous bool
		err := tx.QueryRow(ctx, `SELECT item_id,binding,issued_at,sampled_at,observed_at,installed_team,sample_digest,ambiguous
 FROM mdm_app_reporting WHERE scope_id=$1 AND enrolment_id=$2 FOR UPDATE`, r.scope, d.Enrolment).
			Scan(&item, &existing, &issued, &sampled, &observed, &team, &sampleDigest, &ambiguous)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrReportingScope
		}
		if err != nil {
			return err
		}
		// Withdrawal and promotion lock the item before changing its selection.
		// Membership writers lock their group before advancing its revision.
		if _, err := tx.Exec(ctx, `SELECT id FROM mdm_package_catalogue_items WHERE id=$1 FOR SHARE`, item); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT g.id FROM device_groups g WHERE EXISTS (
 SELECT 1 FROM mdm_package_catalogue_assignments a WHERE a.item_id=$1 AND a.group_id=g.id AND a.withdrawn_at IS NULL)
 ORDER BY g.id FOR SHARE OF g`, item); err != nil {
			return err
		}
		patcher, err := s.patcherGrants(ctx, tx, d)
		if err != nil {
			return err
		}
		scope, binding, err := observation.ResolveReportingScope(ctx, tx, d, item, patcher[item])
		if err != nil {
			return err
		}
		if binding == nil || !bytes.Equal(existing, binding) || scope.Kind != kind || scope.BundleIdentifier != r.bundle || scope.ExpectedPatcherRelease != r.release {
			return ErrReportingScope
		}
		return storeAppReport(ctx, tx, r, kind, issued, sampled, observed, team, sampleDigest, ambiguous)
	})
}

type appReport struct {
	scope           uuid.UUID
	bundle, release string
	sampled         time.Time
	observed        *time.Time
	fact            *string
	stale           bool
	// signature says that the receipt carries a reading of the installed app's
	// signature. team is what it names, nil when unsigned or unreadable.
	signature bool
	team      *string
	digest    [sha256.Size]byte
}

func decodeAppReport(kind string, raw []byte) (appReport, error) {
	var r appReport
	var scope string
	var sampled uint64
	var observed *uint64
	var canonical any
	switch kind {
	case ReportPendingApp:
		decoded, err := appobservation.DecodePendingAppReceiptV1(raw)
		if err != nil {
			return r, ErrInvalid
		}
		scope, r.bundle, sampled, observed = decoded.ScopeID, decoded.BundleIdentifier, decoded.SampledAt, decoded.Evidence.ObservedAt
		r.stale = decoded.Evidence.Result == appobservation.AppObservationResultV1Stale
		if decoded.Evidence.RunningState != nil {
			fact := string(*decoded.Evidence.RunningState)
			r.fact = &fact
		}
		canonical = decoded
	case ReportPatcher:
		decoded, installed, err := decodePatcherReceipt(raw)
		if err != nil {
			return r, ErrInvalid
		}
		scope, r.bundle, r.release, sampled, observed = decoded.ScopeID, decoded.BundleIdentifier, decoded.ExpectedPatcherRelease, decoded.SampledAt, decoded.Evidence.ObservedAt
		r.stale = decoded.Evidence.Result == appobservation.AppObservationResultV1Stale
		if decoded.Evidence.Stage != nil {
			fact := string(*decoded.Evidence.Stage)
			r.fact = &fact
		}
		canonical = decoded
		if installed != nil {
			r.signature, r.team = true, installed.TeamIdentifier
			canonical = struct {
				Progress  appobservation.PatcherProgressReceiptV1
				Installed appobservation.InstalledSignatureV2
			}{decoded, *installed}
		}
	default:
		return r, ErrInvalid
	}
	r.scope = uuid.MustParse(scope)                // The pinned decoder requires a canonical non-nil UUID.
	r.sampled = time.Unix(int64(sampled), 0).UTC() // #nosec G115 -- the decoder caps the timestamp to the device-auth maximum.
	if observed != nil {
		at := time.Unix(int64(*observed), 0).UTC() // #nosec G115 -- same decoder limit.
		r.observed = &at
	}
	encoded, err := json.Marshal(canonical)
	if err != nil {
		return appReport{}, err
	}
	r.digest = sha256.Sum256(encoded)
	return r, nil
}

// decodePatcherReceipt takes either version of the receipt. The later one adds
// only the installed app's signature.
func decodePatcherReceipt(raw []byte) (appobservation.PatcherProgressReceiptV1, *appobservation.InstalledSignatureV2, error) {
	var head struct {
		SchemaID string `json:"schemaId"`
	}
	if json.Unmarshal(raw, &head) != nil || head.SchemaID != appobservation.PatcherProgressReceiptSchemaIDV2 {
		decoded, err := appobservation.DecodePatcherProgressReceiptV1(raw)
		return decoded, nil, err
	}
	decoded, err := appobservation.DecodePatcherProgressReceiptV2(raw)
	return appobservation.PatcherProgressReceiptV1{SchemaID: decoded.SchemaID, ProtocolVersion: decoded.ProtocolVersion, ScopeID: decoded.ScopeID,
		BundleIdentifier: decoded.BundleIdentifier, ExpectedPatcherRelease: decoded.ExpectedPatcherRelease, SampledAt: decoded.SampledAt, Evidence: decoded.Evidence}, &decoded.InstalledSignature, err
}

func sameTeam(a, b *string) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }

func reportAge(kind string) time.Duration {
	if kind == ReportPatcher {
		return patcherReportAge
	}
	return observation.PendingAppReportAge
}

func storeAppReport(ctx context.Context, tx pgx.Tx, r appReport, kind string, issued time.Time, sampled, observed *time.Time, team *string, digest []byte, ambiguous bool) error {
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return err
	}
	if r.sampled.After(now.Add(time.Duration(protocol.DeviceFactsV1MaximumFutureSkewSeconds) * time.Second)) {
		return ErrInvalid
	}
	if r.sampled.Before(issued.Truncate(time.Second)) || (r.observed != nil && r.observed.Before(issued.Truncate(time.Second))) {
		return ErrReportingScope
	}
	// A Mac clock within the allowed skew is taken, and its times are dated as of
	// arrival so that nothing is recorded in the future.
	if r.sampled.After(now) {
		r.sampled = now
	}
	if r.observed != nil && r.observed.After(now) {
		at := now
		r.observed = &at
	}
	cutoff := now.Add(-reportAge(kind))
	// A stale result cannot erase a fresh fact. A new poll can also carry
	// an old patcher event; compare the source time as well as the poll time.
	// An exact retry writes nothing. Its digest is of the times as reported, so
	// it matches even after they were brought back to an earlier arrival.
	if bytes.Equal(digest, r.digest[:]) || r.sampled.Before(cutoff) || (sampled != nil && r.sampled.Before(*sampled)) {
		return nil
	}
	again := sampled != nil && r.sampled.Equal(*sampled)
	// Two signatures read at one time contradict each other, however old the event is.
	contradicts := again && r.signature && !sameTeam(r.team, team)
	if !contradicts && (r.stale || (r.observed != nil && (r.observed.Before(cutoff) || observed != nil && r.observed.Before(*observed)))) {
		if !r.signature || again {
			return nil
		}
		// The event is old, but the signature was read when the sample was taken.
		_, err := tx.Exec(ctx, `UPDATE mdm_app_reporting SET sampled_at=$2,installed_team=$3,sample_digest=$4,ambiguous=false WHERE scope_id=$1`,
			r.scope, r.sampled, r.team, r.digest[:])
		return err
	}
	if again {
		if ambiguous {
			return nil
		}
		_, err := tx.Exec(ctx, `UPDATE mdm_app_reporting SET ambiguous=true,observed_at=NULL,fact=NULL,installed_team=NULL WHERE scope_id=$1`, r.scope)
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_app_reporting SET sampled_at=$2,observed_at=$3,fact=$4,installed_team=$5,sample_digest=$6,ambiguous=false WHERE scope_id=$1`,
		r.scope, r.sampled, r.observed, r.fact, r.team, r.digest[:])
	return err
}

// AppReportingEvidence keeps the endpoint's fact and native inventory apart.
// Unknown has no prior fact or version. No receipt ever feeds inventory.
type AppReportingEvidence struct {
	Kind               string      `json:"kind,omitempty"`
	SampledAt          *time.Time  `json:"sampledAt,omitempty"`
	ObservedAt         *time.Time  `json:"observedAt,omitempty"`
	Fact               *string     `json:"fact,omitempty"`
	Result             string      `json:"result"`
	InstalledInventory Observation `json:"installedInventory"`
}

func (s *Service) readAppReporting(ctx context.Context, tx pgx.Tx, item catalogueItem, enrolment uuid.UUID, now time.Time, limits Limits) (*AppReportingEvidence, error) {
	out := &AppReportingEvidence{Result: "unknown", InstalledInventory: Observation{State: "unknown"}}
	reason, _, err := eligibility(ctx, tx, enrolment)
	if err != nil || reason != "" {
		return out, err
	}
	inventory, err := observeAssignment(ctx, tx, enrolment, item, limits, true)
	if err != nil {
		return nil, err
	}
	if inventory.ObservedAt != nil && !inventory.ObservedAt.After(now) && !inventory.ObservedAt.Before(now.Add(-limits.InventoryFreshness)) && !inventory.ambiguous {
		out.InstalledInventory = inventory
	}
	d, err := observation.ReadReportingDevice(ctx, tx, enrolment)
	if err != nil || d.ID == uuid.Nil {
		return out, err
	}
	patcher, err := s.patcherGrants(ctx, tx, d)
	if err != nil {
		return nil, err
	}
	scope, binding, err := observation.ResolveReportingScope(ctx, tx, d, item.id, patcher[item.id])
	if err != nil || binding == nil {
		return out, err
	}
	out.Kind = scope.Kind
	var sampled, observed time.Time
	var fact string
	err = tx.QueryRow(ctx, `SELECT sampled_at,observed_at,fact FROM mdm_app_reporting
 WHERE enrolment_id=$1 AND item_id=$2 AND binding=$3 AND NOT ambiguous AND fact IS NOT NULL
 AND sampled_at<=$4 AND observed_at>=$5`, enrolment, item.id, binding, now, now.Add(-reportAge(scope.Kind))).Scan(&sampled, &observed, &fact)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	out.Result, out.Fact, out.SampledAt, out.ObservedAt = "observed", &fact, &sampled, &observed
	return out, nil
}
