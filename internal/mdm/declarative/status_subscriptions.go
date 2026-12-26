package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

const statusSubscriptionType = "com.apple.configuration.management.status-subscriptions"
const statusSubscriptionPrefix = "com.brewmdm.status-subscriptions."

var ErrStatusSubscriptionDeclarationReserved = errors.New("status subscription declaration is reserved to the server")

// Each platform's registry is generated from the Apple schema: status_registry.go.
// Migration Assistant progress (MigrationStatePath, MigrationReportPath) is a
// macOS status item of that schema, so the macOS registry carries it.

// statusSubscriptionItems selects the registry for a target. Only a target
// whose platform discriminator was derived and agrees with its OS qualifies as
// iOS, tvOS, watchOS or visionOS; any other platform is withheld.
func statusSubscriptionItems(target schema.Target) []string {
	switch {
	case target.OS == "macOS":
		return statusSubscriptionRegistry
	case target.OS == "iOS" && target.Platform == "ios":
		return iosStatusSubscriptionRegistry
	case target.OS == "tvOS" && target.Platform == "tvos":
		return tvosStatusSubscriptionRegistry
	case target.OS == "watchOS" && target.Platform == "watchos":
		return watchosStatusSubscriptionRegistry
	case target.OS == "visionOS" && target.Platform == "visionos":
		return visionosStatusSubscriptionRegistry
	default:
		return nil
	}
}

// StatusItemsForTarget is the typed status-item set a target's platform
// subscribes to: the one place an ingest or a read learns which typed items
// belong to a platform. It is empty for a platform that is not subscribed, and
// the caller owns the returned slice.
func StatusItemsForTarget(target schema.Target) []string {
	return append([]string(nil), statusSubscriptionItems(target)...)
}

// manifestTargetOf maps the persisted manifest target row to the validation
// target the subscription registry selects on.
func manifestTargetOf(row mdmdb.GetMDMDeclarationManifestTargetRow) schema.Target {
	return schema.Target{OS: row.OperatingSystem, OSVersion: row.OsVersion, Channel: row.Channel, Enrollment: row.Enrollment.String, Scope: row.Scope, Platform: row.Platform.String, ModelFamily: row.ModelFamily.String, SupervisionKnown: row.SupervisionKnown, Supervised: row.Supervised, ADE: row.Ade, SharedIPad: row.SharedIpad}
}

// A nil payload means ineligible, including an empty explicit intersection.
// Reported enrollment status is never substituted for the server's target.
func BuildStatusSubscriptionPayload(capabilities ClientCapabilities, target schema.Target) ([]byte, error) {
	registry := statusSubscriptionItems(target)
	if registry == nil || !capabilities.Permits("configuration", statusSubscriptionType) || !capabilities.Permits("activation", "com.apple.activation.simple") {
		return nil, nil
	}
	if schema.Validate(schema.FamilyDeclaration, statusSubscriptionType, target) != nil || schema.Validate(schema.FamilyDeclaration, "com.apple.activation.simple", target) != nil {
		return nil, nil
	}
	names := []string{}
	for _, name := range registry {
		if capabilities.PermitsStatusItem(name) && schema.Validate(schema.FamilyStatusItem, name, target) == nil {
			names = append(names, name)
		}
	}
	names = uniqueSorted(names)
	if len(names) == 0 {
		return nil, nil
	}
	type item struct{ Name string }
	payload := struct{ StatusItems []item }{StatusItems: make([]item, 0, len(names))}
	for _, name := range names {
		payload.StatusItems = append(payload.StatusItems, item{Name: name})
	}
	return json.Marshal(payload)
}

func referencesStatusSubscription(declarationType string, payload map[string]any) bool {
	if declarationType != "com.apple.activation.simple" {
		return false
	}
	values, ok := payload["StandardConfigurations"].([]any)
	if !ok {
		return false
	}
	for _, value := range values {
		if identifier, ok := value.(string); ok && strings.HasPrefix(identifier, statusSubscriptionPrefix) {
			return true
		}
	}
	return false
}

// Caller holds the existing enrolment-manifest lock and transaction. This path
// neither calls generic Save nor recursively recomputes the manifest.
func reconcileStatusSubscriptions(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, basis eligibility) error {
	eligible, err := queries.GetMDMStatusSubscriptionEligibility(ctx, enrolmentID)
	if err != nil {
		return err
	}
	payload, err := BuildStatusSubscriptionPayload(basis.capabilities, basis.target)
	if err != nil {
		return err
	}
	if !eligible.Valid || !eligible.Bool || payload == nil {
		return queries.WithdrawMDMStatusSubscriptionAssignments(ctx, enrolmentID)
	}
	identifier := statusSubscriptionPrefix + uuid.UUID(enrolmentID.Bytes).String()
	activation, err := json.Marshal(map[string]any{"StandardConfigurations": []string{identifier}})
	if err != nil {
		return err
	}
	for _, declaration := range []struct {
		class, kind, identifier string
		payload                 []byte
	}{
		{"configuration", statusSubscriptionType, identifier, payload},
		{"activation", "com.apple.activation.simple", identifier + ".activation", activation},
	} {
		stored, err := queries.UpsertMDMStatusSubscriptionDeclaration(ctx, mdmdb.UpsertMDMStatusSubscriptionDeclarationParams{ID: pgconv.ZeroToNullUUID(uuid.New()), DeclarationClass: declaration.class, DeclarationType: declaration.kind, Identifier: declaration.identifier})
		if err != nil {
			return err
		}
		revision, err := queries.GetMDMDeclarationOperatorRevisionByPayload(ctx, mdmdb.GetMDMDeclarationOperatorRevisionByPayloadParams{DeclarationID: stored.ID, Payload: declaration.payload})
		var revisionID pgtype.UUID
		if errors.Is(err, pgx.ErrNoRows) {
			revisionID = pgconv.ZeroToNullUUID(uuid.New())
			if _, err := queries.CreateMDMDeclarationRevision(ctx, mdmdb.CreateMDMDeclarationRevisionParams{ID: revisionID, DeclarationID: stored.ID, Payload: declaration.payload}); err != nil {
				return err
			}
		} else if err != nil {
			return err
		} else {
			revisionID = revision
		}
		if stored.CurrentRevisionID != revisionID {
			if _, err := queries.SetMDMDeclarationCurrentRevision(ctx, mdmdb.SetMDMDeclarationCurrentRevisionParams{DeclarationID: stored.ID, RevisionID: revisionID}); err != nil {
				return err
			}
		}
		if err := queries.CreateMDMDeclarationAssignment(ctx, mdmdb.CreateMDMDeclarationAssignmentParams{ID: pgconv.ZeroToNullUUID(uuid.New()), DeclarationID: stored.ID, EnrolmentID: enrolmentID}); err != nil {
			return err
		}
	}
	return nil
}

// sweepManifest recomputes one enrolment's manifest, unless the device has not
// reported its capabilities in this authentication generation: then nothing was
// observed to act on, and the last evaluated manifest and the subscription pair
// stay as the reads serve them until the first report is judged. A revised
// server advertisement needs a sync even if nothing previously failed: the
// device has not been told that the server's features changed.
func sweepManifest(ctx context.Context, queries *mdmdb.Queries, enrolmentID pgtype.UUID, statusSubscriptionsEnabled bool) error {
	basis, err := readEligibility(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	stored, err := queries.GetMDMEnrolmentDeclarationManifest(ctx, enrolmentID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if !basis.capabilities.Known && err == nil {
		return nil
	}
	capabilitiesChanged := false
	if basis.capabilities.Known && basis.serverCapabilitiesUnjudged == nil {
		var previous, current string
		if err == nil {
			previous, err = listedServerCapabilitiesToken(stored.Manifest)
			if err != nil {
				return err
			}
		}
		if basis.serverCapabilities != nil {
			current = basis.serverCapabilities.ServerToken
		}
		capabilitiesChanged = previous != current
	}
	// A changed all-devices assignment set reaches the device only if it is
	// told to synchronise: nothing else asks it to.
	standingChanged, err := reconcileStandingDeclarations(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	if err := evaluateManifestWithBasis(ctx, queries, enrolmentID, basis, stored.DeclarationsToken, statusSubscriptionsEnabled); err != nil {
		return err
	}
	missed, err := clearMissedEvaluation(ctx, queries, enrolmentID)
	if err != nil {
		return err
	}
	return queueManifestSync(ctx, queries, enrolmentID, missed || capabilitiesChanged || standingChanged)
}

func (engine *PostgresEngine) ReconcileStatusSubscriptions(ctx context.Context) error {
	_, err := engine.ReconcileStatusSubscriptionsCount(ctx)
	return err
}

// ErrSubscriptionSweepIncomplete means the scan finished but at least one
// enrolment transaction failed before it could commit a result or diagnostic.
var ErrSubscriptionSweepIncomplete = errors.New("status subscription sweep incomplete")

// ReconcileStatusSubscriptionsCount counts committed enrolment transactions.
// A recorded failure diagnostic is work. A rolled-back transaction is not.
func (engine *PostgresEngine) ReconcileStatusSubscriptionsCount(ctx context.Context) (int, error) {
	return engine.SweepStatusSubscriptions(ctx, nil)
}

// StatusSubscriptionSweep belongs to the maintenance runner. Only the runner
// advances the cursor. Device reads may inspect pending retries concurrently.
type StatusSubscriptionSweep struct {
	mdmboundary.EnrolmentRetries
	after uuid.UUID
}

// SweepStatusSubscriptions visits at most one page per tick. At one minute
// per full page, 10,000 enrolments take ten minutes, inside the fifteen-minute
// package renewal window. A nil state requests explicit reconciliation of the
// whole list, without retry pacing.
func (engine *PostgresEngine) SweepStatusSubscriptions(ctx context.Context, state *StatusSubscriptionSweep) (int, error) {
	if engine == nil || engine.pool == nil {
		return 0, errors.New("declarative store is unavailable")
	}
	if !engine.statusSubscriptionsEnabled {
		return 0, nil
	}
	const pageSize = 1024
	// The zero UUID is the lower-bound sentinel, not SQL NULL.
	after := pgtype.UUID{Valid: true}
	var retries *mdmboundary.EnrolmentRetries
	if state != nil {
		after.Bytes = state.after
		retries = &state.EnrolmentRetries
	}
	committed := 0
	var sweepErr error
	for {
		ids, err := mdmdb.New(engine.pool).ListMDMStatusSubscriptionEnrolments(ctx, mdmdb.ListMDMStatusSubscriptionEnrolmentsParams{AfterID: after, PageSize: pageSize + 1})
		if err != nil {
			return committed, err
		}
		retries.Advance(after.Bytes == uuid.Nil)
		// Look ahead one ID so even exact multiples wrap without an idle tick.
		more := len(ids) > pageSize
		if more {
			ids = ids[:pageSize]
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return committed, ctx.Err()
			}
			after = id
			enrolment := uuid.UUID(id.Bytes)
			if state != nil {
				state.after = enrolment
			}
			if !retries.Ready(enrolment) {
				continue
			}
			diagnostic := false
			err := storepkg.WithTx(ctx, engine.pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
				queries := mdmdb.New(engine.pool).WithTx(tx)
				scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}})
				if err != nil {
					return err
				}
				nested, err := tx.Begin(ctx)
				if err != nil {
					return err
				}
				if err := sweepManifest(ctx, mdmdb.New(engine.pool).WithTx(nested), id, engine.statusSubscriptionsEnabled); err != nil {
					if rollbackErr := nested.Rollback(ctx); rollbackErr != nil {
						return rollbackErr
					}
					// Preserve the outer manifest lock while recording failure, so a
					// concurrent successful recomputation cannot get a stale marker.
					obs.Logger(ctx).WarnContext(ctx, "status subscription manifest recomputation failed")
					if err := queries.MarkMDMDeclarationStatusManifestRecomputeFailure(ctx, id); err != nil {
						return err
					}
					diagnostic = true
					return queries.RecordMDMDeclarationManifestEvaluationFailure(ctx, id)
				}
				if err := nested.Commit(ctx); err != nil {
					return err
				}
				return engine.renewOptionalPackageLinks(ctx, tx, scope, enrolment)
			})
			retries.Record(enrolment, err != nil || diagnostic)
			if err != nil {
				// One broken enrolment must not stop expiry/verification maintenance
				// or prevent a later bounded-page candidate from being processed.
				obs.Logger(ctx).WarnContext(ctx, "status subscription enrolment transaction failed")
				sweepErr = ErrSubscriptionSweepIncomplete
			} else {
				committed++
			}
		}
		if state != nil && !more {
			state.after = uuid.Nil
		}
		if state != nil || !more {
			return committed, sweepErr
		}
	}
}

func (engine *PostgresEngine) renewOptionalPackageLinks(ctx context.Context, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, enrolment uuid.UUID) error {
	if engine.optionalPackage == nil {
		return nil
	}
	// Renewal is last: its failure must not undo ordinary reconciliation.
	// Use the savepoint on the exact tx attested by scope, not a new pgx.Tx handle.
	if _, err := tx.Exec(ctx, `SAVEPOINT optional_package_renewal`); err != nil {
		return err
	}
	renewalErr := engine.optionalPackage.RenewOptionalPackageLinks(ctx, tx, scope, enrolment)
	if renewalErr != nil {
		if ctx.Err() != nil {
			return renewalErr
		}
		if _, err := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT optional_package_renewal`); err != nil {
			return errors.Join(renewalErr, err)
		}
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT optional_package_renewal`); err != nil {
		return errors.Join(renewalErr, err)
	}
	if renewalErr != nil {
		obs.Logger(ctx).WarnContext(ctx, "optional package link renewal rolled back after failure")
	}
	return nil
}
