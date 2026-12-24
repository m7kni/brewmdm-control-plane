package appsbooks

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/secrettarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// The install producer turns an Apps and Books group assignment into a managed
// install for each device the group reaches: it keeps one install row per
// (assignment, enrolment), learns the app's bundle identifier from Apple's
// content metadata, waits until the ledger holds the device's licence, then plans
// the device's route under its lifecycle lock and either queues
// InstallApplication or publishes an app.managed declaration. It runs on
// the catalogue refresh cadence, so a device that joins a group later is picked
// up on the next pass. Every step is repeatable: a pass that stops anywhere
// resumes from the rows and the ledger.
//
// The producer never asks Apple for a licence. The assignment's licence plan
// (group_licences.go) is the only writer of licence requests on the shared
// ledger: it allocates, retries within its bound and releases what it
// allocated. Two writers raced for the same device and left the producer's
// allocations with no owner to release them.
const (
	installRowsPerPass   = 200
	bundleLookupsPerPass = 25
	patcherTitleHeld     = "patcher-title-held"
	// optionalNeedsOSPrefix starts the waiting reason of an Optional offer held
	// back from a device below the floor. The floor follows the prefix, so the
	// console words it without a second copy of the number.
	optionalNeedsOSPrefix = "optional-needs-os-"
)

// optionalNeedsOSReason is the waiting reason that names the current floor.
func optionalNeedsOSReason() string {
	return optionalNeedsOSPrefix + schema.OptionalAppsMinimumVersion()
}

// coveredInstallsCTE is every enrolment the unit's active assignments
// currently reach: direct assignments, group members and endpoints with exactly
// one verified correlation. It binds $1 to the unit.
// Required wins while any assignment requires this app on the device. An open
// Self Service request makes the optional assignment it names required on the
// Mac that asked, so this producer stays the app's one delivery owner.
const coveredInstallsCTE = `sources AS (
 SELECT adam_id,pricing_param,enrolment_id,install_mode,NULL::uuid AS group_assignment_id
 FROM mdm_apps_books_enrolment_assignments WHERE unit_id=$1 AND removed_at IS NULL
 UNION ALL
 SELECT a.adam_id,a.pricing_param,m.enrolment_id,` + requestedModeSQL + `m.enrolment_id` + requestedModeEndSQL + `,a.id
 FROM mdm_apps_books_group_assignments a JOIN device_groups g ON g.id=a.group_id
 JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 WHERE a.unit_id=$1 AND a.removed_at IS NULL
 UNION ALL
 SELECT a.adam_id,a.pricing_param,e.id,` + requestedModeSQL + `e.id` + requestedModeEndSQL + `,a.id
 FROM mdm_apps_books_group_assignments a JOIN device_groups g ON g.id=a.group_id
 JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 JOIN managed_endpoints endpoint ON endpoint.id=m.endpoint_id AND endpoint.status='active'
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=endpoint.id AND c.status='verified'
 JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE a.unit_id=$1 AND a.removed_at IS NULL AND NOT EXISTS (
  SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))
), covered AS (
 SELECT adam_id,pricing_param,enrolment_id,
  CASE WHEN bool_or(install_mode='required') THEN 'Required' ELSE 'Optional' END AS install_mode
 FROM sources GROUP BY adam_id,pricing_param,enrolment_id
)`

// An install needs an unambiguous device identity: the licence ledger is keyed
// by serial, so a serial shared by two active device channels is never used.
const addInstallRowsSQL = `WITH ` + coveredInstallsCTE + `
INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,install_mode)
SELECT gen_random_uuid(),$1,c.adam_id,c.pricing_param,e.id,d.serial_number,c.install_mode
FROM covered c JOIN mdm_enrolments e ON e.id=c.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
WHERE e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND e.enrolment_type='device'
 AND d.authentication_generation IS NOT NULL AND NULLIF(d.serial_number,'') IS NOT NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_devices other JOIN mdm_enrolments oe ON oe.device_channel_id=other.device_channel_id
  WHERE other.serial_number=d.serial_number AND other.device_channel_id<>d.device_channel_id
   AND oe.enabled AND NOT oe.checked_out AND oe.user_channel_id IS NULL AND oe.enrolment_type='device')
 AND NOT EXISTS (SELECT 1 FROM mdm_apps_books_installs i WHERE i.unit_id=$1 AND i.adam_id=c.adam_id AND i.pricing_param=c.pricing_param AND i.enrolment_id=e.id AND i.retired_at IS NULL)
ORDER BY c.adam_id,c.pricing_param,e.id LIMIT $2
ON CONFLICT DO NOTHING`

// The licence ledger uses one text key for both sorts of holder. Only join
// on that key when asking about a licence, never for device identity.
const installLicenceHolderSQL = `COALESCE(i.serial_number,i.client_user_id::text)`

// addUserInstallRowsSQL is addInstallRowsSQL for an iPhone or iPad under User
// Enrolment, whose licence holder is the user registered for its Managed Apple
// Account. Only the management app ($3) is installed there, and only as Required:
// an Optional offer appears inside that app and needs the declaration route.
const addUserInstallRowsSQL = `WITH ` + coveredInstallsCTE + `
INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,client_user_id,install_mode)
SELECT gen_random_uuid(),$1,c.adam_id,c.pricing_param,e.id,u.id,c.install_mode
FROM covered c JOIN mdm_enrolments e ON e.id=c.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
JOIN mdm_apps_books_asset_bundles b ON b.adam_id=c.adam_id AND lower(b.bundle_identifier)=lower($3)
JOIN mdm_apps_books_users u ON u.unit_id=$1 AND u.account=` + managedAccountSQL + `
WHERE c.install_mode='Required' AND ` + userEnrolledMobileSQL + `
 AND NOT EXISTS (SELECT 1 FROM mdm_apps_books_installs i WHERE i.unit_id=$1 AND i.adam_id=c.adam_id AND i.pricing_param=c.pricing_param AND i.enrolment_id=e.id AND i.retired_at IS NULL)
ORDER BY c.adam_id,c.pricing_param,e.id LIMIT $2
ON CONFLICT DO NOTHING`

// Losing coverage retires the row. On the command route nothing is undone; on the
// declaration route withdrawRetiredDeclarations takes the declaration away. A
// changed mode retires an install that went by command. A declaration keeps its
// row, because the device removes the app when its declaration goes:
// reviseDeclaredInstalls changes it in place. The licence is never released here.
const retireInstallRowsSQL = `WITH ` + coveredInstallsCTE + `
UPDATE mdm_apps_books_installs i SET retired_at=clock_timestamp()
WHERE i.unit_id=$1 AND i.retired_at IS NULL AND NOT EXISTS (
 SELECT 1 FROM covered c WHERE c.adam_id=i.adam_id AND c.pricing_param=i.pricing_param AND c.enrolment_id=i.enrolment_id
  AND (c.install_mode=i.install_mode OR ` + stillDeclaredSQL + `))`

// stillDeclaredSQL reports whether install i went by declaration and that
// declaration is still in the device's set.
const stillDeclaredSQL = `EXISTS (SELECT 1 FROM mdm_declaration_assignments held
 WHERE held.declaration_id=i.declaration_id AND held.enrolment_id=i.enrolment_id AND held.cohort_workload_id IS NULL)`

// The licence plan retries a failed allocation within its bound, so one failed
// request is not the end of an install. Once the plan has spent its attempts
// for the device the install ends with a visible refusal rather than waiting
// on every pass.
const failLicenceInstallsSQL = `UPDATE mdm_apps_books_installs i SET refusal='licence-failed'
WHERE i.unit_id=$1 AND i.retired_at IS NULL AND i.queue_id IS NULL AND i.queued_at IS NULL AND i.declaration_id IS NULL AND i.refusal IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_apps_books_assignments l WHERE l.unit_id=i.unit_id AND l.adam_id=i.adam_id AND l.pricing_param=i.pricing_param AND l.serial_number=` + installLicenceHolderSQL + ` AND l.assigned)
 AND EXISTS (SELECT 1 FROM mdm_apps_books_licence_targets t WHERE t.unit_id=i.unit_id AND t.adam_id=i.adam_id AND t.pricing_param=i.pricing_param
  AND t.enrolment_id=i.enrolment_id AND t.serial_number=` + installLicenceHolderSQL + ` AND t.outcome='retry-exhausted')`

// A separate allocation can confirm the licence after the plan spent its
// attempts. Resume only unsent installs with a definite ledger assignment.
const resumeLicensedInstallsSQL = `UPDATE mdm_apps_books_installs i SET refusal=NULL
FROM mdm_apps_books_assignments l
WHERE i.unit_id=$1 AND i.retired_at IS NULL AND i.refusal='licence-failed'
 AND i.queue_id IS NULL AND i.queued_at IS NULL AND i.declaration_id IS NULL
 AND (l.unit_id,l.adam_id,l.pricing_param,l.serial_number)=(i.unit_id,i.adam_id,i.pricing_param,` + installLicenceHolderSQL + `)
 AND l.assigned AND NOT l.uncertain`

// An install is sent once per authentication generation. Authenticate clears
// the device channel's queue (nulling queue_id) and rotates
// authentication_generation, so a wiped device that re-enrols is sent
// InstallApplication once for the new generation. Within the same generation
// (or for a pre-253 row with no recorded generation), a cleared queue entry is
// never sent a second time. Once a patcher hold is visible, leave it out of
// the work page until its claim is released, so held rows cannot stall other
// device installs. An install that had to wait for another reason comes after the
// new ones, in random order, so that no set of them can hold back the rest. The
// planner rechecks under the target lock before publishing.
const installCandidatesSQL = `SELECT i.id,i.enrolment_id,i.adam_id,i.pricing_param,` + installLicenceHolderSQL + `,b.bundle_identifier
FROM mdm_apps_books_installs i JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id
JOIN mdm_apps_books_assignments l ON l.unit_id=i.unit_id AND l.adam_id=i.adam_id AND l.pricing_param=i.pricing_param AND l.serial_number=` + installLicenceHolderSQL + ` AND l.assigned AND NOT l.uncertain
JOIN mdm_enrolments e ON e.id=i.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
WHERE i.unit_id=$1 AND i.retired_at IS NULL AND i.queue_id IS NULL AND i.declaration_id IS NULL AND i.refusal IS NULL
 AND (i.queued_at IS NULL OR (i.queued_authentication_generation IS NOT NULL AND d.authentication_generation IS NOT NULL AND i.queued_authentication_generation<>d.authentication_generation))
 AND (i.waiting_reason IS DISTINCT FROM '` + patcherTitleHeld + `' OR NOT EXISTS (` + livePatcherTitleClaimsSQL + `
  AND claim.enrolment_id=i.enrolment_id AND lower(item.target_bundle_identifier)=lower(b.bundle_identifier)))
ORDER BY i.waiting_reason IS NOT NULL,random() LIMIT $2`

type custodyTarget struct{ unit, version uuid.UUID }

// reconcileInstalls resolves bundle identifiers, then advances each active
// library's installs. One library's failure never stops the others.
func (s *OwnerSetup) reconcileInstalls(ctx context.Context, targets []custodyTarget) error {
	failure := s.resolveBundles(ctx)
	for _, target := range targets {
		if err := s.reconcileUnitInstalls(ctx, target.unit); err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}

// resolveBundles verifies the bundle identifier of assigned assets first, then of
// every app in a retained catalogue page, a few per pass. A lookup that cannot be
// verified stores nothing and is tried again later.
// Apps not tried yet go before the others, so that apps Apple does not know never
// hold back the rest.
func (s *OwnerSetup) resolveBundles(ctx context.Context) error {
	pool := s.custody.config.Pool
	now := s.currentTime()
	waiting, due := s.triedBundles(now)
	rows, err := pool.Query(ctx, `SELECT adam_id FROM (
 SELECT a.adam_id,0 AS rank FROM mdm_apps_books_group_assignments a WHERE a.removed_at IS NULL
 UNION ALL
 SELECT adam_id,0 FROM mdm_apps_books_enrolment_assignments WHERE removed_at IS NULL
 UNION ALL
 SELECT r.adam_id,1 FROM mdm_apps_books_catalogue_asset_observations o JOIN mdm_apps_books_catalogue_rows r ON r.snapshot_id=o.snapshot_id WHERE r.product_type='App'
) wanted WHERE NOT EXISTS (SELECT 1 FROM mdm_apps_books_asset_bundles b WHERE b.adam_id=wanted.adam_id) AND wanted.adam_id<>ALL($2::text[])
GROUP BY adam_id ORDER BY min(rank),array_position($3::text[],adam_id) NULLS FIRST,adam_id LIMIT $1`, bundleLookupsPerPass, waiting, due)
	if err != nil {
		return err
	}
	adamIDs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(adamIDs) == 0 {
		return err
	}
	client := NewClient(s.transport, nil)
	if err = client.SyncConfig(ctx); err != nil {
		return err
	}
	// Without a lookup address nothing can be asked, which says nothing about an app.
	if _, err = client.metadataEndpoint(); errors.Is(err, ErrMetadataUnavailable) {
		return nil
	}
	var failure error
	for _, adamID := range adamIDs {
		meta, err := client.LookupContentMetadata(ctx, adamID)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.recordBundleLookup(adamID, err, now)
		if errors.Is(err, ErrMetadataUnavailable) || errors.Is(err, ErrInvalid) {
			continue
		}
		if err != nil {
			failure = err
			if errors.Is(err, ErrLimits) {
				return failure
			}
			continue
		}
		if err = recordBundle(ctx, pool, meta); err != nil {
			failure = err
		}
	}
	return failure
}

// triedBundles splits the apps whose lookup failed before into those that still
// have to wait and those that are due, longest due first. An app that nobody
// has asked for since it was due a day ago is forgotten.
func (s *OwnerSetup) triedBundles(now time.Time) (waiting, due []string) {
	s.bundleMu.Lock()
	defer s.bundleMu.Unlock()
	waiting, due = []string{}, []string{}
	for adamID, state := range s.bundleTries {
		switch {
		case now.Before(state.nextAt):
			waiting = append(waiting, adamID)
		case now.Sub(state.nextAt) < 24*time.Hour:
			due = append(due, adamID)
		default:
			delete(s.bundleTries, adamID)
		}
	}
	slices.SortFunc(due, func(a, b string) int { return s.bundleTries[a].nextAt.Compare(s.bundleTries[b].nextAt) })
	return waiting, due
}

func (s *OwnerSetup) recordBundleLookup(adamID string, err error, now time.Time) {
	if errors.Is(err, ErrLimits) {
		return
	}
	s.bundleMu.Lock()
	defer s.bundleMu.Unlock()
	if err == nil {
		delete(s.bundleTries, adamID)
		return
	}
	if s.bundleTries == nil {
		s.bundleTries = map[string]retryState{}
	}
	state := s.bundleTries[adamID]
	// Only an app Apple does not know waits longer each time. Any other failure may
	// be an outage that ends soon.
	if state.tries == 0 || errors.Is(err, ErrMetadataUnavailable) {
		state.tries++
	}
	state.nextAt = now.Add(retryBackoff(state.tries))
	s.bundleTries[adamID] = state
}

func recordBundle(ctx context.Context, pool *pgxpool.Pool, meta ContentMetadata) error {
	var name, kind *string
	if meta.Name != "" {
		name = &meta.Name
	}
	if meta.Kind != "" {
		kind = &meta.Kind
	}
	// A verified identifier is kept; a later answer never replaces it.
	_, err := pool.Exec(ctx, `INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,store_name,store_kind,verified_at)
 VALUES($1,$2,$3,$4,clock_timestamp()) ON CONFLICT (adam_id) DO NOTHING`, meta.AdamID, meta.BundleID, name, kind)
	return err
}

func syncInstalls(ctx context.Context, tx pgx.Tx, unitID uuid.UUID) error {
	if _, err := tx.Exec(ctx, endUncoveredStoreRequestsSQL, unitID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, retireInstallRowsSQL, unitID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, addInstallRowsSQL, unitID, installRowsPerPass); err != nil {
		return err
	}
	bundle, err := managementAppBundleID(ctx, tx)
	if err != nil {
		return err
	}
	if bundle != "" {
		if _, err := tx.Exec(ctx, addUserInstallRowsSQL, unitID, installRowsPerPass, bundle); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, failLicenceInstallsSQL, unitID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, resumeLicensedInstallsSQL, unitID); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, bindStoreRequestsSQL, unitID)
	return err
}

func (s *OwnerSetup) reconcileUnitInstalls(ctx context.Context, unitID uuid.UUID) error {
	pool := s.custody.config.Pool
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := lockUnit(ctx, tx, unitID); err != nil {
			return err
		}
		return syncInstalls(ctx, tx, unitID)
	}); err != nil {
		return err
	}
	failure := s.queueInstalls(ctx, unitID)
	if err := reviseDeclaredInstalls(ctx, pool, unitID); err != nil && failure == nil {
		failure = err
	}
	if err := withdrawRetiredDeclarations(ctx, pool, unitID); err != nil && failure == nil {
		failure = err
	}
	if err := confirmDeclaredOwnership(ctx, pool, unitID); err != nil && failure == nil {
		failure = err
	}
	if err := confirmDeclaredStoreRequests(ctx, pool, unitID); err != nil && failure == nil {
		failure = err
	}
	return failure
}

type installTarget struct {
	ID        uuid.UUID
	Enrolment uuid.UUID
	Adam      string
	Pricing   string
	Serial    string
	Bundle    string
}

func (s *OwnerSetup) queueInstalls(ctx context.Context, unitID uuid.UUID) error {
	pool := s.custody.config.Pool
	rows, err := pool.Query(ctx, installCandidatesSQL, unitID, installRowsPerPass)
	if err != nil {
		return err
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[installTarget])
	if err != nil {
		return err
	}
	var failure error
	for _, target := range targets {
		if err := queueInstall(ctx, pool, unitID, target); err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}

// queueInstall plans one device's install under its lifecycle lock. The command
// route queues InstallApplication; the declaration route publishes an
// app.managed configuration and activation into the device's declaration set. A
// plan that cannot be made yet (no managed route, a withdrawal in flight, rights
// missing) leaves the row waiting with the reason. A device the planner sends to
// the declaration route is never sent the command.
func queueInstall(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID, target installTarget) error {
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.Enrolment}})
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return noteWaiting(ctx, tx, target.ID, "device-not-eligible")
		}
		if err != nil {
			return err
		}
		// Match group assignment edits: lifecycle, group roster, then unit.
		// Hold the roster stable while resolving the remove-with-management policy.
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		// Assignment writes and install reconciliation both take the unit lock
		// before an install row lock. Recheck coverage under that lock so a
		// withdrawn direct assignment cannot issue a command from an old plan.
		if _, err := lockUnit(ctx, tx, unitID); err != nil {
			return err
		}
		var open, userEnrolled bool
		var generation *uuid.UUID
		var mode string
		if err := tx.QueryRow(ctx, `WITH `+coveredInstallsCTE+`
 SELECT i.retired_at IS NULL AND i.declaration_id IS NULL AND i.refusal IS NULL AND i.queue_id IS NULL
 AND EXISTS(SELECT 1 FROM covered c WHERE (c.adam_id,c.pricing_param,c.enrolment_id,c.install_mode)=(i.adam_id,i.pricing_param,i.enrolment_id,i.install_mode))
 AND (i.queued_at IS NULL OR (i.queued_authentication_generation IS NOT NULL AND d.authentication_generation IS NOT NULL AND i.queued_authentication_generation<>d.authentication_generation)),
 d.authentication_generation,i.install_mode,e.enrolment_type='user-enrollment-device'
 FROM mdm_apps_books_installs i JOIN mdm_enrolments e ON e.id=i.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id
 WHERE i.unit_id=$1 AND i.id=$2 FOR UPDATE OF i`, unitID, target.ID).Scan(&open, &generation, &mode, &userEnrolled); err != nil {
			return err
		}
		if !open {
			return nil
		}
		assignment := Assignment{AdamID: target.Adam, PricingParam: target.Pricing, SerialNumber: target.Serial}
		var plan DeliveryPlan
		if userEnrolled {
			plan, err = planUserLicensedAppTx(ctx, tx, scope, unitID, target.Enrolment, assignment, target.Bundle)
		} else {
			plan, err = planManagedAppTx(ctx, tx, scope, unitID, target.Enrolment, assignment, target.Bundle, mode)
		}
		if err != nil {
			var database *pgconn.PgError
			if errors.As(err, &database) || ctx.Err() != nil {
				return err
			}
			return noteWaiting(ctx, tx, target.ID, waitingReason(err))
		}
		if generation == nil {
			return noteWaiting(ctx, tx, target.ID, "device-not-eligible")
		}
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if plan.Route == AppDeclaration {
			return publishDeclaration(ctx, pool, tx, scope, target, plan.Payload, now)
		}
		queueID, err := command.QueueManagedAppInstall(ctx, tx, scope, target.Enrolment, plan.Payload, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_installs SET queue_id=$2,queued_at=$3,queued_authentication_generation=$4,waiting_reason=NULL WHERE id=$1`, target.ID, queueID, now, *generation)
		return err
	})
	return noteWaitAfterRollback(ctx, pool, target.ID, err)
}

// noteWaitAfterRollback records a refused publication. The refusal rolls its whole
// transaction back (the scope is bound to it), so the reason is stored on its own.
func noteWaitAfterRollback(ctx context.Context, pool *pgxpool.Pool, install uuid.UUID, err error) error {
	var wait waitAfterRollback
	if errors.As(err, &wait) {
		return store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			return noteWaiting(ctx, tx, install, wait.reason)
		})
	}
	return err
}

type waitAfterRollback struct{ reason string }

func (w waitAfterRollback) Error() string { return "install waiting: " + w.reason }

// appDeclaredSQL finds an app.managed declaration already assigned to the
// enrolment for this app, by any source key, the same keys the planner checks
// before an imperative fallback. $1 enrolment, $2 adamId, $3 bundle identifier.
const appDeclaredSQL = `SELECT EXISTS(SELECT 1 FROM mdm_declaration_assignments assigned
 JOIN mdm_declarations declaration ON declaration.id=assigned.declaration_id
 JOIN mdm_declaration_revisions revision ON revision.id=declaration.current_revision_id
 WHERE assigned.enrolment_id=$1 AND declaration.declaration_type='com.apple.configuration.app.managed'
  AND (revision.payload->>'AppStoreID'=$2 OR revision.payload->>'BundleID'=$3 OR revision.payload->>'AppComposedIdentifier'=$3
   OR starts_with(revision.payload->>'AppComposedIdentifier',$3||' (')))`

// publishDeclaration assigns the planned app.managed configuration to the device
// through the declarative engine, which recomputes the manifest and queues the
// DDM sync. A device that already has a declaration for this app (an operator's,
// or another library's install) is left waiting: Apple refuses a second
// declaration for an app it already manages.
func publishDeclaration(ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx, scope *mdmboundary.TargetMutationScope, target installTarget, payload []byte, now time.Time) error {
	var declared bool
	if err := tx.QueryRow(ctx, appDeclaredSQL, target.Enrolment, target.Adam, target.Bundle).Scan(&declared); err != nil {
		return err
	}
	if declared {
		return noteWaiting(ctx, tx, target.ID, "app-declared-elsewhere")
	}
	declaration, err := declarativeEngine(pool).PublishManagedAppTx(ctx, tx, scope, target.Enrolment, target.ID, payload)
	if err := publicationError(ctx, err); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_apps_books_installs SET declaration_id=$2,declared_at=$3,queued_at=NULL,queued_authentication_generation=NULL,waiting_reason=NULL WHERE id=$1`, target.ID, declaration, now)
	return err
}

// declaredToReviseSQL is a live declared install i whose mode is not that of its
// coverage c, or a Required one that an open request has yet to take over. Both
// send the device the declaration again.
const declaredToReviseSQL = `(c.adam_id,c.pricing_param,c.enrolment_id)=(i.adam_id,i.pricing_param,i.enrolment_id) AND i.unit_id=$1 AND i.retired_at IS NULL AND ` + stillDeclaredSQL + `
 AND (i.install_mode<>c.install_mode OR c.install_mode='Required' AND EXISTS (SELECT 1 FROM mdm_licensed_self_service_requests r
  JOIN mdm_enrolments asker ON asker.id=r.enrolment_id JOIN mdm_devices d ON d.device_channel_id=asker.device_channel_id
  WHERE (r.unit_id,r.adam_id,r.pricing_param,r.enrolment_id)=(i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)
   AND r.closed_at IS NULL AND r.authentication_generation=d.authentication_generation
   AND NOT EXISTS (SELECT 1 FROM mdm_licensed_self_service_fulfilments f WHERE f.request_id=r.id)))`

// settledDeclaredWaitsSQL forgets why a declared install could not change once
// there is nothing left to change, as after an Owner takes the change back.
const settledDeclaredWaitsSQL = `WITH ` + coveredInstallsCTE + `
UPDATE mdm_apps_books_installs SET waiting_reason=NULL
WHERE unit_id=$1 AND retired_at IS NULL AND declaration_id IS NOT NULL AND waiting_reason<>'` + patcherTitleHeld + `'
 AND id NOT IN (SELECT i.id FROM covered c JOIN mdm_apps_books_installs i ON true WHERE ` + declaredToReviseSQL + `)`

// declaredInstallsToReviseSQL reads one pass of them. Installs that had to wait
// before come last and in random order, so they never keep the pass from others.
const declaredInstallsToReviseSQL = `WITH ` + coveredInstallsCTE + `
SELECT i.id,i.enrolment_id,i.adam_id,i.pricing_param,` + installLicenceHolderSQL + `,b.bundle_identifier
FROM covered c JOIN mdm_apps_books_installs i ON true JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id
JOIN mdm_enrolments e ON e.id=i.enrolment_id AND e.enabled AND NOT e.checked_out
WHERE ` + declaredToReviseSQL + `
ORDER BY i.waiting_reason IS NOT NULL,random() LIMIT $2`

func reviseDeclaredInstalls(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID) error {
	if _, err := pool.Exec(ctx, settledDeclaredWaitsSQL, unitID); err != nil {
		return err
	}
	rows, err := pool.Query(ctx, declaredInstallsToReviseSQL, unitID, installRowsPerPass)
	if err != nil {
		return err
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[installTarget])
	if err != nil {
		return err
	}
	var failure error
	for _, target := range targets {
		if err := reviseDeclaredInstall(ctx, pool, unitID, target); err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}

// reviseDeclaredInstall gives one declared install the mode of its coverage in
// place. A Required one takes over the open request, and one that becomes
// Optional ends the request that had made it Required. The planner decides as for
// a new install of that mode, so a patcher hold or a missing licence leaves the
// declaration as it is.
func reviseDeclaredInstall(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID, target installTarget) error {
	err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.Enrolment}})
		if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
			return nil
		}
		if err != nil {
			return err
		}
		if err := secrettarget.LockGroupDelivery(ctx, tx); err != nil {
			return err
		}
		if _, err := lockUnit(ctx, tx, unitID); err != nil {
			return err
		}
		var mode string
		err = tx.QueryRow(ctx, `WITH `+coveredInstallsCTE+` SELECT c.install_mode FROM covered c, mdm_apps_books_installs i WHERE i.id=$2 AND `+declaredToReviseSQL, unitID, target.ID).Scan(&mode)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		plan, err := planManagedAppTx(ctx, tx, scope, unitID, target.Enrolment, Assignment{AdamID: target.Adam, PricingParam: target.Pricing, SerialNumber: target.Serial}, target.Bundle, mode)
		if err == nil && plan.Route != AppDeclaration {
			err = ErrUnavailable
		}
		if err != nil {
			var database *pgconn.PgError
			if errors.As(err, &database) || ctx.Err() != nil {
				return err
			}
			return noteWaiting(ctx, tx, target.ID, waitingReason(err))
		}
		if _, err := tx.Exec(ctx, `UPDATE mdm_apps_books_installs i SET install_mode=$2,waiting_reason=NULL WHERE i.id=$1 AND i.retired_at IS NULL AND `+stillDeclaredSQL, target.ID, mode); err != nil {
			return err
		}
		if err := publicationError(ctx, declarativeEngine(pool).ReviseManagedAppTx(ctx, tx, scope, target.Enrolment, target.ID, mode)); err != nil {
			return err
		}
		if mode == "Optional" {
			_, err = tx.Exec(ctx, `UPDATE mdm_licensed_self_service_requests r SET closed_at=clock_timestamp() FROM mdm_licensed_self_service_fulfilments f
 WHERE f.request_id=r.id AND f.install_id=$1 AND r.closed_at IS NULL`, target.ID)
			return err
		}
		_, err = tx.Exec(ctx, bindDeclaredStoreRequestSQL, unitID, target.ID)
		return err
	})
	return noteWaitAfterRollback(ctx, pool, target.ID, err)
}

// publicationError turns a declaration the engine would not publish into a wait.
func publicationError(ctx context.Context, err error) error {
	var database *pgconn.PgError
	switch {
	case err == nil, errors.As(err, &database), ctx.Err() != nil, errors.Is(err, mdmboundary.ErrTargetMutationSetChanged):
		return err
	case errors.Is(err, declarative.ErrManagedAppUnavailable):
		return waitAfterRollback{"declaration-not-served"}
	default:
		return waitAfterRollback{"declaration-refused"}
	}
}

func declarativeEngine(pool *pgxpool.Pool) *declarative.PostgresEngine {
	return declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
}

// retiredDeclarationsSQL is a retired install whose pair is still assigned to an
// active enrolment. $3 is the declaration identifier prefix.
const retiredDeclarationsSQL = `SELECT i.id,i.enrolment_id FROM mdm_apps_books_installs i
JOIN mdm_enrolments e ON e.id=i.enrolment_id
WHERE i.unit_id=$1 AND i.retired_at IS NOT NULL AND i.declaration_id IS NOT NULL AND e.enabled AND NOT e.checked_out
 AND EXISTS (SELECT 1 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
  WHERE a.enrolment_id=i.enrolment_id AND a.cohort_workload_id IS NULL AND d.identifier IN ($3||i.id::text,$3||i.id::text||'.activation'))
ORDER BY i.retired_at,i.id LIMIT $2`

// withdrawRetiredDeclarations takes a retired install's declaration out of the
// device's set. The declaration is the install on this route, so a device that
// left the assignment's groups loses the app as Apple removes it with its
// configuration. The licence is not released.
func withdrawRetiredDeclarations(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID) error {
	rows, err := pool.Query(ctx, retiredDeclarationsSQL, unitID, installRowsPerPass, declarative.ManagedAppPrefix)
	if err != nil {
		return err
	}
	type retired struct{ ID, Enrolment uuid.UUID }
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[retired])
	if err != nil {
		return err
	}
	var failure error
	for _, target := range targets {
		err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.Enrolment}})
			if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return nil
			}
			if err != nil {
				return err
			}
			return declarativeEngine(pool).WithdrawManagedAppTx(ctx, tx, scope, target.Enrolment, target.ID)
		})
		if err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}

// unconfirmedDeclarationsSQL is an active declared install whose app ownership
// has not been latched, although the device's current report shows the app managed
// under that declaration. Only these count towards the limit, so devices that are
// offline or report a failure never keep the pass from the others.
const unconfirmedDeclarationsSQL = `SELECT i.enrolment_id,b.bundle_identifier,d.identifier FROM mdm_apps_books_installs i
JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id
JOIN mdm_declarations d ON d.id=i.declaration_id
JOIN mdm_enrolments e ON e.id=i.enrolment_id AND e.enabled AND NOT e.checked_out
JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
JOIN mdm_enrolment_device_facts p ON p.enrolment_id=e.id AND p.authentication_generation=device.authentication_generation
WHERE i.unit_id=$1 AND i.retired_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM mdm_retired_device_channels gone WHERE gone.device_channel_id=e.device_channel_id)
 AND jsonb_path_exists(p.device_facts,'$.items[*] ? (@.statusItem == "app.managed.list" && (@.state == "reported" || @.state == "partial")).value[*] ? (@.identifier == $bundle && @."declaration-identifier" == $declaration && (@.state == "managed" || @.state == "managed-but-uninstalled"))',
  jsonb_build_object('bundle',b.bundle_identifier,'declaration',d.identifier))
 AND NOT EXISTS (SELECT 1 FROM mdm_app_management_ownership o WHERE o.enrolment_id=i.enrolment_id AND o.bundle_identifier=b.bundle_identifier)
ORDER BY i.declared_at,i.id LIMIT $2`

// confirmDeclaredOwnership latches the one-way app ownership once the device's
// app.managed.list reports the app managed under this install's declaration, so
// the app can never fall back to the command route. Until then nothing changes.
func confirmDeclaredOwnership(ctx context.Context, pool *pgxpool.Pool, unitID uuid.UUID) error {
	rows, err := pool.Query(ctx, unconfirmedDeclarationsSQL, unitID, installRowsPerPass)
	if err != nil {
		return err
	}
	type declared struct {
		Enrolment   uuid.UUID
		Bundle      string
		Declaration string
	}
	targets, err := pgx.CollectRows(rows, pgx.RowToStructByPos[declared])
	if err != nil {
		return err
	}
	var failure error
	for _, target := range targets {
		err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			scope, err := mdmboundary.LockTargetMutationScope(ctx, tx, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{target.Enrolment}})
			if errors.Is(err, pgx.ErrNoRows) || errors.Is(err, mdmboundary.ErrEnrolmentRetired) {
				return nil
			}
			if err != nil {
				return err
			}
			err = ConfirmOwnershipTx(ctx, tx, scope, target.Enrolment, target.Bundle, target.Declaration)
			if errors.Is(err, ErrUnavailable) {
				return nil
			}
			return err
		})
		if err != nil {
			failure = err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
	}
	return failure
}

func waitingReason(err error) string {
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "device-not-eligible"
	case errors.Is(err, errAssetPlatformUnsupported):
		return "asset-platform-unsupported"
	case errors.Is(err, errPatcherTitleHeld):
		return patcherTitleHeld
	case errors.Is(err, errOptionalNeedsNewerOS):
		return optionalNeedsOSReason()
	case errors.Is(err, ErrUnavailable):
		return "delivery-unavailable"
	default:
		return "target-unsupported"
	}
}

func noteWaiting(ctx context.Context, tx pgx.Tx, id uuid.UUID, reason string) error {
	_, err := tx.Exec(ctx, `UPDATE mdm_apps_books_installs SET waiting_reason=$2 WHERE id=$1 AND waiting_reason IS DISTINCT FROM $2`, id, reason)
	return err
}
