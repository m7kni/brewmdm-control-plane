package command

import (
	"context"
	"errors"
	"fmt"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
	"github.com/m7kni/brewmdm-control-plane/internal/pgconv"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/customattribute"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/devicesubject"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/plist"
)

const managedAppList = "ManagedApplicationList"
const removeApplication = "RemoveApplication"

// ErrManagedAppRemovalIneligible indicates that the enrolment cannot receive
// the Apple commands needed to prove management and remove the app.
var ErrManagedAppRemovalIneligible = errors.New("managed app removal target ineligible")

// ManagedAppRemovalBlocker tells the operator which intent must be resolved.
// No licence, assignment or declaration is altered by an uninstall request.
type ManagedAppRemovalBlocker struct {
	Kind string
	ID   uuid.UUID
}

func (b *ManagedAppRemovalBlocker) Error() string {
	switch b.Kind {
	case "required-declaration":
		return fmt.Sprintf("Required app declaration %s still covers a selected device. Unassign it before requesting removal.", b.ID)
	case "declaration":
		return fmt.Sprintf("App declaration %s may manage this app on a selected device. Resolve that declaration before requesting removal.", b.ID)
	case "group-assignment":
		return fmt.Sprintf("An Apps and Books assignment in group %s still covers a selected device. Its asset has no verified bundle identifier, so a conflict cannot be ruled out.", b.ID)
	case "assigned-app":
		return fmt.Sprintf("An Apps and Books assignment in group %s installs this app on a selected device. Remove the device from that group, or the group from the assignment, before requesting removal.", b.ID)
	case "direct-assignment":
		return fmt.Sprintf("Direct Apps and Books assignment %s still covers a selected device. Resolve that assignment before requesting removal.", b.ID)
	case "apps-books-declaration":
		return fmt.Sprintf("An Apps and Books assignment installs this app on a selected device through declaration %s. Remove the device from the assignment's groups: the declaration is then withdrawn, and the device removes the app with it.", b.ID)
	case "licence":
		return "An Apps and Books licence change is unresolved for a selected device. Resolve the licence state before requesting removal."
	case "removal-authority":
		return "The original group editor or agent credential no longer has permission to remove this app."
	case "unknown-membership":
		return "Automatic removal could not rule out coverage from a dynamic group or an endpoint correlation."
	default:
		return "This app has declarative management on a selected device. Remove it through its declaration, not this command."
	}
}

// appLicenceHoldersSQL names who holds the app's enrolment's licences on the Apps
// and Books ledger: the device by its serial or, on a User Enrolment, which has
// none, the registered person its installs were licensed to.
const appLicenceHoldersSQL = `SELECT d.serial_number FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id)
 WHERE e.id=app.enrolment_id AND d.serial_number<>''
 UNION SELECT i.client_user_id::text FROM mdm_apps_books_installs i JOIN mdm_enrolments e ON e.id=i.enrolment_id
 WHERE i.enrolment_id=app.enrolment_id AND e.enrolment_type='user-enrollment-device' AND i.client_user_id IS NOT NULL`

// These are the current enrolment memberships used by the catalogue: direct
// membership or an active endpoint with a single verified correlation.
//
// Only intent that can manage this app blocks. An app.managed declaration names
// its app by BundleID, by the bundle in AppComposedIdentifier, or by an
// AppStoreID whose bundle identifier Apple's content metadata verified. An
// Apps and Books assignment or licence change names its app through the same
// verified bundle identifier. Intent whose app cannot be named this way may
// manage any app, so it still blocks. Only a read-only preview may describe a
// change that has not been made: a withdrawal excludes its exact direct
// assignment ($5), and a group exit excludes the static groups the enrolment
// leaves and the group assignments that end ($6), and counts the groups it joins
// and the assignments that start ($7, $8). All command checks pass none of these.
// The query answers for a set of apps, each on one enrolment, and returns only
// the blocked ones, by position from 1. It finds each device's own groups first:
// asking every assignment about every device grows with both.
const appRemovalBlockerSQL = `SELECT app.position,blocker.id,blocker.kind
 FROM unnest($1::uuid[],$2::text[],$3::text[],$4::text[]) WITH ORDINALITY AS app(enrolment_id,bundle,leaving,joining,position)
 CROSS JOIN LATERAL (WITH target AS (
 SELECT device_channel_id FROM mdm_enrolments WHERE id=app.enrolment_id
), holders AS (` + appLicenceHoldersSQL + `
), declared AS (
 SELECT d.id, CASE WHEN EXISTS (SELECT 1 FROM mdm_apps_books_installs i WHERE i.declaration_id=d.id) THEN 'apps-books-declaration'
  WHEN r.payload#>>'{InstallBehavior,Install}'='Required' THEN 'required-declaration' ELSE 'declaration' END AS kind,
  COALESCE(NULLIF(r.payload->>'BundleID',''),NULLIF(split_part(r.payload->>'AppComposedIdentifier',' ',1),''),
   (SELECT b.bundle_identifier FROM mdm_apps_books_asset_bundles b WHERE b.adam_id=r.payload->>'AppStoreID')) AS bundle
 FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id
 JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN target ON target.device_channel_id=e.device_channel_id
 WHERE e.enabled AND NOT e.checked_out AND d.declaration_type='com.apple.configuration.app.managed'
), agents AS (
 SELECT endpoint.id FROM target JOIN mdm_agent_device_correlations c ON c.device_channel_id=target.device_channel_id AND c.status='verified'
 JOIN managed_endpoints endpoint ON endpoint.id=c.agent_device_id AND endpoint.status='active'
 WHERE NOT EXISTS (
  SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high')
 )
), held AS (
 SELECT unnest(app.joining::uuid[]) AS group_id
 UNION ALL SELECT m.group_id FROM target JOIN mdm_enrolments e ON e.device_channel_id=target.device_channel_id
  JOIN device_group_enrolment_memberships m ON m.enrolment_id=e.id JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
  WHERE e.enabled AND NOT e.checked_out AND NOT (m.enrolment_id=app.enrolment_id AND g.id=ANY(app.leaving::uuid[]))
 UNION ALL SELECT m.group_id FROM agents JOIN device_group_memberships m ON m.endpoint_id=agents.id
  JOIN device_groups g ON g.id=m.group_id AND g.current_revision=m.revision
), assigned AS (
 SELECT a.group_id AS id,b.bundle_identifier AS bundle FROM (
  SELECT group_id,adam_id FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL AND id<>ALL($6::uuid[])
  UNION ALL SELECT * FROM unnest($7::uuid[],$8::text[])
 ) a
 LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 WHERE (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower(app.bundle))
  AND a.group_id=ANY(ARRAY(SELECT group_id FROM held))
), blockers AS (
 SELECT id,kind,CASE WHEN kind='required-declaration' THEN 1 ELSE 2 END priority FROM declared
   WHERE bundle IS NULL OR lower(bundle)=lower(app.bundle)
 UNION ALL SELECT id,CASE WHEN bundle IS NULL THEN 'group-assignment' ELSE 'assigned-app' END,3 FROM assigned
 UNION ALL SELECT a.id,'direct-assignment',3 FROM mdm_apps_books_enrolment_assignments a
   JOIN mdm_enrolments e ON e.id=a.enrolment_id JOIN target ON target.device_channel_id=e.device_channel_id
   LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
   WHERE a.id IS DISTINCT FROM $5::uuid AND a.removed_at IS NULL AND e.enabled AND NOT e.checked_out
   AND (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower(app.bundle))
 UNION ALL SELECT j.id,'licence',4 FROM mdm_apps_books_job_assignments a
   JOIN mdm_apps_books_jobs j ON j.id=a.job_id AND j.unit_id=a.unit_id JOIN holders ON holders.serial_number=a.serial_number
   LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
   WHERE j.state IN ('prepared','pending') AND (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower(app.bundle))
 UNION ALL SELECT a.unit_id,'licence',4 FROM mdm_apps_books_assignments a JOIN holders ON holders.serial_number=a.serial_number
   LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
   WHERE a.uncertain AND (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower(app.bundle))
 UNION ALL SELECT enrolment_id,'declarative-ownership',5 FROM mdm_app_management_ownership
   WHERE enrolment_id=app.enrolment_id AND lower(bundle_identifier)=lower(app.bundle)
) SELECT id,kind FROM blockers ORDER BY priority,id LIMIT 1) blocker`

// ManagedAppExit is one app that may leave a device.
type ManagedAppExit struct {
	Enrolment uuid.UUID
	Bundle    string
}

// ManagedAppGroupChange describes a change that has not been made yet. Left and
// Joined are the static groups that each enrolment would leave and join.
type ManagedAppGroupChange struct {
	Left, Joined map[uuid.UUID][]uuid.UUID
	// Withdrawn names the group assignments that would end.
	Withdrawn []uuid.UUID
	// Assigned holds the group assignments that would exist after it.
	Assigned []ManagedAppGroupAssignment
}

// ManagedAppGroupAssignment gives one app to one group. Dynamic marks a new
// group whose members are not known yet.
type ManagedAppGroupAssignment struct {
	Group   uuid.UUID
	AdamID  string
	Dynamic bool
}

func (c ManagedAppGroupChange) assigned() (groups []uuid.UUID, adamIDs []string, dynamic []bool) {
	groups, adamIDs, dynamic = []uuid.UUID{}, []string{}, []bool{}
	for _, a := range c.Assigned {
		groups, adamIDs, dynamic = append(groups, a.Group), append(adamIDs, a.AdamID), append(dynamic, a.Dynamic)
	}
	return groups, adamIDs, dynamic
}

func (c ManagedAppGroupChange) withdrawn() []uuid.UUID { return append([]uuid.UUID{}, c.Withdrawn...) }

func splitAppExits(exits []ManagedAppExit) (enrolments []uuid.UUID, bundles []string) {
	for _, exit := range exits {
		enrolments, bundles = append(enrolments, exit.Enrolment), append(bundles, exit.Bundle)
	}
	return enrolments, bundles
}

// appRemovalBlockers returns the first intent that keeps each app, by the app's
// index, once change has been made.
func appRemovalBlockers(ctx context.Context, tx pgx.Tx, exits []ManagedAppExit, withdrawingAssignment *uuid.UUID, change ManagedAppGroupChange) (map[int]*ManagedAppRemovalBlocker, error) {
	enrolments, bundles := splitAppExits(exits)
	// PostgreSQL has no array of unequal arrays, so each list is an array literal.
	leaving, joining := make([]string, len(exits)), make([]string, len(exits))
	for i, exit := range exits {
		leaving[i], joining[i] = uuidArrayLiteral(change.Left[exit.Enrolment]), uuidArrayLiteral(change.Joined[exit.Enrolment])
	}
	groups, adamIDs, _ := change.assigned()
	rows, err := tx.Query(ctx, appRemovalBlockerSQL, enrolments, bundles, leaving, joining, withdrawingAssignment, change.withdrawn(), groups, adamIDs)
	if err != nil {
		return nil, err
	}
	blockers := map[int]*ManagedAppRemovalBlocker{}
	var position int
	var blocker ManagedAppRemovalBlocker
	_, err = pgx.ForEachRow(rows, []any{&position, &blocker.ID, &blocker.Kind}, func() error {
		found := blocker
		blockers[position-1] = &found
		return nil
	})
	return blockers, err
}

func uuidArrayLiteral(ids []uuid.UUID) string {
	values := make([]string, len(ids))
	for i, id := range ids {
		values[i] = id.String()
	}
	return "{" + strings.Join(values, ",") + "}"
}

func checkAppRemovalIntent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, withdrawingAssignment *uuid.UUID) error {
	blockers, err := appRemovalBlockers(ctx, tx, []ManagedAppExit{{Enrolment: enrolment, Bundle: bundle}}, withdrawingAssignment, ManagedAppGroupChange{})
	if err != nil {
		return err
	}
	if blocker := blockers[0]; blocker != nil {
		return blocker
	}
	return nil
}

type appRemovalTarget struct {
	channel    string
	generation uuid.UUID
	filter     bool
}

// readAppRemovalTarget admits one enrolment, or returns ErrManagedAppRemovalIneligible.
func readAppRemovalTarget(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID) (appRemovalTarget, error) {
	targets, err := readAppRemovalTargets(ctx, tx, []uuid.UUID{enrolment})
	if err != nil {
		return appRemovalTarget{}, err
	}
	target, ok := targets[enrolment]
	if !ok {
		return appRemovalTarget{}, ErrManagedAppRemovalIneligible
	}
	return target, nil
}

// readAppRemovalTargets admits a Device Enrolment, and an iPhone or iPad under User
// Enrolment: Apple's schema allows both commands there. Apple fixes such an
// enrolment's rights, so its profile states none and there is no mask to check.
// It leaves out an enrolment that is not eligible.
func readAppRemovalTargets(ctx context.Context, tx pgx.Tx, enrolments []uuid.UUID) (map[uuid.UUID]appRemovalTarget, error) {
	type admission struct {
		target      appRemovalTarget
		rights      int64
		fixedRights bool
	}
	rows, err := tx.Query(ctx, `SELECT e.id,e.device_channel_id,d.authentication_generation,r.rights_mask,e.enrolment_type='user-enrollment-device'
 FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) JOIN mdm_issued_access_rights r ON r.enrolment_id=e.id
 WHERE e.id=ANY($1::uuid[]) AND e.enabled AND NOT e.checked_out AND e.user_channel_id IS NULL AND d.authentication_generation IS NOT NULL
 AND (e.enrolment_type='device' OR e.enrolment_type='user-enrollment-device' AND r.rights_kind='fixed-user-enrollment' AND d.platform='ios')`, enrolments)
	if err != nil {
		return nil, err
	}
	admitted := map[uuid.UUID]admission{}
	var id uuid.UUID
	var row admission
	if _, err := pgx.ForEachRow(rows, []any{&id, &row.target.channel, &row.target.generation, &row.rights, &row.fixedRights}, func() error {
		admitted[id] = row
		return nil
	}); err != nil {
		return nil, err
	}
	facts, err := validationtarget.ReadMany(ctx, tx, slices.Collect(maps.Keys(admitted)))
	if err != nil {
		return nil, err
	}
	targets := make(map[uuid.UUID]appRemovalTarget, len(admitted))
	for id, row := range admitted {
		target, ok := facts[id]
		if !ok {
			return nil, pgx.ErrNoRows
		}
		if !supportsAppRemoval(target, row.rights, row.fixedRights) {
			continue
		}
		row.target.filter = schema.ValidateKey(schema.FamilyCommand, managedAppList, "Identifiers", target) == nil
		targets[id] = row.target
	}
	return targets, nil
}

func supportsAppRemoval(target schema.Target, rights int64, fixedRights bool) bool {
	if target.Channel != "device" || (target.OS != "macOS" && target.OS != "iOS") {
		return false
	}
	for _, request := range []string{managedAppList, removeApplication} {
		right, err := schema.RequiredAccessRight(request, target)
		if err != nil || !fixedRights && !schema.AllowsAccessRight(rights, right) {
			return false
		}
	}
	return schema.ValidateKey(schema.FamilyCommand, removeApplication, "Identifier", target) == nil
}

// PreviewManagedAppWithdrawal checks eligibility and remaining intent as if
// the exact direct assignment were retired. It does not check management state
// or authorise a command.
func PreviewManagedAppWithdrawal(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, assignment uuid.UUID) error {
	if _, err := readAppRemovalTarget(ctx, tx, enrolment); err != nil {
		return err
	}
	return checkAppRemovalIntent(ctx, tx, enrolment, bundle, &assignment)
}

// PreviewManagedAppAutomaticRemoval checks eligibility and remaining coverage
// for an automatic removal without writing.
func PreviewManagedAppAutomaticRemoval(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, source *DynamicAppExit) error {
	if _, err := readAppRemovalTarget(ctx, tx, enrolment); err != nil {
		return err
	}
	return checkAppRemovalCoverage(ctx, tx, enrolment, bundle, true, source)
}

// PreviewManagedAppGroupExits is PreviewManagedAppAutomaticRemoval for a change
// that has not been made yet. It reports, for each app in order, whether the
// device would lose it. It takes no row lock, and queueing repeats every check
// against what was written.
func PreviewManagedAppGroupExits(ctx context.Context, tx pgx.Tx, exits []ManagedAppExit, change ManagedAppGroupChange) ([]bool, error) {
	_, removable, err := removableAppExits(ctx, tx, exits, change)
	return removable, err
}

// removableAppExits makes the checks of a static automatic removal for a set of
// apps, in a fixed number of statements.
func removableAppExits(ctx context.Context, tx pgx.Tx, exits []ManagedAppExit, change ManagedAppGroupChange) (map[uuid.UUID]appRemovalTarget, []bool, error) {
	removable := make([]bool, len(exits))
	if len(exits) == 0 {
		return nil, removable, nil
	}
	enrolments, _ := splitAppExits(exits)
	targets, err := readAppRemovalTargets(ctx, tx, enrolments)
	if err != nil {
		return nil, nil, err
	}
	blockers, err := appRemovalBlockers(ctx, tx, exits, nil, change)
	if err != nil {
		return nil, nil, err
	}
	conflicts, err := automaticRemovalConflicts(ctx, tx, exits, false, change)
	if err != nil {
		return nil, nil, err
	}
	for i, exit := range exits {
		_, eligible := targets[exit.Enrolment]
		removable[i] = eligible && blockers[i] == nil && !conflicts[i]
	}
	return targets, removable, nil
}

// requestedAppRemovals makes the checks of a removal that a person asked for:
// an ineligible device is left out, and remaining intent is an error.
func requestedAppRemovals(ctx context.Context, tx pgx.Tx, exits []ManagedAppExit) (map[uuid.UUID]appRemovalTarget, []bool, error) {
	enrolments, _ := splitAppExits(exits)
	targets, err := readAppRemovalTargets(ctx, tx, enrolments)
	if err != nil {
		return nil, nil, err
	}
	blockers, err := appRemovalBlockers(ctx, tx, exits, nil, ManagedAppGroupChange{})
	if err != nil {
		return nil, nil, err
	}
	removable := make([]bool, len(exits))
	for i, exit := range exits {
		if _, removable[i] = targets[exit.Enrolment]; removable[i] && blockers[i] != nil {
			return nil, nil, blockers[i]
		}
	}
	return targets, removable, nil
}

// PreviewManagedAppRemovalIntent is the part of the dynamic preview that takes
// no row lock: eligibility, remaining intent and correlation. A scheduled pass
// calls it before it holds any lock, to leave a still-covered device alone.
// It decides nothing: the queueing preview repeats it with the exit evidence.
func PreviewManagedAppRemovalIntent(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string) error {
	if _, err := readAppRemovalTarget(ctx, tx, enrolment); err != nil {
		return err
	}
	if err := checkAppRemovalIntent(ctx, tx, enrolment, bundle, nil); err != nil {
		return err
	}
	return checkAutomaticRemovalConflicts(ctx, tx, enrolment, bundle, true)
}

func checkAppRemovalCoverage(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, automatic bool, source *DynamicAppExit) error {
	if err := checkAppRemovalIntent(ctx, tx, enrolment, bundle, nil); err != nil || !automatic {
		return err
	}
	if err := checkAutomaticRemovalConflicts(ctx, tx, enrolment, bundle, source != nil); err != nil || source == nil {
		return err
	}
	_, _, err := requireDynamicRemovalCoverage(ctx, tx, enrolment, bundle, *source)
	return err
}

func checkAutomaticRemovalConflicts(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, bundle string, reevaluate bool) error {
	conflicts, err := automaticRemovalConflicts(ctx, tx, []ManagedAppExit{{Enrolment: enrolment, Bundle: bundle}}, reevaluate, ManagedAppGroupChange{})
	if err != nil {
		return err
	}
	if conflicts[0] {
		return &ManagedAppRemovalBlocker{Kind: "unknown-membership", ID: enrolment}
	}
	return nil
}

// automaticRemovalConflicts returns the index of each app whose coverage is unknown.
func automaticRemovalConflicts(ctx context.Context, tx pgx.Tx, exits []ManagedAppExit, reevaluate bool, change ManagedAppGroupChange) (map[int]bool, error) {
	// Static removal has no dynamic authority. Correlation can make either
	// kind of target part of an endpoint roster and is always ambiguous here.
	enrolments, bundles := splitAppExits(exits)
	groups, adamIDs, dynamic := change.assigned()
	rows, err := tx.Query(ctx, `SELECT app.position FROM unnest($1::uuid[],$2::text[]) WITH ORDINALITY AS app(enrolment_id,bundle,position) WHERE EXISTS (
 SELECT 1 FROM (
  SELECT group_id,adam_id,false AS dynamic FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL AND id<>ALL($4::uuid[])
  UNION ALL SELECT * FROM unnest($5::uuid[],$6::text[],$7::boolean[])
 ) a LEFT JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 WHERE NOT $3::boolean AND (a.dynamic OR EXISTS (SELECT 1 FROM device_group_rules rule WHERE rule.group_id=a.group_id)) AND (b.adam_id IS NULL OR lower(b.bundle_identifier)=lower(app.bundle))
 UNION ALL
 SELECT 1 FROM mdm_enrolments e JOIN mdm_agent_device_correlations c USING (device_channel_id)
 LEFT JOIN managed_endpoints endpoint ON endpoint.id=c.agent_device_id
 WHERE e.id=app.enrolment_id AND c.status='verified' AND endpoint.status='active'
 UNION ALL
 SELECT 1 WHERE app.enrolment_id IN (`+devicesubject.UnclearEnrolments+`)
 )`, enrolments, bundles, reevaluate, change.withdrawn(), groups, adamIDs, dynamic)
	if err != nil {
		return nil, err
	}
	conflicts := map[int]bool{}
	var position int
	_, err = pgx.ForEachRow(rows, []any{&position}, func() error {
		conflicts[position-1] = true
		return nil
	})
	return conflicts, err
}

// QueueManagedAppRemoval records the admitted request and asks the device for
// fresh, exact management evidence. An installed-app list or a licence is not
// permission to send RemoveApplication (which can also delete unmanaged apps).
// A nil request ID is reserved for automatic removal on unassignment. Its audited
// check command UUID is also the outcome lookup ID, distinguishing it from
// operator-confirmed requests for follow-up coverage checks.
func QueueManagedAppRemoval(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor, requestID, enrolment uuid.UUID, bundle string, at time.Time, sources ...*DynamicAppExit) (uuid.UUID, error) {
	var source *DynamicAppExit
	if len(sources) > 1 || (len(sources) > 0 && requestID != uuid.Nil) {
		return uuid.Nil, ErrManagedAppRemovalIneligible
	}
	if len(sources) == 1 {
		source = sources[0]
	}
	if err := scope.Require(tx, []uuid.UUID{enrolment}); err != nil {
		return uuid.Nil, err
	}
	target, err := readAppRemovalTarget(ctx, tx, enrolment)
	if err != nil {
		return uuid.Nil, err
	}
	if err := checkAppRemovalCoverage(ctx, tx, enrolment, bundle, requestID == uuid.Nil, source); err != nil {
		return uuid.Nil, err
	}
	var owner commandorigin.Origin
	if requestID != uuid.Nil {
		if actor == uuid.Nil {
			return uuid.Nil, ErrManagedAppRemovalIneligible
		}
		owner = commandorigin.Personal(actor, auth.AdmittedUse(ctx), "assignment-removal")
	} else {
		owner = commandorigin.Automatic("assignment exit")
	}
	commandID, queueID, err := enqueueAppRemovalCommand(ctx, tx, enrolment, at.Add(DefaultCommandTTL), managedAppList, managedAppQuery(target, bundle), owner)
	if err != nil {
		return uuid.Nil, err
	}
	if requestID == uuid.Nil {
		requestID = commandID
	}
	var group, exit *uuid.UUID
	if source != nil {
		group, exit = &source.Group, &source.Exit
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_managed_app_removal_checks(request_id,queue_id,bundle_identifier,authentication_generation,dynamic_group_id,dynamic_exit_id) VALUES($1,$2,$3,$4,$5,$6)`, requestID, queueID, bundle, target.generation, group, exit)
	if err == nil && source != nil {
		// A late expiry must roll back the command too, not be swallowed as
		// a preview blocker after the queue write.
		var current bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_current_dynamic_removal_checks WHERE queue_id=$1)`, queueID).Scan(&current)
		if err == nil && !current {
			return uuid.Nil, mdm.ErrTargetMutationSetChanged
		}
	}
	return commandID, err
}

// QueueManagedAppExits is QueueManagedAppRemoval for the static automatic
// removal of a set of apps, in a fixed number of statements. It returns each
// app's check command UUID in order, or a nil UUID for an app that stays because
// the device or other intent now rules the removal out.
func QueueManagedAppExits(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, exits []ManagedAppExit, at time.Time) ([]uuid.UUID, error) {
	return queueAppRemovalSet(ctx, tx, scope, uuid.Nil, exits, at, nil)
}

// QueueRequestedManagedAppRemovals is QueueManagedAppRemoval for one request of
// a person across many devices, in a fixed number of statements. An intent that
// keeps the app on any device refuses the whole request.
func QueueRequestedManagedAppRemovals(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, actor, requestID uuid.UUID, exits []ManagedAppExit, at time.Time) ([]uuid.UUID, error) {
	if requestID == uuid.Nil || actor == uuid.Nil {
		return nil, ErrManagedAppRemovalIneligible
	}
	return queueAppRemovalSet(ctx, tx, scope, requestID, exits, at, &actor)
}

// queueAppRemovalSet queues the management check of each app. A nil requestID
// is an automatic removal.
func queueAppRemovalSet(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, requestID uuid.UUID, exits []ManagedAppExit, at time.Time, actor *uuid.UUID) ([]uuid.UUID, error) {
	enrolments, _ := splitAppExits(exits)
	if err := scope.Require(tx, enrolments); err != nil {
		return nil, err
	}
	var targets map[uuid.UUID]appRemovalTarget
	var removable []bool
	var err error
	if requestID == uuid.Nil {
		targets, removable, err = removableAppExits(ctx, tx, exits, ManagedAppGroupChange{})
	} else {
		targets, removable, err = requestedAppRemovals(ctx, tx, exits)
	}
	if err != nil {
		return nil, err
	}
	checks := make([]uuid.UUID, len(exits))
	if !slices.Contains(removable, true) {
		return checks, nil
	}
	// The scope holds every enrolment row, as for the single-command position.
	rows, err := tx.Query(ctx, `SELECT enrolment_id,MAX(queue_position) FROM mdm_enrolment_queue WHERE enrolment_id=ANY($1::uuid[]) GROUP BY enrolment_id`, enrolments)
	if err != nil {
		return nil, err
	}
	last := map[uuid.UUID]int64{}
	var id uuid.UUID
	var position int64
	if _, err := pgx.ForEachRow(rows, []any{&id, &position}, func() error {
		last[id] = position
		return nil
	}); err != nil {
		return nil, err
	}
	var commands, wires, queues, members, generations []uuid.UUID
	var positions []int64
	var bundles []string
	var payloads [][]byte
	for i, exit := range exits {
		if !removable[i] {
			continue
		}
		target := targets[exit.Enrolment]
		wire, raw, err := appRemovalPayload(managedAppList, managedAppQuery(target, exit.Bundle))
		if err != nil {
			return nil, err
		}
		checks[i] = wire
		last[exit.Enrolment]++
		commands, wires, queues = append(commands, uuid.New()), append(wires, wire), append(queues, uuid.New())
		payloads, positions = append(payloads, raw), append(positions, last[exit.Enrolment])
		members, bundles, generations = append(members, exit.Enrolment), append(bundles, exit.Bundle), append(generations, target.generation)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at,requested_by_user_id,request_authority,agent_use_id)
 SELECT command.id,command.wire::text,$4::text,command.payload,$5::timestamptz,$6,CASE WHEN $6::uuid IS NOT NULL THEN $7::text END, CASE WHEN $6::uuid IS NOT NULL THEN $8::uuid END FROM unnest($1::uuid[],$2::uuid[],$3::bytea[]) AS command(id,wire,payload)`, commands, wires, payloads, managedAppList, at.Add(DefaultCommandTTL), actor, authz.DeviceDestructive, auth.AdmittedUse(ctx)); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
 SELECT entry.id,entry.enrolment_id,entry.command_id,entry.position,'queued' FROM unnest($1::uuid[],$2::uuid[],$3::uuid[],$4::bigint[]) AS entry(id,enrolment_id,command_id,position)`, queues, members, commands, positions); err != nil {
		return nil, err
	}
	// An automatic removal's request ID is its check command UUID.
	requests := wires
	if requestID != uuid.Nil {
		requests = slices.Repeat([]uuid.UUID{requestID}, len(wires))
	}
	if _, err := tx.Exec(ctx, `INSERT INTO mdm_managed_app_removal_checks(request_id,queue_id,bundle_identifier,authentication_generation)
 SELECT * FROM unnest($1::uuid[],$2::uuid[],$3::text[],$4::uuid[])`, requests, queues, bundles, generations); err != nil {
		return nil, err
	}
	return checks, nil
}

// managedAppQuery asks for one app where the device's version supports that.
func managedAppQuery(target appRemovalTarget, bundle string) map[string]any {
	if target.filter {
		return map[string]any{"Identifiers": []string{bundle}}
	}
	return map[string]any{}
}

func appRemovalPayload(request string, payload map[string]any) (uuid.UUID, []byte, error) {
	wireID := uuid.New()
	payload["RequestType"] = request
	raw, err := plist.Marshal(map[string]any{"CommandUUID": wireID.String(), "Command": payload})
	return wireID, raw, err
}

// The management check and its follow-up removal share a requester.
// Automatic withdrawals and assignment installs have none.
type appRequester struct {
	user  *uuid.UUID
	right authz.Capability
	use   uuid.NullUUID
}

func enqueueAppRemovalCommand(ctx context.Context, tx pgx.Tx, enrolment uuid.UUID, expires time.Time, request string, payload map[string]any, origin commandorigin.Origin) (uuid.UUID, uuid.UUID, error) {
	id, queueID := uuid.New(), uuid.New()
	wireID, raw, err := appRemovalPayload(request, payload)
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	queries := mdmdb.New(tx)
	position, err := queries.NextMDMQueuePosition(ctx, pgconv.UUID(enrolment))
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	if err = commandorigin.Insert(ctx, tx, origin, id, wireID.String(), request, raw, expires); err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	err = queries.EnqueueMDMCommandForEnrolment(ctx, mdmdb.EnqueueMDMCommandForEnrolmentParams{QueueID: pgconv.UUID(queueID), EnrolmentID: pgconv.UUID(enrolment), CommandID: pgconv.UUID(id), QueuePosition: int64(position)})
	return wireID, queueID, err
}

func (queue *PostgresQueue) settleAppRemovalCheck(ctx context.Context, tx pgx.Tx, enrolment, checkID uuid.UUID, result Result, publication *customattribute.PublicationRead) error {
	var bundle string
	var generation uuid.UUID
	var expires time.Time
	var automatic, dynamic bool
	var owner appRequester
	err := tx.QueryRow(ctx, `SELECT a.bundle_identifier,a.authentication_generation,c.expires_at,a.request_id::text=c.command_uuid,a.dynamic_group_id IS NOT NULL,c.requested_by_user_id,coalesce(c.request_authority,''),c.agent_use_id
 FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id
 JOIN mdm_commands c ON c.id=q.command_id WHERE q.id=$1 AND q.enrolment_id=$2`, checkID, enrolment).Scan(&bundle, &generation, &expires, &automatic, &dynamic, &owner.user, &owner.right, &owner.use)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil // An ordinary inventory request, not an uninstall.
	}
	if err != nil {
		return err
	}
	target, err := readAppRemovalTarget(ctx, tx, enrolment)
	switch {
	case errors.Is(err, ErrManagedAppRemovalIneligible), err == nil && target.generation != generation:
		return refuseAppRemoval(ctx, tx, checkID, "target-changed", nil)
	case err != nil:
		return err
	case !confirmedManagedApp(result, target.channel, bundle):
		return refuseAppRemoval(ctx, tx, checkID, "not-confirmed-managed", nil)
	}
	var blocker *ManagedAppRemovalBlocker
	if err := queue.checkStoredRemovalCoverage(ctx, tx, enrolment, bundle, automatic, dynamic, checkID, publication); errors.As(err, &blocker) {
		return refuseAppRemoval(ctx, tx, checkID, "blocked", blocker)
	} else if err != nil {
		return err
	}
	var origin commandorigin.Origin
	if owner.user != nil {
		origin = commandorigin.Personal(*owner.user, owner.use, owner.right)
	} else {
		origin = commandorigin.Automatic("automatic or legacy management check")
	}
	_, removal, err := enqueueAppRemovalCommand(ctx, tx, enrolment, expires, removeApplication, map[string]any{"Identifier": bundle}, origin)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE mdm_managed_app_removal_checks SET removal_queue_id=$2 WHERE queue_id=$1`, checkID, removal)
	return err
}

func refuseAppRemoval(ctx context.Context, tx pgx.Tx, checkID uuid.UUID, outcome string, blocker *ManagedAppRemovalBlocker) error {
	var detail *string
	if blocker != nil {
		reason := blocker.Error()
		detail = &reason
	}
	_, err := tx.Exec(ctx, `UPDATE mdm_managed_app_removal_checks SET refusal=$2,blocker=$3 WHERE queue_id=$1`, checkID, outcome, detail)
	return err
}

// The final decision may be made inside a tentative send. Record refusal
// only after rolling that send back, so the decision survives the rollback.
type appRemovalRefusal struct {
	check   uuid.UUID
	outcome string
	blocker *ManagedAppRemovalBlocker
}

func (r *appRemovalRefusal) record(ctx context.Context, tx pgx.Tx) error {
	if r.check == uuid.Nil {
		return nil
	} // An unlinked command has no check to update.
	return refuseAppRemoval(ctx, tx, r.check, r.outcome, r.blocker)
}

// Check at handoff, including retries and any policy committed while the
// inventory command was outstanding. Only dynamic probes are gated here;
// unrelated inventory and the existing manual and static probes are unchanged.
func (queue *PostgresQueue) appRemovalOfferRefusal(ctx context.Context, tx pgx.Tx, enrolment, queueID uuid.UUID, requestType string, publication *customattribute.PublicationRead) (*appRemovalRefusal, bool, error) {
	var checkID, generation uuid.UUID
	var bundle string
	var automatic, dynamic bool
	probe := requestType == managedAppList
	err := tx.QueryRow(ctx, `SELECT a.queue_id,a.authentication_generation,a.bundle_identifier,a.request_id::text=c.command_uuid,a.dynamic_group_id IS NOT NULL
 FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$2 AND (NOT $3::boolean AND a.removal_queue_id=$1 OR $3 AND a.queue_id=$1 AND a.dynamic_group_id IS NOT NULL)`, queueID, enrolment, probe).Scan(&checkID, &generation, &bundle, &automatic, &dynamic)
	if errors.Is(err, pgx.ErrNoRows) {
		if probe {
			return nil, false, nil
		}
		return &appRemovalRefusal{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	target, err := readAppRemovalTarget(ctx, tx, enrolment)
	if errors.Is(err, ErrManagedAppRemovalIneligible) || err == nil && target.generation != generation {
		return &appRemovalRefusal{check: checkID, outcome: "target-changed"}, dynamic, nil
	}
	if err != nil {
		return nil, dynamic, err
	}
	var blocker *ManagedAppRemovalBlocker
	if err := queue.checkStoredRemovalCoverage(ctx, tx, enrolment, bundle, automatic, dynamic, checkID, publication); errors.As(err, &blocker) {
		return &appRemovalRefusal{check: checkID, outcome: "blocked", blocker: blocker}, dynamic, nil
	} else if err != nil {
		return nil, dynamic, err
	}
	return nil, dynamic, nil
}

func confirmedManagedApp(result Result, channel, bundle string) bool {
	var reply struct {
		Status, CommandUUID, UDID, EnrollmentID string
		ManagedApplicationList                  map[string]struct{ Status string }
	}
	return plist.Unmarshal(result.Raw, &reply) == nil && reply.Status == "Acknowledged" && reply.CommandUUID == result.CommandUUID &&
		(reply.UDID == "") != (reply.EnrollmentID == "") && reply.UDID+reply.EnrollmentID == channel &&
		reply.ManagedApplicationList[bundle].Status == "Managed"
}
