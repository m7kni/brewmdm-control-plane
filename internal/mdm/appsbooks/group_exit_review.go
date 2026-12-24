package appsbooks

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// StaticGroupExit is one app that leaves a device when the device leaves a
// static group whose assignment asks for that.
type StaticGroupExit = command.ManagedAppExit

// ReadStaticGroupExits reads, for each static group, the apps installed for it
// on its MDM members, in one statement. Other intent may still keep an app.
func ReadStaticGroupExits(ctx context.Context, tx pgx.Tx, groups []uuid.UUID) (map[uuid.UUID][]StaticGroupExit, error) {
	rows, err := tx.Query(ctx, staticAppCandidatesSQL+`
SELECT DISTINCT ON (group_id,enrolment_id,lower(bundle_identifier)) group_id,enrolment_id,bundle_identifier FROM candidates
 WHERE group_id=ANY($2::uuid[]) ORDER BY group_id,enrolment_id,lower(bundle_identifier),bundle_identifier`, nil, groups)
	if err != nil {
		return nil, err
	}
	exits := map[uuid.UUID][]StaticGroupExit{}
	var group uuid.UUID
	var exit StaticGroupExit
	_, err = pgx.ForEachRow(rows, []any{&group, &exit.Enrolment, &exit.Bundle}, func() error {
		exits[group] = append(exits[group], exit)
		return nil
	})
	return exits, err
}

// NamedExit is one app that may leave a device, with what the change it comes
// from is called: the group the device leaves, or the assignment that ends.
type NamedExit struct {
	StaticGroupExit
	Source uuid.UUID
	// Serial is empty for a device with no serial number.
	Serial string
}

// ReadWithdrawnExits reads the apps installed for these assignments on the MDM
// members of their static groups, if they are set to remove the app. Other
// intent may still keep it.
func ReadWithdrawnExits(ctx context.Context, tx pgx.Tx, assignments []uuid.UUID) ([]NamedExit, error) {
	rows, err := tx.Query(ctx, staticAppCandidatesSQL+`
SELECT DISTINCT ON (c.enrolment_id,lower(c.bundle_identifier)) c.enrolment_id,c.bundle_identifier,a.id,upper(btrim(coalesce(device.serial_number,'')))
 FROM candidates c JOIN mdm_apps_books_group_assignments a ON (a.unit_id,a.adam_id,a.pricing_param,a.group_id)=(c.unit_id,c.adam_id,c.pricing_param,c.group_id) AND a.removed_at IS NULL
 JOIN mdm_enrolments e ON e.id=c.enrolment_id JOIN mdm_devices device ON device.device_channel_id=e.device_channel_id
 WHERE a.id=ANY($2::uuid[]) ORDER BY c.enrolment_id,lower(c.bundle_identifier),c.bundle_identifier,a.id`, nil, assignments)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, readNamedExit)
}

func readNamedExit(row pgx.CollectableRow) (NamedExit, error) {
	var exit NamedExit
	err := row.Scan(&exit.Enrolment, &exit.Bundle, &exit.Source, &exit.Serial)
	return exit, err
}

// GroupChange is a reviewed change to groups and assignments that has not been
// made yet.
type GroupChange struct {
	// Members holds every member, by enrolment or endpoint, that each changed
	// static group has after it.
	Members map[uuid.UUID][]uuid.UUID
	// Withdrawn names the assignments that end. Assigned holds the ones that
	// exist after the change.
	Withdrawn []uuid.UUID
	Assigned  []GroupAsset
}

// GroupAsset is one location's app given to one group. Dynamic marks a new group
// whose members are not known yet.
type GroupAsset struct {
	Unit, Group uuid.UUID
	Asset       Asset
	Dynamic     bool
}

// groupMembersSQL is the enrolment behind each current member of a group, by the
// rules of coveredInstallsCTE.
const groupMembersSQL = `SELECT m.group_id,m.enrolment_id AS member_id,m.enrolment_id FROM device_groups g
  JOIN device_group_enrolment_memberships m ON m.group_id=g.id AND m.revision=g.current_revision
 UNION ALL SELECT m.group_id,m.endpoint_id,agent.enrolment_id FROM device_groups g
  JOIN device_group_memberships m ON m.group_id=g.id AND m.revision=g.current_revision JOIN agent ON agent.endpoint_id=m.endpoint_id`

// ReadDeclaredExits reads the apps sent by declaration that lose their last
// assignment by a change. The installer then takes the declaration away and the
// device removes the app, whatever the assignment says about removal. An app that
// is only offered counts too, because the server cannot tell in time.
func ReadDeclaredExits(ctx context.Context, tx pgx.Tx, change GroupChange) ([]NamedExit, error) {
	changed, groups, members := []uuid.UUID{}, []uuid.UUID{}, []uuid.UUID{}
	for group, after := range change.Members {
		changed = append(changed, group)
		for _, member := range after {
			groups, members = append(groups, group), append(members, member)
		}
	}
	withdrawn := append([]uuid.UUID{}, change.Withdrawn...)
	if len(changed)+len(withdrawn) == 0 {
		return nil, nil
	}
	units, assigned, adamIDs, pricing := []uuid.UUID{}, []uuid.UUID{}, []string{}, []string{}
	for _, a := range change.Assigned {
		units, assigned, adamIDs, pricing = append(units, a.Unit), append(assigned, a.Group), append(adamIDs, a.Asset.AdamID), append(pricing, a.Asset.PricingParam)
	}
	rows, err := tx.Query(ctx, `WITH agent AS MATERIALIZED (
 SELECT endpoint.id AS endpoint_id,e.id AS enrolment_id FROM managed_endpoints endpoint
 JOIN mdm_agent_device_correlations c ON c.agent_device_id=endpoint.id AND c.status='verified' JOIN mdm_enrolments e ON e.device_channel_id=c.device_channel_id
 WHERE endpoint.status='active' AND NOT EXISTS (
  SELECT 1 FROM mdm_agent_device_correlations other WHERE other.agent_device_id=endpoint.id AND other.id<>c.id AND other.status IN ('verified','high'))
), now AS MATERIALIZED (`+groupMembersSQL+`), named AS (SELECT * FROM unnest($2::uuid[],$3::uuid[]) AS n(group_id,member_id)
), after AS MATERIALIZED (
 SELECT group_id,enrolment_id FROM now WHERE group_id<>ALL($1::uuid[])
 UNION ALL SELECT n.group_id,e.id FROM named n JOIN mdm_enrolments e ON e.id=n.member_id
 UNION ALL SELECT n.group_id,agent.enrolment_id FROM named n JOIN agent ON agent.endpoint_id=n.member_id
), ending AS (
 SELECT DISTINCT ON (i.id) i.id,i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id,i.serial_number,CASE WHEN a.id=ANY($4::uuid[]) THEN a.id ELSE a.group_id END AS source
 FROM mdm_apps_books_group_assignments a JOIN now ON now.group_id=a.group_id
 JOIN mdm_apps_books_installs i ON (i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id)=(a.unit_id,a.adam_id,a.pricing_param,now.enrolment_id)
 JOIN mdm_enrolments e ON e.id=i.enrolment_id AND e.enabled AND NOT e.checked_out
 WHERE a.removed_at IS NULL AND (a.id=ANY($4::uuid[]) OR a.group_id=ANY($1::uuid[])) AND i.retired_at IS NULL AND i.declaration_id IS NOT NULL AND `+stillDeclaredSQL+`
 ORDER BY i.id,a.id=ANY($4::uuid[]) DESC,a.id
), kept AS (
 SELECT a.unit_id,a.adam_id,a.pricing_param,after.enrolment_id FROM (
  SELECT unit_id,adam_id,pricing_param,group_id FROM mdm_apps_books_group_assignments WHERE removed_at IS NULL AND id<>ALL($4::uuid[])
  UNION ALL SELECT * FROM unnest($5::uuid[],$6::text[],$7::text[],$8::uuid[])
 ) a JOIN after ON after.group_id=a.group_id
 UNION ALL SELECT unit_id,adam_id,pricing_param,enrolment_id FROM mdm_apps_books_enrolment_assignments WHERE removed_at IS NULL
)
SELECT i.enrolment_id,b.bundle_identifier,i.source,upper(btrim(i.serial_number)) FROM ending i JOIN mdm_apps_books_asset_bundles b ON b.adam_id=i.adam_id
 WHERE NOT EXISTS (SELECT 1 FROM kept k WHERE (k.unit_id,k.adam_id,k.pricing_param,k.enrolment_id)=(i.unit_id,i.adam_id,i.pricing_param,i.enrolment_id))
 ORDER BY i.enrolment_id,b.bundle_identifier,i.source`, changed, groups, members, withdrawn, units, adamIDs, pricing, assigned)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, readNamedExit)
}

// PreviewStaticGroupExits reports, for each app in order, whether a change would
// remove it. left and joined are the static groups each device leaves and joins.
// It writes and locks nothing.
func PreviewStaticGroupExits(ctx context.Context, tx pgx.Tx, exits []StaticGroupExit, left, joined map[uuid.UUID][]uuid.UUID, change GroupChange) ([]bool, error) {
	assigned := make([]command.ManagedAppGroupAssignment, len(change.Assigned))
	for i, a := range change.Assigned {
		assigned[i] = command.ManagedAppGroupAssignment{Group: a.Group, AdamID: a.Asset.AdamID, Dynamic: a.Dynamic}
	}
	return command.PreviewManagedAppGroupExits(ctx, tx, exits, command.ManagedAppGroupChange{Left: left, Joined: joined, Withdrawn: change.Withdrawn, Assigned: assigned})
}

// RemovedApps is what a change that has not been made yet takes off devices. Each
// app on each device is in Declared or Commanded once.
type RemovedApps struct {
	// Declared holds the apps sent by declaration, Commanded those that the
	// server would uninstall.
	Declared, Commanded []NamedExit
	// Exits holds every uninstall that the change makes.
	Exits []StaticGroupExit
	// More reports that the change removes more than the limit. The lists then
	// hold more than the limit, but not everything.
	More bool
}

// ReadRemovedApps works out the apps that a change takes off devices. An app sent
// by declaration goes when its last assignment does. commanded names the apps
// that the change may uninstall, each once; the device and other intent can still
// keep one. left and joined are the static groups each device leaves and joins.
func ReadRemovedApps(ctx context.Context, tx pgx.Tx, change GroupChange, commanded []NamedExit, left, joined map[uuid.UUID][]uuid.UUID, limit uint64) (RemovedApps, error) {
	var removed RemovedApps
	named := map[StaticGroupExit]bool{}
	first := func(exit StaticGroupExit) bool {
		once := StaticGroupExit{Enrolment: exit.Enrolment, Bundle: strings.ToLower(exit.Bundle)}
		seen := named[once]
		named[once] = true
		return !seen
	}
	declared, err := ReadDeclaredExits(ctx, tx, change)
	if err != nil {
		return removed, err
	}
	for _, exit := range declared {
		if first(exit.StaticGroupExit) {
			removed.Declared = append(removed.Declared, exit)
		}
	}
	// Read many devices and apps at once, because a review has a time limit.
	for rest := commanded; len(rest) > 0 && uint64(len(named)) <= limit; {
		part := rest[:min(uint64(len(rest)), limit)]
		rest = rest[len(part):]
		exits := make([]StaticGroupExit, len(part))
		for i, exit := range part {
			exits[i] = exit.StaticGroupExit
		}
		found, err := PreviewStaticGroupExits(ctx, tx, exits, left, joined, change)
		if err != nil {
			return removed, err
		}
		for i, removes := range found {
			if !removes {
				continue
			}
			removed.Exits = append(removed.Exits, exits[i])
			if first(exits[i]) {
				removed.Commanded = append(removed.Commanded, part[i])
			}
		}
	}
	removed.More = uint64(len(named)) > limit
	return removed, nil
}

// ReadGitOwnedApps returns the bundle identifiers, in lower case, of the apps
// that an assignment kept in Git gives to a group.
func ReadGitOwnedApps(ctx context.Context, tx pgx.Tx, group uuid.UUID) (map[string]bool, error) {
	rows, err := tx.Query(ctx, `SELECT DISTINCT lower(b.bundle_identifier) FROM mdm_apps_books_group_assignments a
 JOIN mdm_apps_books_asset_bundles b ON b.adam_id=a.adam_id
 JOIN fleet_config_resource_keys k ON k.resource_class='app_store_assignment' AND k.resource_id=a.id
 JOIN fleet_config_resource_ownership o USING(resource_key)
 WHERE a.group_id=$1 AND a.removed_at IS NULL AND o.state='code-owned'`, group)
	if err != nil {
		return nil, err
	}
	bundles, err := pgx.CollectRows(rows, pgx.RowTo[string])
	owned := make(map[string]bool, len(bundles))
	for _, bundle := range bundles {
		owned[bundle] = true
	}
	return owned, err
}

// LockStaticGroupExits takes the lifecycle prefix for a reviewed change to
// several groups. Call it once, before the group writer lock.
func LockStaticGroupExits(ctx context.Context, tx pgx.Tx, exits []StaticGroupExit) (*mdm.TargetMutationScope, error) {
	if len(exits) == 0 {
		return nil, nil
	}
	ids, seen := []uuid.UUID{}, map[uuid.UUID]bool{}
	for _, exit := range exits {
		if !seen[exit.Enrolment] {
			seen[exit.Enrolment] = true
			ids = append(ids, exit.Enrolment)
		}
	}
	return mdm.LockTargetMutationSet(ctx, tx, ids)
}

// QueueStaticGroupExits queues the removals a person reviewed, after every
// group in the change has its new members and every assignment that ends has
// ended. The caller has authorised the change itself. Removing an app also needs
// the user's current device authority, over the whole fleet, as it does for the
// same change in the console. It returns how many removals it left out because
// the device or other intent now rules them out.
func QueueStaticGroupExits(ctx context.Context, tx pgx.Tx, scope *mdm.TargetMutationScope, user uuid.UUID, exits []StaticGroupExit) (int, error) {
	if len(exits) == 0 {
		return 0, nil
	}
	if err := auth.RequireActiveUserCapability(ctx, tx, user, authz.DeviceDestructive); errors.Is(err, auth.ErrSessionUnavailable) {
		return 0, ErrAssignmentForbidden
	} else if err != nil {
		return 0, err
	}
	if err := requireRemovalTargetScope(ctx, tx, user, RemovalRequest{}, nil); err != nil {
		return 0, err
	}
	at, err := store.DatabaseNow(ctx, tx)
	if err != nil {
		return 0, err
	}
	checks, err := command.QueueManagedAppExits(ctx, tx, scope, exits, at)
	if err != nil {
		return 0, err
	}
	queued, err := auditQueuedAppRemovals(ctx, tx, user, exits, checks, at)
	return len(exits) - queued, err
}
