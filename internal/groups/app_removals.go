package groups

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// AppRemovalsInput is a group edit that has not been saved: a new rule if Rule is
// set, and otherwise the members, as ReviseInput takes them. A nil EnrolmentIDs
// keeps the MDM members the group has.
type AppRemovalsInput struct {
	UserID, SessionID, GroupID string
	Rule                       *Rule
	EndpointIDs, EnrolmentIDs  []string
}

// AppRemovals names the apps and Mac profiles that a group edit would withdraw.
type AppRemovals struct {
	Apps     []AppRemoval     `json:"apps"`
	Profiles []ProfileRemoval `json:"profiles,omitempty"`
	// AtLeast reports that the counts stopped at the limit of one review.
	AtLeast bool `json:"atLeast"`
}

// AppRemoval is one app and the devices that would lose it.
type AppRemoval struct {
	BundleIdentifier string `json:"bundleIdentifier"`
	// SetInGit reports that Git owns an assignment that gives the app to the group.
	SetInGit    bool `json:"setInGit"`
	DeviceCount int  `json:"deviceCount"`
	// Devices names the first of them. It is empty for an actor who may not read
	// the fleet.
	Devices []AppRemovalDevice `json:"devices"`
}

type AppRemovalDevice struct {
	EnrolmentID string `json:"enrolmentId"`
	inventory.EnrolmentDisplay
}

// PreviewAppRemovals checks which apps and profiles a group edit withdraws. It
// needs the right to make the edit, takes no lock and writes nothing. Saving works
// everything out again, so the answer is advice.
//
// A rule edit ends the evidence that an uninstall needs, so an app installed by
// command stays on a device that a new rule leaves out. Only apps sent by
// declaration go. Groups whose rules use this group are not followed.
func (service *Service) PreviewAppRemovals(ctx context.Context, input AppRemovalsInput, removedMacProfiles ProfilePreview) (AppRemovals, error) {
	result := AppRemovals{Apps: []AppRemoval{}}
	if !service.valid() || ctx == nil || removedMacProfiles == nil {
		return result, ErrInvalid
	}
	group, err := canonicalUUID(input.GroupID)
	if err != nil {
		return result, ErrNotFound
	}
	var rule Rule
	var members, enrolments []uuid.UUID
	if input.Rule != nil {
		if rule, err = CanonicalizeRule(*input.Rule); err != nil {
			return result, err
		}
	} else {
		if members, err = canonicalEndpointIDs(input.EndpointIDs); err != nil {
			return result, ErrInvalid
		}
		if enrolments, err = service.validateEnrolmentIDs(members, input.EnrolmentIDs); err != nil {
			return result, err
		}
	}
	limits, err := adminapi.FleetConfigLimitsV1()
	if err != nil {
		return result, ErrUnavailable
	}
	actor := auth.ReadActor(ctx, input.UserID, input.SessionID)
	err = store.WithTx(ctx, service.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		now, err := store.DatabaseNow(ctx, tx)
		if err != nil {
			return ErrUnavailable
		}
		if err := auth.RequireActorCapabilityRead(ctx, tx, actor, now, authz.DeviceGroupsManage); errors.Is(err, auth.ErrSessionUnavailable) {
			return ErrForbidden
		} else if err != nil {
			return ErrUnavailable
		}
		var revision int64
		var dynamic bool
		if err := tx.QueryRow(ctx, `SELECT current_revision,EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1) FROM device_groups WHERE id=$1`, group).Scan(&revision, &dynamic); errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return ErrUnavailable
		}
		if err := codeownership.RequireBrowserMutableTx(ctx, tx, "group", group); err != nil {
			return err
		}
		left, commanded := map[uuid.UUID][]uuid.UUID{}, []appsbooks.NamedExit{}
		if input.Rule != nil {
			changed := false
			if members, changed, err = service.ruleMembers(ctx, tx, actor, now, group, rule); err != nil || !changed {
				return err
			}
		} else {
			if input.EnrolmentIDs != nil && dynamic {
				return ErrConflict
			}
			carried, err := carriedEnrolments(ctx, tx, group, revision)
			if err != nil {
				return err
			}
			if input.EnrolmentIDs == nil {
				enrolments = carried
			} else if left, commanded, err = staticLeavers(ctx, tx, group, carried, enrolments); err != nil {
				return err
			}
			members = append(members, enrolments...)
		}
		change := appsbooks.GroupChange{Members: map[uuid.UUID][]uuid.UUID{group: members}}
		removed, err := appsbooks.ReadRemovedApps(ctx, tx, change, commanded, left, nil, limits.PlanAppRemovals)
		if err != nil {
			return ErrUnavailable
		}
		result.Profiles, err = removedMacProfiles(ctx, tx, group, members)
		if err != nil {
			return ErrUnavailable
		}
		result.AtLeast = removed.More
		result.Apps, err = service.describeAppRemovals(ctx, tx, actor, now, group, append(removed.Declared, removed.Commanded...))
		return err
	})
	if err != nil {
		return AppRemovals{}, err
	}
	return result, nil
}

// ruleMembers evaluates a new rule for a group, once. The rule the group already
// has edits nothing, and nobody leaves an empty group, so neither is evaluated.
func (service *Service) ruleMembers(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, group uuid.UUID, rule Rule) (members []uuid.UUID, changed bool, err error) {
	if err := requireRuleReads(ctx, tx, actor, now, rule, authz.DeviceGroupsManage); err != nil {
		return nil, false, err
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		return nil, false, ErrInvalid
	}
	if err := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM device_group_rules WHERE group_id=$1 AND rule=$2::jsonb)
 AND (EXISTS(SELECT 1 FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision)
  OR EXISTS(SELECT 1 FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision)) FROM device_groups g WHERE g.id=$1`, group, raw).Scan(&changed); err != nil {
		return nil, false, ErrUnavailable
	}
	if !changed {
		return nil, false, nil
	}
	endpoints, enrolments, err := service.previewVerdicts(ctx, tx, rule, now, nil)
	if err != nil {
		return nil, false, err
	}
	for _, verdicts := range []map[uuid.UUID]Verdict{endpoints, enrolments} {
		for id, verdict := range verdicts {
			if verdict == VerdictTrue {
				members = append(members, id)
			}
		}
	}
	return members, true, nil
}

// staticLeavers returns the enrolments that leave a static group, and the apps
// that saving may uninstall from them.
func staticLeavers(ctx context.Context, tx pgx.Tx, group uuid.UUID, current, retained []uuid.UUID) (map[uuid.UUID][]uuid.UUID, []appsbooks.NamedExit, error) {
	kept, left := make(map[uuid.UUID]bool, len(retained)), map[uuid.UUID][]uuid.UUID{}
	for _, id := range retained {
		kept[id] = true
	}
	for _, id := range current {
		if !kept[id] {
			left[id] = []uuid.UUID{group}
		}
	}
	if len(left) == 0 {
		return left, nil, nil
	}
	installed, err := appsbooks.ReadStaticGroupExits(ctx, tx, []uuid.UUID{group})
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	commanded := []appsbooks.NamedExit{}
	for _, exit := range installed[group] {
		if left[exit.Enrolment] != nil {
			commanded = append(commanded, appsbooks.NamedExit{StaticGroupExit: exit, Source: group})
		}
	}
	return left, commanded, nil
}

// describeAppRemovals groups removals by app, with the true count of devices and
// the names of one page of them.
func (service *Service) describeAppRemovals(ctx context.Context, tx pgx.Tx, actor auth.Session, now time.Time, group uuid.UUID, exits []appsbooks.NamedExit) ([]AppRemoval, error) {
	apps := []AppRemoval{}
	if len(exits) == 0 {
		return apps, nil
	}
	inGit, err := appsbooks.ReadGitOwnedApps(ctx, tx, group)
	if err != nil {
		return nil, ErrUnavailable
	}
	devices := map[string][]string{}
	index := map[string]int{}
	for _, exit := range exits {
		key := strings.ToLower(exit.Bundle)
		at, ok := index[key]
		if !ok {
			at = len(apps)
			index[key] = at
			apps = append(apps, AppRemoval{BundleIdentifier: exit.Bundle, SetInGit: inGit[key], Devices: []AppRemovalDevice{}})
		}
		apps[at].DeviceCount++
		if uint64(len(devices[key])) < service.limits.PageItems {
			devices[key] = append(devices[key], exit.Enrolment.String())
		}
	}
	slices.SortFunc(apps, func(a, b AppRemoval) int {
		return strings.Compare(strings.ToLower(a.BundleIdentifier), strings.ToLower(b.BundleIdentifier))
	})
	if err := auth.RequireActorSecondaryRead(ctx, tx, actor, now, authz.DeviceGroupsManage, authz.FleetRead, false); errors.Is(err, auth.ErrSessionUnavailable) {
		return apps, nil
	} else if err != nil {
		return nil, ErrUnavailable
	}
	wanted := []string{}
	for _, ids := range devices {
		wanted = append(wanted, ids...)
	}
	slices.Sort(wanted)
	names, err := inventory.ReadEnrolmentDisplay(ctx, tx, slices.Compact(wanted))
	if err != nil {
		return nil, ErrUnavailable
	}
	for i := range apps {
		for _, id := range devices[strings.ToLower(apps[i].BundleIdentifier)] {
			apps[i].Devices = append(apps[i].Devices, AppRemovalDevice{EnrolmentID: id, EnrolmentDisplay: names[id]})
		}
	}
	return apps, nil
}

// ProfileRemoval counts Macs losing one managed profile, irrespective of
// whether it was delivered by declaration or command.
type ProfileRemoval struct {
	Identifier  string `json:"identifier"`
	Name        string `json:"name"`
	DeviceCount int    `json:"deviceCount"`
}

// ProfilePreview lets the composer evaluate the same edit in this read transaction.
type ProfilePreview func(context.Context, pgx.Tx, uuid.UUID, []uuid.UUID) ([]ProfileRemoval, error)
