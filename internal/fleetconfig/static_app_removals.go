package fleetconfig

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

// PlanAppRemoval names one app that an apply takes off devices: they leave the
// group, or the assignment ends, and nothing else gives them the app.
type PlanAppRemoval struct {
	BundleIdentifier string   `json:"bundleIdentifier"`
	SerialNumbers    []string `json:"serialNumbers,omitempty"`
	// Unidentified counts devices with no usable serial number.
	Unidentified int `json:"unidentified,omitempty"`
}

// removalSources describes the part of a plan that can take an app off a device.
type removalSources struct {
	appsbooks.GroupChange
	left, joined map[uuid.UUID][]uuid.UUID
	// losing holds the groups that enrolments leave, by key, in key order.
	losing []string
	groups map[string]uuid.UUID
	// owners names the plan entry of each group and each assignment that ends.
	owners map[uuid.UUID]string
}

func (loader PostgresLoader) removalSources(snapshot *Snapshot) (removalSources, error) {
	s := removalSources{GroupChange: appsbooks.GroupChange{Members: map[uuid.UUID][]uuid.UUID{}}, left: map[uuid.UUID][]uuid.UUID{}, joined: map[uuid.UUID][]uuid.UUID{},
		groups: map[string]uuid.UUID{}, owners: map[uuid.UUID]string{}}
	live := map[string]LiveResource{}
	for _, resource := range snapshot.Resources {
		live[resource.Key] = resource
	}
	dynamic := map[string]bool{}
	for _, d := range loader.Documents {
		current, exists := live[d.Resource.Key]
		if resourceClass(d.Resource.Kind) != "group" || d.Resource.DesiredState != "present" {
			continue
		}
		// A group this plan creates has no id yet, so any unused one stands for it.
		id := uuid.New()
		if exists {
			var err error
			if id, err = canonicalid.Read(current.ID); err != nil {
				return s, failure("unavailable")
			}
		}
		s.groups[d.Resource.Key], s.owners[id] = id, d.Resource.Key
		if d.Resource.Kind != staticGroup {
			dynamic[d.Resource.Key] = !exists
			continue
		}
		var members []string
		if roster, bySerial := snapshot.rosters[d.Resource.Key]; bySerial {
			for _, leaving := range roster.Leaving {
				s.left[leaving.ID] = append(s.left[leaving.ID], id)
			}
			retained, err := retainedEnrolments(roster)
			if err != nil {
				return s, err
			}
			for _, enrolment := range retained {
				s.joined[enrolment] = append(s.joined[enrolment], id)
			}
			if len(roster.Leaving) > 0 {
				s.losing = append(s.losing, d.Resource.Key)
			}
			if roster.InSync {
				continue
			}
			members = slices.Concat(roster.Endpoints, roster.Enrolments)
		} else {
			if bytes.Equal(current.Canonical, d.Canonical) {
				continue
			}
			var spec staticSpec
			if err := decodeSpec(d.Resource, &spec); err != nil {
				return s, err
			}
			members = spec.Members
		}
		after, err := readIDs(members)
		if err != nil {
			return s, err
		}
		s.Members[id] = after
	}
	slices.Sort(s.losing)
	for _, d := range loader.Documents {
		if d.Resource.Kind != gitAppStoreAssignment {
			continue
		}
		if d.Resource.DesiredState == "absent" {
			if current, ok := live[d.Resource.Key]; ok && !current.withdrawn {
				id, err := canonicalid.Read(current.ID)
				if err != nil {
					return s, failure("unavailable")
				}
				s.Withdrawn, s.owners[id] = append(s.Withdrawn, id), d.Resource.Key
			}
			continue
		}
		var spec gitAppStoreSpec
		if err := decodeSpec(d.Resource, &spec); err != nil {
			return s, err
		}
		target := snapshot.software[d.Resource.Key]
		group := target.groupID
		if group == uuid.Nil {
			group = s.groups[spec.GroupKey]
		}
		s.Assigned = append(s.Assigned, appsbooks.GroupAsset{Unit: target.targetID, Group: group, Asset: appsbooks.Asset{AdamID: spec.AdamID, PricingParam: spec.PricingParam}, Dynamic: dynamic[spec.GroupKey]})
	}
	return s, nil
}

// loadAppRemovals names every app that this plan takes off a device, worked out
// from the groups and assignments that the apply leaves behind. Run it once the
// groups and the assignments are resolved. An app sent as a command goes only if
// its assignment is set to remove it, as that is before the plan. An app sent by
// declaration goes when its last assignment does.
func (loader PostgresLoader) loadAppRemovals(ctx context.Context, q Queryer, snapshot *Snapshot) error {
	sources, err := loader.removalSources(snapshot)
	if err != nil {
		return err
	}
	if len(sources.Members)+len(sources.losing)+len(sources.Withdrawn) == 0 {
		return nil
	}
	commanded, err := sources.commandExits(ctx, q, snapshot)
	if err != nil {
		return err
	}
	// Each removal costs apply several rows, so one plan holds a bounded number.
	// Refuse here what apply could not finish in its own time.
	limit := fleetBounds.PlanAppRemovals
	removed, err := appsbooks.ReadRemovedApps(ctx, q.Tx(), sources.GroupChange, commanded, sources.left, sources.joined, limit)
	if err != nil {
		return failure("unavailable")
	}
	removals := map[string]map[string]*PlanAppRemoval{}
	name := func(exit appsbooks.NamedExit, owner, serial string) {
		if removals[owner] == nil {
			removals[owner] = map[string]*PlanAppRemoval{}
		}
		removal := removals[owner][exit.Bundle]
		if removal == nil {
			removal = &PlanAppRemoval{BundleIdentifier: exit.Bundle}
			removals[owner][exit.Bundle] = removal
		}
		if serial == "" {
			removal.Unidentified++
		} else {
			removal.SerialNumbers = append(removal.SerialNumbers, serial)
		}
	}
	for _, exit := range removed.Declared {
		owner := sources.owners[exit.Source]
		if owner == "" {
			return failure("unavailable")
		}
		serial := exit.Serial
		// The entry of a group lists who leaves by serial number. Name only those.
		if roster, ok := snapshot.rosters[owner]; !groups.ValidSerial(serial) || ok && !slices.Contains(roster.Current, serial) {
			serial = ""
		}
		name(exit, owner, serial)
	}
	if removed.More {
		return GitReferenceRefusal{cause: "This change removes apps from too many devices at once. One plan can make at most " + strconv.FormatUint(limit, 10) + " removals, counting each app on each device. Take fewer devices out of their groups, or withdraw fewer assignments, apply that plan, and then change the rest."}
	}
	for _, exit := range removed.Commanded {
		name(exit, sources.owners[exit.Source], exit.Serial)
	}
	snapshot.appExits = append(snapshot.appExits, removed.Exits...)
	for key, apps := range removals {
		list := make([]PlanAppRemoval, 0, len(apps))
		for _, removal := range apps {
			slices.Sort(removal.SerialNumbers)
			list = append(list, *removal)
		}
		slices.SortFunc(list, func(a, b PlanAppRemoval) int { return strings.Compare(a.BundleIdentifier, b.BundleIdentifier) })
		if snapshot.appRemovals == nil {
			snapshot.appRemovals = map[string][]PlanAppRemoval{}
		}
		snapshot.appRemovals[key] = list
	}
	return nil
}

// commandExits reads the apps that apply may have to uninstall, each once, with
// the group or assignment and the serial number to name it by.
func (s removalSources) commandExits(ctx context.Context, q Queryer, snapshot *Snapshot) (exits []appsbooks.NamedExit, err error) {
	seen := map[appsbooks.StaticGroupExit]bool{}
	add := func(exit appsbooks.NamedExit) {
		once := appsbooks.StaticGroupExit{Enrolment: exit.Enrolment, Bundle: strings.ToLower(exit.Bundle)}
		if !seen[once] {
			seen[once] = true
			exits = append(exits, exit)
		}
	}
	if len(s.losing) > 0 {
		losing := make([]uuid.UUID, len(s.losing))
		for i, key := range s.losing {
			losing[i] = s.groups[key]
		}
		installed, err := appsbooks.ReadStaticGroupExits(ctx, q.Tx(), losing)
		if err != nil {
			return nil, failure("unavailable")
		}
		for i, key := range s.losing {
			leavers := map[uuid.UUID]string{}
			for _, leaving := range snapshot.rosters[key].Leaving {
				leavers[leaving.ID] = leaving.Serial
			}
			for _, exit := range installed[losing[i]] {
				if serial, leaving := leavers[exit.Enrolment]; leaving {
					add(appsbooks.NamedExit{StaticGroupExit: exit, Source: losing[i], Serial: serial})
				}
			}
		}
	}
	if len(s.Withdrawn) > 0 {
		withdrawn, err := appsbooks.ReadWithdrawnExits(ctx, q.Tx(), s.Withdrawn)
		if err != nil {
			return nil, failure("unavailable")
		}
		for _, exit := range withdrawn {
			if !groups.ValidSerial(exit.Serial) {
				exit.Serial = ""
			}
			add(exit)
		}
	}
	return exits, nil
}

func retainedEnrolments(roster groups.SerialRoster) ([]uuid.UUID, error) {
	return readIDs(roster.Enrolments)
}

func readIDs(values []string) ([]uuid.UUID, error) {
	ids := make([]uuid.UUID, 0, len(values))
	for _, value := range values {
		id, err := canonicalid.Read(value)
		if err != nil {
			return nil, failure("unavailable")
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// validAppRemovals checks a saved plan's removals. In a group named by serial
// number they must be of the members it shows leaving, which come from its documents.
func validAppRemovals(members PlanMembers, bySerial bool) bool {
	previous := ""
	for _, removal := range members.AppRemovals {
		if removal.BundleIdentifier <= previous || removal.Unidentified < 0 || len(removal.SerialNumbers)+removal.Unidentified == 0 || !slices.IsSorted(removal.SerialNumbers) ||
			bySerial && (removal.Unidentified > members.LeavingUnidentified || len(without(removal.SerialNumbers, members.Leaving)) != 0) {
			return false
		}
		previous = removal.BundleIdentifier
	}
	return true
}

// lockAppRemovals takes the device locks that this bundle's removals need. They
// come before the group writer lease, so it reads the rosters early. The
// transaction's snapshot gives the plan the same answer later. A bundle that
// cannot be read here is refused by that plan. withdrawn adds the apps of the
// assignments this bundle withdraws.
func (service *ApplyService) lockAppRemovals(ctx context.Context, tx pgx.Tx, bundle ValidatedBundle, withdrawn []appsbooks.StaticGroupExit) (*mdm.TargetMutationScope, error) {
	specs := PostgresLoader{Documents: bundle.Documents}.serialSpecs()
	if len(specs) == 0 && len(withdrawn) == 0 {
		return nil, nil
	}
	keys, err := loadPersistedKeys(ctx, transactionQueryer{tx: tx})
	if err != nil {
		return nil, err
	}
	if _, err := keys.adopt(bundle.Fleet.Adopt, bundle.Documents); err != nil {
		// The plan refuses the same adoption, after the replay check.
		return nil, nil
	}
	planned, wanted := []uuid.UUID{}, map[uuid.UUID][]string{}
	for identity, key := range keys {
		spec, ok := specs[key]
		value, group := strings.CutPrefix(identity, "group\x00")
		if !ok || !group || len(spec.OmittedMembers) > 0 {
			continue
		}
		id, err := canonicalid.Read(value)
		if err != nil {
			return nil, failure("unavailable")
		}
		planned, wanted[id] = append(planned, id), spec.SerialNumbers
	}
	if len(planned) == 0 && len(withdrawn) == 0 {
		return nil, nil
	}
	installed, err := appsbooks.ReadStaticGroupExits(ctx, tx, planned)
	if err != nil {
		return nil, transactionFailure(err)
	}
	// Most groups remove nothing, so resolve only the serials of the others.
	losing := []groups.SerialGroup{}
	for _, id := range planned {
		if len(installed[id]) > 0 {
			losing = append(losing, groups.SerialGroup{ID: id, Serials: wanted[id]})
		}
	}
	rosters, err := groups.ReadSerialRosters(ctx, tx, losing)
	if err != nil {
		return nil, domainFailure(err)
	}
	exits := slices.Clone(withdrawn)
	for i, group := range losing {
		retained, err := retainedEnrolments(rosters[i])
		if err != nil {
			return nil, err
		}
		kept := make(map[uuid.UUID]bool, len(retained))
		for _, enrolment := range retained {
			kept[enrolment] = true
		}
		for _, exit := range installed[group.ID] {
			if !kept[exit.Enrolment] {
				exits = append(exits, exit)
			}
		}
	}
	scope, err := appsbooks.LockStaticGroupExits(ctx, tx, exits)
	if err != nil {
		return nil, appRemovalFailure(err)
	}
	return scope, nil
}

func appRemovalFailure(err error) error {
	switch {
	case errors.Is(err, appsbooks.ErrAssignmentForbidden):
		return ErrForbidden
	case errors.Is(err, mdm.ErrTargetMutationSetChanged):
		return failure("apply-conflict")
	default:
		return transactionFailure(err)
	}
}
