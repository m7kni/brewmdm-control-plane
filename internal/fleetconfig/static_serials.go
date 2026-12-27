package fleetconfig

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

const staticGroup = "StaticGroup"

// serialStaticSpec is a static group whose members are named by serial number,
// so that one document can serve two installations. staticSpec names the
// endpoints of one installation instead. A resource holds exactly one of them.
//
// A serial identifies real hardware. It belongs in resource bytes and plans,
// never in a refusal, a log or an audit event.
type serialStaticSpec struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// LayerPriority is unmanaged when absent.
	LayerPriority  *int32           `json:"layerPriority,omitempty"`
	SerialNumbers  []string         `json:"serialNumbers"`
	OmittedMembers []MemberOmission `json:"omittedMembers,omitempty"`
}

// MemberOmission identifies a stored member by its local id, never its serial.
type MemberOmission struct {
	Kind   string `json:"kind"`
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

func canonicalSerialGroup(v any, limits Limits) (serialStaticSpec, error) {
	var s serialStaticSpec
	if _, err := object(v, []string{"name", "serialNumbers"}, "description", "layerPriority", "omittedMembers"); err != nil {
		return s, err
	}
	if decodeValue(v, &s) != nil || display(s.Name, s.Description) != nil || limits.MaximumTargets < 0 || len(s.SerialNumbers)+len(s.OmittedMembers) > limits.MaximumTargets {
		return s, invalid()
	}
	if s.LayerPriority != nil {
		priorityLimits, err := adminapi.CohortLimitsV1()
		if err != nil {
			return s, failure("unavailable")
		}
		if !priorityLimits.AllowsGroupLayerPriority(int(*s.LayerPriority)) {
			return s, invalid()
		}
	}
	if s.OmittedMembers != nil && len(s.OmittedMembers) == 0 {
		return s, invalid()
	}
	for i, m := range s.OmittedMembers {
		if (m.Kind != "endpoint" && m.Kind != "enrolment") || !canonicalid.Valid(m.ID) {
			return s, invalid()
		}
		if i > 0 && m.ID+m.Kind <= s.OmittedMembers[i-1].ID+s.OmittedMembers[i-1].Kind {
			return s, invalid()
		}
		switch m.Reason {
		case "no usable serial number", "left management", "now has an agent", "more than one serial number", "serial number names more than one device", "unconfirmed agent report":
		default:
			return s, invalid()
		}
	}
	for i, serial := range s.SerialNumbers {
		if !groups.ValidSerial(serial) {
			return s, invalid()
		}
		s.SerialNumbers[i] = strings.ToUpper(serial)
	}
	slices.Sort(s.SerialNumbers)
	if len(slices.Compact(slices.Clone(s.SerialNumbers))) != len(s.SerialNumbers) {
		return s, invalid()
	}
	return s, nil
}

// serialSpec reads a present static group that names serial numbers.
func serialSpec(r Resource) (serialStaticSpec, bool) {
	var s serialStaticSpec
	if r.Kind != staticGroup || r.DesiredState != "present" || json.Unmarshal(r.Spec, &s) != nil {
		return serialStaticSpec{}, false
	}
	return s, s.SerialNumbers != nil
}

func (loader PostgresLoader) serialSpecs() map[string]serialStaticSpec {
	specs := map[string]serialStaticSpec{}
	for _, d := range loader.Documents {
		if spec, ok := serialSpec(d.Resource); ok {
			specs[d.Resource.Key] = spec
		}
	}
	return specs
}

// loadSerialRosters resolves the serials of every document in one read. A
// document with no live group yet has no members.
func loadSerialRosters(ctx context.Context, q Queryer, snapshot *Snapshot, specs map[string]serialStaticSpec, live map[string]uuid.UUID) error {
	if len(specs) == 0 {
		return nil
	}
	keys := slices.DeleteFunc(slices.Sorted(maps.Keys(specs)), func(key string) bool { return len(specs[key].OmittedMembers) > 0 })
	wanted := make([]groups.SerialGroup, len(keys))
	for i, key := range keys {
		wanted[i] = groups.SerialGroup{ID: live[key], Serials: specs[key].SerialNumbers}
	}
	rosters, err := groups.ReadSerialRosters(ctx, q, wanted)
	if err != nil {
		return failure("unavailable")
	}
	snapshot.rosters = make(map[string]groups.SerialRoster, len(keys))
	for i, key := range keys {
		snapshot.rosters[key] = rosters[i]
	}
	return nil
}

// nameBySerial gives each live group that holds an agentless device a document
// of its own that names its members by serial number.
func nameBySerial(ctx context.Context, q Queryer, mixed []groupMetadata, specs map[string]serialStaticSpec, report bool) error {
	if len(mixed) == 0 {
		return nil
	}
	ids := make([]uuid.UUID, len(mixed))
	for i, group := range mixed {
		id, err := canonicalid.Read(group.id)
		if err != nil {
			return failure("unavailable")
		}
		ids[i] = id
	}
	stored, err := groups.ReadExportMembers(ctx, q, ids)
	if err != nil {
		return failure("unavailable")
	}
	for i, group := range mixed {
		if int64(len(stored[i])) != group.members+group.agentless {
			return failure("unavailable")
		}
		spec := serialStaticSpec{SerialNumbers: []string{}}
		for _, member := range stored[i] {
			if member.Reason == "" {
				spec.SerialNumbers = append(spec.SerialNumbers, member.Serial)
				continue
			}
			kind := "enrolment"
			if member.Endpoint {
				kind = "endpoint"
			}
			if !report && len(specs[group.key].OmittedMembers) == 0 {
				reason := member.Reason
				if reason == "unconfirmed agent report" {
					reason = "an unconfirmed agent report prevents checking whether the serial number names more than one device"
				}
				return memberRefusal(ctx, q, group, kind+" "+member.ID.String()+": "+reason)
			}
			spec.OmittedMembers = append(spec.OmittedMembers, MemberOmission{Kind: kind, ID: member.ID.String(), Reason: member.Reason})
		}
		slices.Sort(spec.SerialNumbers)
		specs[group.key] = spec
	}
	return nil
}

// requireEveryMember refuses a group whose own serial numbers do not lead back to
// exactly the members it has stored, so that no export loses one in silence. A
// stored member that left management counts: it is a member again if it returns.
func requireEveryMember(ctx context.Context, q Queryer, mixed []groupMetadata, specs map[string]serialStaticSpec, rosters map[string]groups.SerialRoster) error {
	for _, group := range mixed {
		// An annotated group is read-only. Its full stored count was
		// checked before the omitted members were separated out.
		if len(specs[group.key].OmittedMembers) > 0 {
			continue
		}
		roster := rosters[group.key]
		if len(roster.Ambiguous) > 0 {
			return memberRefusal(ctx, q, group, "a member has a serial number that names more than one device")
		}
		if !roster.InSync || int64(len(roster.Endpoints)+len(roster.Enrolments)) != group.members+group.agentless {
			return memberRefusal(ctx, q, group, "a member has left management, or now has an agent")
		}
	}
	return nil
}

func memberRefusal(ctx context.Context, q Queryer, group groupMetadata, reason string) error {
	var name string
	if q.QueryRow(ctx, `SELECT name FROM device_groups WHERE id=$1`, group.id).Scan(&name) != nil {
		return failure("unavailable")
	}
	return RepresentationRefusal{cause: "Static group " + strconv.Quote(name) + " (" + group.key + "): " + reason + ". This group has a device without an agent, so a bundle must name every member by serial number. Take the device out of the group, or leave the group out: name the others in the keys of the scope."}
}

// loadSerialGroup describes the live group in the terms of its document. The
// layer priority is described only if Git sets it.
func loadSerialGroup(ctx context.Context, q Queryer, roster groups.SerialRoster, group uuid.UUID, name, description string, desired serialStaticSpec) (serialStaticSpec, error) {
	live := serialStaticSpec{Name: name, Description: description, SerialNumbers: roster.Current}
	if desired.LayerPriority != nil {
		priority, err := groups.ReadLayerPriority(ctx, q, group)
		if err != nil {
			return serialStaticSpec{}, failure("unavailable")
		}
		live.LayerPriority = priority
	}
	return live, nil
}

// PlanMembers says which devices a static group named by serial number gains,
// loses and is still missing. The plan digest covers it, because Before and
// After alone cannot tell a device that joins from one that is not enrolled.
type PlanMembers struct {
	Joining   []string `json:"joining,omitempty"`
	AgentOnly []string `json:"agentOnly,omitempty"`
	Leaving   []string `json:"leaving,omitempty"`
	// Waiting serials name no device enrolled here. They join with a later
	// plan, once the device has enrolled.
	Waiting []string `json:"waiting,omitempty"`
	// Ambiguous serials do not identify a single device.
	Ambiguous []string `json:"ambiguous,omitempty"`
	// LeavingUnidentified counts members with no usable serial, which Git
	// therefore cannot name.
	LeavingUnidentified int `json:"leavingUnidentified,omitempty"`
	// AppRemovals lists the apps that apply takes off devices. It alone is also
	// set for an App Store assignment that ends, and for a static group that
	// names its members by id.
	AppRemovals []PlanAppRemoval `json:"appRemovals,omitempty"`
}

func without(values []string, remove ...[]string) []string {
	gone := map[string]bool{}
	for _, list := range remove {
		for _, value := range list {
			gone[value] = true
		}
	}
	return slices.DeleteFunc(slices.Clone(values), func(value string) bool { return gone[value] })
}

// planEntryMembers derives the lists a reader can check from the documents, and
// takes the rest from evidence.
func planEntryMembers(entry PlanEntry, waiting, ambiguous, agentOnly []string, unidentified int, removals []PlanAppRemoval) (*PlanMembers, error) {
	if entry.Kind != staticGroup && entry.Kind != gitAppStoreAssignment || entry.After == nil {
		return nil, nil
	}
	after, err := resourceFromBytes(entry.After)
	if err != nil {
		return nil, invalid()
	}
	desired, ok := serialSpec(after)
	if !ok {
		if len(removals) == 0 || (after.DesiredState == "absent") != (entry.Kind == gitAppStoreAssignment) {
			return nil, nil
		}
		return &PlanMembers{AppRemovals: removals}, nil
	}
	var live serialStaticSpec
	if entry.Before != nil {
		before, err := resourceFromBytes(entry.Before)
		if err != nil {
			return nil, invalid()
		}
		if live, ok = serialSpec(before); !ok {
			return nil, invalid()
		}
	}
	if len(without(agentOnly, without(desired.SerialNumbers, waiting, ambiguous))) != 0 {
		return nil, invalid()
	}
	return &PlanMembers{Joining: without(desired.SerialNumbers, live.SerialNumbers, waiting, ambiguous), Leaving: without(live.SerialNumbers, desired.SerialNumbers),
		Waiting: waiting, Ambiguous: ambiguous, AgentOnly: agentOnly, LeavingUnidentified: unidentified, AppRemovals: removals}, nil
}

// serialGroupSettled reports that a plan has nothing to change in a group: the
// members are the ones enrolled, and the rest of the document already matches.
func serialGroupSettled(entry PlanEntry, roster groups.SerialRoster) bool {
	before, e1 := resourceFromBytes(entry.Before)
	after, e2 := resourceFromBytes(entry.After)
	if e1 != nil || e2 != nil {
		return false
	}
	live, ok1 := serialSpec(before)
	desired, ok2 := serialSpec(after)
	return ok1 && ok2 && roster.InSync && live.sameDefinition(desired) && live.samePriority(desired)
}

func (s serialStaticSpec) sameDefinition(other serialStaticSpec) bool {
	return s.Name == other.Name && s.Description == other.Description
}

func (s serialStaticSpec) samePriority(other serialStaticSpec) bool {
	return s.LayerPriority == nil && other.LayerPriority == nil || s.LayerPriority != nil && other.LayerPriority != nil && *s.LayerPriority == *other.LayerPriority
}

func namesSerials(entry PlanEntry) bool {
	after, err := resourceFromBytes(entry.After)
	if err != nil {
		return false
	}
	_, ok := serialSpec(after)
	return ok
}

// ValidatePlanMembers binds a saved plan's displayed member changes to its
// digest-bound documents.
func ValidatePlanMembers(plan Plan) error {
	for _, entry := range plan.Entries {
		shown := entry.Members
		if shown == nil {
			shown = &PlanMembers{}
		}
		expected, err := planEntryMembers(entry, shown.Waiting, shown.Ambiguous, shown.AgentOnly, shown.LeavingUnidentified, shown.AppRemovals)
		if err != nil {
			return err
		}
		if (expected == nil) != (entry.Members == nil) || expected != nil && (!slices.Equal(expected.Joining, shown.Joining) || !slices.Equal(expected.Leaving, shown.Leaving) || !validAppRemovals(*expected, namesSerials(entry))) {
			return invalid()
		}
	}
	return nil
}

// applySerialGroup writes the members this apply's own snapshot resolved.
func (service *ApplyService) applySerialGroup(ctx context.Context, tx pgx.Tx, write applyWrite, key string, desired serialStaticSpec, roster groups.SerialRoster, current LiveResource) (string, error) {
	definition := groups.DefinitionTx{ActorUserID: write.actor, Name: desired.Name, Description: optionalText(desired.Description), EndpointIDs: roster.Endpoints, EnrolmentIDs: roster.Enrolments}
	var live serialStaticSpec
	var id uuid.UUID
	if current.ID == "" {
		var err error
		if id, _, err = service.groups.CreateTx(ctx, tx, definition, nil); err != nil {
			return "", domainFailure(err)
		}
	} else {
		before, err := resourceFromBytes(current.Canonical)
		if err != nil {
			return "", failure("unavailable")
		}
		var ok bool
		if live, ok = serialSpec(before); !ok {
			return "", failure("unavailable")
		}
		if id, err = canonicalid.Read(current.ID); err != nil {
			return "", failure("unavailable")
		}
		if !roster.InSync || !live.sameDefinition(desired) {
			if _, err := service.groups.ReviseTx(ctx, tx, id, definition); err != nil {
				return "", domainFailure(err)
			}
		}
	}
	if desired.LayerPriority == nil || live.samePriority(desired) {
		return id.String(), nil
	}
	if service.assignments == nil {
		return "", GitReferenceRefusal{cause: "Group " + key + ": device management is not configured here, so it cannot have a layer priority"}
	}
	if err := service.assignments.ApplyGroupPriorityTx(ctx, tx, layercompose.GroupPriorityTx{ActorUserID: write.actor, ActorSessionID: write.session, TokenUseID: write.use, GroupID: id, Priority: *desired.LayerPriority, IdempotencyKey: write.receipt.String() + "\x00" + key}); err != nil {
		return "", assignmentFailure(key, err)
	}
	return id.String(), nil
}

// createdGroup finds the group this apply bound to a key earlier in the plan.
func createdGroup(ctx context.Context, tx pgx.Tx, resource Resource) (uuid.UUID, error) {
	var spec gitAssignmentSpec
	if err := decodeSpec(resource, &spec); err != nil {
		return uuid.Nil, err
	}
	var id uuid.UUID
	if err := tx.QueryRow(ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key=$1 AND resource_class='group'`, spec.GroupKey).Scan(&id); err != nil {
		return uuid.Nil, transactionFailure(err)
	}
	return id, nil
}
