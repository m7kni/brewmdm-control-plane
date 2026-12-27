package fleetconfig

import (
	"bytes"
	"context"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
)

func (Planner) PlanSnapshot(ctx context.Context, s *Snapshot, b ValidatedBundle) (Plan, error) {
	if e := ctx.Err(); e != nil {
		return Plan{}, failure("unavailable")
	}
	observed, e := ObservedStateDigest(s, b)
	if e != nil {
		return Plan{}, e
	}
	if s.GeneratedAt.IsZero() {
		return Plan{}, failure("unavailable")
	}
	// Copy byte slices into the result: a returned value cannot mutate its snapshot.
	scope, e := ValidateScope(b.Fleet.Scope)
	if e != nil {
		return Plan{}, e
	}
	p := Plan{APIVersion: APIVersion, Instance: b.Fleet.Instance, SourceRevision: b.Fleet.SourceRevision, Scope: scope, BundleDigest: b.BundleDigest, ObservedStateDigest: observed, GeneratedAt: s.GeneratedAt.UTC().Format("2006-01-02T15:04:05.000000Z"), ExpiresAt: s.GeneratedAt.UTC().Add(time.Duration(fleetBounds.PlanLifetimeSeconds) * time.Second).Format("2006-01-02T15:04:05.000000Z"), Entries: []PlanEntry{}} // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	live := map[string]LiveResource{}
	for _, r := range s.Resources {
		if selected(b.Fleet.Scope, r.Kind, r.Key) {
			live[r.Key] = r
		}
	}
	for _, d := range b.Documents {
		entry := PlanEntry{Path: d.Path, Kind: d.Resource.Kind, Key: d.Resource.Key, After: append([]byte(nil), d.Canonical...)}
		roster, bySerial := s.rosters[d.Resource.Key]
		old, ok := live[d.Resource.Key]
		if ok {
			entry.Before = append([]byte(nil), old.Canonical...)
			rev := old.Revision
			entry.ObservedRevision = &rev
		}
		switch {
		case d.Resource.DesiredState == "absent":
			if ok {
				entry.Action = "delete"
			} else {
				entry.Action = "noop"
			}
		case !ok:
			entry.Action = "create"
		case old.adopting:
			// Binding is a change even when the content already matches.
			entry.Action = "adopt"
		case old.withdrawn:
			// Before is the last claim or definition, which no longer applies.
			entry.Action = "update"
		case slices.Contains(s.notes[d.Resource.Key], NoteRequirementAddedAgain):
			// Before and After name the retired entry and the live one alike.
			entry.Action = "update"
		case bySerial && serialGroupSettled(entry, roster), !bySerial && bytes.Equal(entry.Before, entry.After):
			entry.Action = "noop"
		default:
			entry.Action = "update"
		}
		// A group with omissions is an inventory record. Never let an
		// incomplete list replace membership, including on another installation.
		if spec, ok := serialSpec(d.Resource); ok && len(spec.OmittedMembers) > 0 && (entry.Action != "noop" || !bytes.Equal(entry.Before, entry.After)) {
			return Plan{}, RepresentationRefusal{cause: "Static group " + entry.Key + " has omitted members. Resolve them and export the group again before changing it."}
		}
		removed, err := planEntryRemovals(entry)
		if err != nil {
			return Plan{}, err
		}
		entry.RemovedEntries = removed
		if entry.Members, err = planEntryMembers(entry, roster.Waiting, roster.Ambiguous, roster.AgentOnly, roster.Unidentified, s.appRemovals[d.Resource.Key]); err != nil {
			return Plan{}, err
		}
		if bySerial && entry.Members == nil || entry.Members == nil && len(s.appRemovals[d.Resource.Key]) > 0 {
			return Plan{}, failure("unavailable")
		}
		entry.Notes = slices.Clone(s.notes[d.Resource.Key])
		p.Entries = append(p.Entries, entry)
		delete(live, d.Resource.Key)
	}
	for _, r := range live {
		envelope, e := resourceFromBytes(r.Canonical)
		if e != nil {
			return Plan{}, failure("unavailable")
		}
		name, e := entryName(envelope)
		if e != nil {
			return Plan{}, e
		}
		path, e := DerivePath(r.Kind, name, r.Key)
		if e != nil {
			return Plan{}, failure("unavailable")
		}
		rev := r.Revision
		p.Entries = append(p.Entries, PlanEntry{Path: path, Kind: r.Kind, Key: r.Key, Action: "unmanaged", Before: append([]byte(nil), r.Canonical...), ObservedRevision: &rev})
	}
	rank := map[string]int{}
	for i, kind := range ResourceKinds() {
		rank[kind] = i
	}
	sort.Slice(p.Entries, func(i, j int) bool {
		a, b := p.Entries[i], p.Entries[j]
		if a.Kind != b.Kind {
			return rank[a.Kind] < rank[b.Kind]
		}
		return a.Key < b.Key
	})
	p.PlanDigest, e = planDigest(p)
	if e != nil {
		return Plan{}, e
	}
	return p, nil
}
func validateDependency(r Observation) error {
	if r.Class != "dependency" || !r.Exists || r.ObservedRevision == nil || *r.ObservedRevision == 0 || r.CanonicalObservation == nil {
		return failure("unrepresentable-resource")
	}
	switch r.Kind {
	case "Endpoint":
		if !canonicalid.Valid(r.Key) || string(r.CanonicalObservation) != `{"state":"active"}` {
			return failure("unrepresentable-resource")
		}
	case "GroupRevision":
		i := strings.LastIndexByte(r.Key, '@')
		if i < 1 || !validKey(r.Key[:i]) {
			return failure("unavailable")
		}
		n, e := strconv.ParseUint(r.Key[i+1:], 10, 64)
		if e != nil || n != *r.ObservedRevision || strconv.FormatUint(n, 10) != r.Key[i+1:] {
			return failure("unavailable")
		}
		var v struct {
			MembershipDigest string `json:"membershipDigest"`
		}
		if decodeClosed(r.CanonicalObservation, []string{"membershipDigest"}, &v) != nil || !digestPattern.MatchString(v.MembershipDigest) {
			return failure("unavailable")
		}
		canonical, _ := CanonicalJSON(v)
		if !bytes.Equal(canonical, r.CanonicalObservation) {
			return failure("unavailable")
		}
	case assignmentDependency:
		if !validKey(r.Key) || !validAssignmentObservation(r.CanonicalObservation) {
			return failure("unavailable")
		}
	case packageDependency, appStoreDependency:
		if !validKey(r.Key) || !validSoftwareObservation(r.CanonicalObservation) {
			return failure("unavailable")
		}
	default:
		return failure("unavailable")
	}
	return nil
}
func explicitStaticDeletes(documents []Document) map[string]bool {
	keys := make(map[string]bool)
	for _, d := range documents {
		if d.Resource.Kind == "StaticGroup" && d.Resource.DesiredState == "absent" {
			keys[d.Resource.Key] = true
		}
	}
	return keys
}

func validateReferences(s *Snapshot, b ValidatedBundle, deps map[string]Observation) error {
	before := map[string]Resource{}
	effective := map[string]Resource{}
	used := []Resource{}
	for _, l := range s.Resources {
		if !selected(b.Fleet.Scope, l.Kind, l.Key) {
			continue
		}
		if l.deleteObservation != nil {
			// An existing reference can still resolve its previous target.
			// The explicit absent document replaces it in the effective map.
			r := Resource{Kind: l.Kind, Key: l.Key, DesiredState: "present"}
			before[l.Key], effective[l.Key] = r, r
			continue
		}
		r, e := resourceFromBytes(l.Canonical)
		if e != nil {
			return failure("unavailable")
		}
		before[l.Key] = r
		effective[l.Key] = r
		used = append(used, r)
	}
	if e := validateResourceReferences(used, before, b.Fleet.Scope, deps); e != nil {
		return e
	}
	used = nil
	for _, d := range b.Documents {
		effective[d.Resource.Key] = d.Resource
		if _, ok := deps[assignmentDependency+"\x00"+d.Resource.Key]; !ok && d.Resource.Kind == gitProfileAssignment {
			return failure("unrepresentable-resource")
		}
		if softwareKind(d.Resource.Kind) && d.Resource.DesiredState == "present" {
			if _, ok := deps[softwareDependency(d.Resource.Kind)+"\x00"+d.Resource.Key]; !ok {
				return failure("unrepresentable-resource")
			}
		}
	}
	for _, r := range effective {
		used = append(used, r)
	}
	return validateResourceReferences(used, effective, b.Fleet.Scope, deps)
}
func validateResourceReferences(used []Resource, effective map[string]Resource, scope Scope, deps map[string]Observation) error {
	members := uint64(0)
	for _, r := range used {
		if r.DesiredState != "present" {
			continue
		}
		switch r.Kind {
		case "StaticGroup":
			var v staticSpec
			if decodeSpec(r, &v) != nil {
				return failure("unavailable")
			}
			var ok bool
			members, ok = addWithin(members, uint64(len(v.Members)), fleetBounds.StaticMembershipsTotal())
			if !ok {
				return failure("unavailable")
			}
			for _, key := range v.Members {
				if _, ok := deps["Endpoint\x00"+key]; !ok {
					return failure("unrepresentable-resource")
				}
			}
		case "Brewfile":
			var v brewSpec
			if decodeSpec(r, &v) != nil {
				return failure("unavailable")
			}
			if v.Target == nil {
				continue
			}
			t := v.Target
			target, ok := effective[t.Key]
			if !ok || target.Kind != t.Kind || target.DesiredState != "present" || !selected(scope, t.Kind, t.Key) {
				return failure("unrepresentable-resource")
			}
			key := t.Key + "@" + strconv.FormatUint(t.Revision, 10)
			if _, ok := deps["GroupRevision\x00"+key]; !ok {
				return failure("unrepresentable-resource")
			}
		case gitProfileAssignment, gitADEDefinition, gitSetting, gitPlatformDefault, gitPackageAssignment, gitAppStoreAssignment:
			// The loader resolves an assignment's group and profile, package or app as
			// a dependency. The others name nothing else.
		default:
			refs, err := groupsFromMDMResource(r)
			if err != nil {
				return err
			}
			for _, ref := range refs {
				target, ok := effective[ref.Key]
				if !ok || target.Kind != ref.Kind || target.DesiredState != "present" || !selected(scope, ref.Kind, ref.Key) {
					return failure("unrepresentable-resource")
				}
			}
		}
	}
	return nil
}

// ValidatePlanRemovals binds a saved plan's displayed derived summary to its
// digest-bound before/after documents. The v2 digest preimage is unchanged.
func ValidatePlanRemovals(plan Plan) error {
	for _, entry := range plan.Entries {
		expected, err := planEntryRemovals(entry)
		if err != nil {
			return err
		}
		if len(expected) != len(entry.RemovedEntries) {
			return invalid()
		}
		for i := range expected {
			if expected[i] != entry.RemovedEntries[i] {
				return invalid()
			}
		}
	}
	return nil
}

func planEntryRemovals(entry PlanEntry) ([]brewEntry, error) {
	if entry.Kind != "Brewfile" || entry.Action != "update" {
		return nil, nil
	}
	previous, err := resourceFromBytes(entry.Before)
	if err != nil {
		return nil, invalid()
	}
	desired, err := resourceFromBytes(entry.After)
	if err != nil {
		return nil, invalid()
	}
	if previous.Kind != "Brewfile" || desired.Kind != "Brewfile" || previous.Key != entry.Key || desired.Key != entry.Key {
		return nil, invalid()
	}
	var before, after brewSpec
	if decodeSpec(previous, &before) != nil || decodeSpec(desired, &after) != nil {
		return nil, invalid()
	}
	remaining := map[brewEntry]bool{}
	for _, declaration := range after.Entries {
		remaining[declaration] = true
	}
	var removed []brewEntry
	for _, declaration := range before.Entries {
		if !remaining[declaration] {
			removed = append(removed, declaration)
		}
	}
	return removed, nil
}
