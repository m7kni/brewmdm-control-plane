package fleetconfig

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/canonicalid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	groupdomain "github.com/m7kni/brewmdm-control-plane/internal/groups"
)

// Documents is an immutable, already validated request-local value. It adds
// desired dependency reads to the same snapshot, never to a second transaction.
type PostgresLoader struct {
	reportOmissions  bool
	Documents        []Document
	ExpectedInstance string
	// Adopt binds named unbound groups and assignments to document keys for this snapshot only.
	Adopt []AdoptRef
}
type groupMetadata struct {
	id, kind, key                                   string
	revision                                        int64
	nameBytes, descriptionBytes, ruleBytes, members int64
	// agentless counts the members that are MDM enrolments with no agent.
	agentless int64
}
type brewMetadata struct {
	id, key                          string
	revision, nameBytes, sourceBytes int64
}

func importedKey(kind, id string) string { return "imported-" + strings.ToLower(kind) + "-" + id }

func (loader PostgresLoader) Load(ctx context.Context, q Queryer, scope Scope, limits Limits) (*Snapshot, error) {
	if !boundsAvailable() || q == nil || limits.MaximumTargets <= 0 {
		return nil, failure("unavailable")
	}
	var err error
	scope, err = ValidateScope(scope)
	if err != nil {
		return nil, err
	}
	snapshot := &Snapshot{Scope: scope, GeneratedAt: q.TransactionTimestamp(), Resources: []LiveResource{}, Dependencies: []Observation{}}
	if q.QueryRow(ctx, `SELECT instance_id::text FROM brewmdm_instance_identity WHERE singleton`).Scan(&snapshot.Instance) != nil || !canonicalid.Valid(snapshot.Instance) {
		return nil, failure("unavailable")
	}
	if loader.ExpectedInstance != "" && loader.ExpectedInstance != snapshot.Instance {
		return nil, failure("instance-mismatch")
	}
	// A persisted apply key outranks the derived imported key (contract §2).
	keys, err := loadPersistedKeys(ctx, q)
	if err != nil {
		return nil, err
	}
	adopting, err := keys.adopt(loader.Adopt, loader.Documents)
	if err != nil {
		return nil, err
	}
	groupKeys := append([]string{}, scope.Keys...)
	for _, ref := range loader.Adopt {
		groupKeys = append(groupKeys, ref.From)
	}
	deletes := explicitStaticDeletes(loader.Documents)
	serials := loader.serialSpecs()
	declared := map[string]bool{}
	for _, document := range loader.Documents {
		declared[document.Resource.Key] = true
	}
	// Fetch bounded identity/size metadata first, never raw rules/source. A
	// The extra over-bound row is a whole-request refusal, not a truncated snapshot.
	rows, err := q.Query(ctx, `SELECT g.id::text,CASE WHEN r.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END,g.current_revision,octet_length(g.name),coalesce(octet_length(g.description),0),coalesce(octet_length(r.rule::text),0),(SELECT count(*) FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision),(SELECT count(*) FROM device_group_enrolment_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision) FROM device_groups g LEFT JOIN device_group_rules r ON r.group_id=g.id WHERE ($1::boolean OR (CASE WHEN r.group_id IS NULL THEN 'StaticGroup' ELSE 'DynamicGroup' END)=ANY($2::text[]) OR ('imported-'||(CASE WHEN r.group_id IS NULL THEN 'staticgroup' ELSE 'dynamicgroup' END)||'-'||g.id::text)=ANY($3::text[]) OR g.id IN (SELECT k.resource_id FROM fleet_config_resource_keys k WHERE k.resource_class='group' AND k.resource_key=ANY($3::text[]))) ORDER BY g.id LIMIT $4`, scope.Mode == "complete", append([]string{}, scope.Kinds...), groupKeys, int64(fleetBounds.SnapshotRowsTotal)+1) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if err != nil {
		return nil, failure("unavailable")
	}
	groups, mixed := []groupMetadata{}, []groupMetadata{}
	groupByID := map[string]groupMetadata{}
	counts := map[string]int{}
	totalRows := 0
	members := uint64(0)
	rawBytes := uint64(0)
	for rows.Next() {
		var g groupMetadata
		if rows.Scan(&g.id, &g.kind, &g.revision, &g.nameBytes, &g.descriptionBytes, &g.ruleBytes, &g.members, &g.agentless) != nil {
			rows.Close()
			return nil, failure("unavailable")
		}
		g.key = keys.key("group", g.kind, g.id)
		groupByID[g.id] = g
		if !selected(scope, g.kind, g.key) {
			continue
		}
		counts[g.kind]++
		totalRows++
		if uint64(counts[g.kind]) > fleetBounds.SnapshotRowsPerKind || uint64(totalRows) > fleetBounds.SnapshotRowsTotal || g.revision <= 0 || g.nameBytes < 1 || uint64(g.nameBytes) > displayBounds.DeviceGroupNameUTF8Bytes || uint64(g.descriptionBytes) > displayBounds.DeviceGroupDescriptionUTF8Bytes || uint64(g.ruleBytes) > fleetBounds.ResourceBytes || g.members < 0 || g.agentless < 0 { // #nosec G115 -- counts are non-negative and signed sizes are checked before use.
			rows.Close()
			return nil, failure("unavailable")
		}
		if g.kind == "StaticGroup" {
			// The members form names agents only, and serial numbers name
			// either kind of device. A document in the members form would take
			// the agentless devices out of the group without saying so.
			held := g.members
			if desired, bySerial := serials[g.key]; len(desired.OmittedMembers) > 0 {
				held += g.agentless
				mixed = append(mixed, g)
			} else if g.agentless > 0 && !deletes[g.key] && !bySerial {
				if declared[g.key] {
					rows.Close()
					return nil, failure("unrepresentable-resource")
				}
				held += g.agentless
				mixed = append(mixed, g)
			}
			if held > int64(limits.MaximumTargets) {
				rows.Close()
				return nil, failure("unavailable")
			}
			var ok bool
			members, ok = addWithin(members, uint64(g.members)+uint64(g.agentless), fleetBounds.StaticMembershipsTotal())
			if !ok {
				rows.Close()
				return nil, RepresentationRefusal{cause: "The static groups in this scope hold more than " + strconv.FormatUint(fleetBounds.StaticMembershipsTotal(), 10) + " members together, the most that one bundle has room for. Export them in parts: name some of the groups in the keys of the scope."}
			}
		}
		for _, size := range []int64{g.nameBytes, g.descriptionBytes, g.ruleBytes} {
			var ok bool
			rawBytes, ok = addWithin(rawBytes, uint64(size), fleetBounds.BundleBytes) // #nosec G115 -- octet_length sizes are non-negative.
			if !ok {
				rows.Close()
				return nil, failure("unavailable")
			}
		}
		groups = append(groups, g)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, failure("unavailable")
	}
	if uint64(len(groupByID)) > fleetBounds.SnapshotRowsTotal {
		return nil, failure("unavailable")
	}
	for id := range adopting {
		if keys.assignment(id) {
			continue
		}
		if _, ok := groupByID[id]; !ok {
			return nil, failure("not-found")
		}
	}
	rows, err = q.Query(ctx, `SELECT id::text,configuration_revision,octet_length(name),octet_length(source) FROM brewfiles WHERE ($1::boolean OR 'Brewfile'=ANY($2::text[]) OR ('imported-brewfile-'||id::text)=ANY($3::text[]) OR id IN (SELECT k.resource_id FROM fleet_config_resource_keys k WHERE k.resource_class='brewfile' AND k.resource_key=ANY($3::text[]))) ORDER BY id LIMIT $4`, scope.Mode == "complete", append([]string{}, scope.Kinds...), append([]string{}, scope.Keys...), int64(fleetBounds.SnapshotRowsTotal)+1) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if err != nil {
		return nil, failure("unavailable")
	}
	brews := []brewMetadata{}
	catalogueRows := len(groupByID)
	for rows.Next() {
		var b brewMetadata
		if rows.Scan(&b.id, &b.revision, &b.nameBytes, &b.sourceBytes) != nil {
			rows.Close()
			return nil, failure("unavailable")
		}
		catalogueRows++
		if uint64(catalogueRows) > fleetBounds.SnapshotRowsTotal {
			rows.Close()
			return nil, failure("unavailable")
		}
		b.key = keys.key("brewfile", "Brewfile", b.id)
		if !selected(scope, "Brewfile", b.key) {
			continue
		}
		counts["Brewfile"]++
		totalRows++
		if uint64(counts["Brewfile"]) > fleetBounds.SnapshotRowsPerKind || uint64(totalRows) > fleetBounds.SnapshotRowsTotal || b.revision <= 0 || b.nameBytes < 1 || uint64(b.nameBytes) > displayBounds.DeviceGroupNameUTF8Bytes || b.sourceBytes < 1 || uint64(b.sourceBytes) > fleetBounds.ResourceBytes { // #nosec G115 -- counts are non-negative and signed sizes are checked before use.
			rows.Close()
			return nil, failure("unavailable")
		}
		for _, size := range []int64{b.nameBytes, b.sourceBytes} {
			var ok bool
			rawBytes, ok = addWithin(rawBytes, uint64(size), fleetBounds.BundleBytes) // #nosec G115 -- octet_length sizes are non-negative.
			if !ok {
				rows.Close()
				return nil, failure("unavailable")
			}
		}
		brews = append(brews, b)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, failure("unavailable")
	}
	if loader.Documents == nil && uint64(totalRows) > fleetBounds.ResourceFiles {
		return nil, failure("unavailable")
	}
	// No payload query has run above. Every following rule/source read is
	// constrained by metadata attested in this Repeatable Read transaction.
	if err := nameBySerial(ctx, q, mixed, serials, loader.reportOmissions); err != nil {
		return nil, err
	}
	selectedKeys := map[string]bool{}
	endpointKeys := map[string]bool{}
	serialGroups := map[string]uuid.UUID{}
	for _, g := range groups {
		if _, bySerial := serials[g.key]; bySerial && g.kind == staticGroup {
			id, err := canonicalid.Read(g.id)
			if err != nil {
				return nil, failure("unavailable")
			}
			serialGroups[g.key] = id
		}
	}
	if err := loadSerialRosters(ctx, q, snapshot, serials, serialGroups); err != nil {
		return nil, err
	}
	if err := requireEveryMember(ctx, q, mixed, serials, snapshot.rosters); err != nil {
		return nil, err
	}
	payloads, err := groupPayloads(ctx, q, groups, serialGroups)
	if err != nil {
		return nil, err
	}
	for i, g := range groups {
		name, desc := payloads[i].Name, payloads[i].Description
		var spec any
		if desired, bySerial := serials[g.key]; bySerial && g.kind == staticGroup {
			var e error
			if len(desired.OmittedMembers) > 0 {
				desired.Name, desired.Description = name, desc
				spec = desired
			} else if spec, e = loadSerialGroup(ctx, q, snapshot.rosters[g.key], serialGroups[g.key], name, desc, desired); e != nil {
				return nil, e
			}
		} else if g.kind == "StaticGroup" {
			ids := payloads[i].Members
			if int64(len(ids)) != g.members {
				return nil, failure("unavailable")
			}
			if g.agentless > 0 {
				// Keep the existing before-side endpoint dependency checks. Do
				// not emit these IDs as if they were the complete roster.
				for _, id := range ids {
					endpointKeys[id] = true
				}
				remaining := uint64(limits.MaximumTargets) - uint64(g.members) // #nosec G115 -- positive limits and validated member counts.
				live, err := observeStaticGroupDeletion(ctx, q, g, ids, name, desc, remaining)
				if err != nil {
					return nil, err
				}
				snapshot.Resources = append(snapshot.Resources, live)
				selectedKeys[g.key] = true
				continue
			}
			spec = staticSpec{Name: name, Description: desc, Members: ids}
		} else {
			raw := payloads[i].Rule
			if raw == nil {
				return nil, failure("unavailable")
			}
			value, e := parseJSON(raw)
			if e != nil || strictRule(value) != nil {
				return nil, failure("unrepresentable-resource")
			}
			var rule groupdomain.Rule
			if decodeValue(value, &rule) != nil {
				return nil, failure("unrepresentable-resource")
			}
			spec = dynamicSpec{Name: name, Description: desc, Rule: rule}
		}
		live, e := canonicalLive(g.kind, g.key, uint64(g.revision), name, spec, limits) // #nosec G115 -- revision is checked positive above.
		if e != nil {
			return nil, e
		}
		live.ID = g.id
		live.adopting = adopting[g.id]
		snapshot.Resources = append(snapshot.Resources, live)
		selectedKeys[g.key] = true
	}
	sources, err := brewPayloads(ctx, q, brews)
	if err != nil {
		return nil, err
	}
	for i, b := range brews {
		payload := sources[i]
		name, source, authoritative := payload.Name, payload.Source, payload.Authoritative
		targetGroup, revision, priority, targetDevice := payload.TargetGroup, payload.Revision, payload.Priority, payload.TargetDevice
		if targetDevice != nil {
			return nil, failure("unrepresentable-resource")
		}
		document, e := brewfile.ParseStructuredSource(string(source), authoritative)
		if e != nil {
			return nil, failure("unrepresentable-resource")
		}
		spec := brewSpec{Name: name, Entries: make([]brewEntry, 0, len(document.Entries)), Authoritative: authoritative}
		for _, entry := range document.Entries {
			spec.Entries = append(spec.Entries, brewEntry{Kind: string(entry.Kind), Value: entry.Value})
		}
		if targetGroup != nil {
			g, ok := groupByID[*targetGroup]
			if !ok || !selected(scope, g.kind, g.key) || revision == nil || *revision <= 0 || priority == nil {
				return nil, failure("unrepresentable-resource")
			}
			spec.Target = &targetSpec{Kind: g.kind, Key: g.key, Revision: uint64(*revision), Priority: *priority}
		}
		live, e := canonicalLive("Brewfile", b.key, uint64(b.revision), name, spec, limits) // #nosec G115 -- revision is checked positive above.
		if e != nil {
			return nil, e
		}
		live.ID = b.id
		snapshot.Resources = append(snapshot.Resources, live)
		selectedKeys[b.key] = true
	}
	mdm := mdmExportReader{q: q, snapshot: snapshot, keys: keys, limits: limits, remaining: fleetBounds.BundleBytes - rawBytes}
	beforeMDM := len(snapshot.Resources)
	if err := loader.loadAssignments(ctx, q, snapshot, keys, adopting, limits); err != nil {
		return nil, err
	}
	if err := loader.loadSoftware(ctx, q, snapshot, keys, adopting, limits); err != nil {
		return nil, err
	}
	if err := loader.loadAppRemovals(ctx, q, snapshot); err != nil {
		return nil, err
	}
	if err := loader.loadRuleNotes(ctx, q, snapshot); err != nil {
		return nil, err
	}
	if err := loader.loadADEDefinitions(ctx, q, snapshot, keys, limits); err != nil {
		return nil, err
	}
	if err := loader.loadSettings(ctx, q, snapshot, keys, limits); err != nil {
		return nil, err
	}
	if err := loader.loadPlatformDefaults(ctx, q, snapshot, keys); err != nil {
		return nil, err
	}
	if err := mdm.load(ctx); err != nil {
		return nil, err
	}
	if loader.Documents == nil && uint64(len(snapshot.Resources)) > fleetBounds.ResourceFiles {
		return nil, failure("unavailable")
	}
	for _, resource := range snapshot.Resources[beforeMDM:] {
		selectedKeys[resource.Key] = true
	}
	for _, document := range loader.Documents {
		selectedKeys[document.Resource.Key] = true
	}
	for _, key := range scope.Keys {
		if !selectedKeys[key] {
			return nil, failure("not-found")
		}
	}
	// Before and desired resources are both validated; dependency reads include
	// old pinned targets when an update moves away or both resources are deleted.
	resources := make([]Resource, 0, len(snapshot.Resources)+len(loader.Documents))
	for _, live := range snapshot.Resources {
		if live.deleteObservation != nil {
			continue
		}
		r, e := resourceFromBytes(live.Canonical)
		if e != nil {
			return nil, failure("unavailable")
		}
		resources = append(resources, r)
	}
	for _, document := range loader.Documents {
		resources = append(resources, document.Resource)
	}
	targetKeys := map[string]targetSpec{}
	for _, r := range resources {
		if r.DesiredState != "present" {
			continue
		}
		switch r.Kind {
		case "StaticGroup":
			var s staticSpec
			if decodeSpec(r, &s) != nil {
				return nil, failure("unavailable")
			}
			for _, id := range s.Members {
				endpointKeys[id] = true
			}
		case "Brewfile":
			var s brewSpec
			if decodeSpec(r, &s) != nil {
				return nil, failure("unavailable")
			}
			if s.Target != nil {
				targetKeys[s.Target.Key+"@"+strconv.FormatUint(s.Target.Revision, 10)] = *s.Target
			}
		}
	}
	if uint64(len(endpointKeys)) > fleetBounds.StaticMembershipsTotal() {
		return nil, failure("unavailable")
	}
	if err := observeEndpoints(ctx, q, snapshot, endpointKeys); err != nil {
		return nil, err
	}
	groupByKey := map[string]groupMetadata{}
	for _, g := range groupByID {
		groupByKey[g.key] = g
	}
	if err := observeRevisions(ctx, q, snapshot, targetKeys, groupByKey); err != nil {
		return nil, err
	}
	if err := loadOwnership(ctx, q, snapshot); err != nil {
		return nil, err
	}
	return snapshot, nil
}

// observeEndpoints records every endpoint that a resource names, in one query
// for the whole fleet. Each one must exist and be active.
func observeEndpoints(ctx context.Context, q Queryer, snapshot *Snapshot, endpointKeys map[string]bool) error {
	if len(endpointKeys) == 0 {
		return nil
	}
	rows, err := q.Query(ctx, `SELECT id::text,authority_version FROM managed_endpoints WHERE id=ANY($1::uuid[]) AND status='active' AND authority_version>0 ORDER BY id`, slices.Collect(maps.Keys(endpointKeys)))
	if err != nil {
		return failure("unrepresentable-resource")
	}
	defer rows.Close()
	found := 0
	for rows.Next() {
		var id string
		var version uint64
		if rows.Scan(&id, &version) != nil {
			return failure("unrepresentable-resource")
		}
		found++
		snapshot.Dependencies = append(snapshot.Dependencies, Observation{Class: "dependency", Kind: "Endpoint", Key: id, Exists: true, ObservedRevision: &version, CanonicalObservation: []byte(`{"state":"active"}`)})
	}
	if rows.Err() != nil || found != len(endpointKeys) {
		return failure("unrepresentable-resource")
	}
	return nil
}

// observeStaticGroupDeletion fingerprints the current revision and its actual
// two-source membership. Do not trust a stored digest alone to attest the rows.
func observeStaticGroupDeletion(ctx context.Context, q Queryer, g groupMetadata, ids []string, name, description string, remaining uint64) (LiveResource, error) {
	if display(name, description) != nil {
		return LiveResource{}, failure("unrepresentable-resource")
	}
	var published []byte
	if q.QueryRow(ctx, `SELECT membership_digest FROM device_group_revisions WHERE group_id=$1 AND revision=$2`, g.id, g.revision).Scan(&published) != nil || len(published) != 32 {
		return LiveResource{}, failure("unavailable")
	}
	rows, err := q.Query(ctx, `SELECT enrolment_id FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=$2 ORDER BY enrolment_id LIMIT $3`, g.id, g.revision, int64(remaining)+1) // #nosec G115 -- fleet bounds cap remaining below MaxInt64.
	if err != nil {
		return LiveResource{}, failure("unavailable")
	}
	enrolments, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil || len(enrolments) == 0 || uint64(len(enrolments)) > remaining {
		return LiveResource{}, failure("unavailable")
	}
	endpoints := make([]uuid.UUID, 0, len(ids))
	for _, id := range ids {
		endpoint, err := canonicalid.Read(id)
		if err != nil {
			return LiveResource{}, failure("unavailable")
		}
		endpoints = append(endpoints, endpoint)
	}
	observation, err := CanonicalJSON(struct {
		GroupID          string `json:"groupId"`
		Name             string `json:"name"`
		Description      string `json:"description"`
		PublishedDigest  string `json:"publishedDigest"`
		MembershipDigest string `json:"membershipDigest"`
	}{g.id, name, description, hex.EncodeToString(published), hex.EncodeToString(groupdomain.MembershipDigest(endpoints, enrolments))})
	if err != nil {
		return LiveResource{}, failure("unavailable")
	}
	return LiveResource{ID: g.id, Kind: g.kind, Key: g.key, Revision: uint64(g.revision), deleteObservation: observation}, nil // #nosec G115 -- the revision is validated above.
}

func canonicalLive(kind, key string, revision uint64, name string, spec any, limits Limits) (LiveResource, error) {
	raw, err := CanonicalJSON(spec)
	if err != nil {
		return LiveResource{}, failure("unrepresentable-resource")
	}
	_, canonical, err := CanonicalizeResource(Resource{APIVersion: APIVersion, Kind: kind, Key: key, DesiredState: "present", Spec: json.RawMessage(raw)}, limits)
	if err != nil {
		return LiveResource{}, failure("unrepresentable-resource")
	}
	if uint64(len(canonical)) > fleetBounds.ResourceBytes {
		return LiveResource{}, failure("unavailable")
	}
	path, err := DerivePath(kind, name, key)
	if err != nil {
		return LiveResource{}, failure("unrepresentable-resource")
	}
	return LiveResource{Path: path, Kind: kind, Key: key, Revision: revision, Canonical: canonical}, nil
}

type persistedKeys map[string]string

// assignment reports whether an adopted identity is an assignment, not a group.
func (keys persistedKeys) assignment(id string) bool {
	for _, class := range []string{profileAssignmentClass, codeownership.PackageAssignment, codeownership.AppStoreAssignment} {
		if _, ok := keys[class+"\x00"+id]; ok {
			return true
		}
	}
	return false
}

func (keys persistedKeys) key(class, kind, id string) string {
	if key, ok := keys[class+"\x00"+id]; ok {
		return key
	}
	return importedKey(kind, id)
}

// groupID returns the group bound to key, or nil when there is none.
func (keys persistedKeys) groupID(key string) uuid.UUID {
	for identity, bound := range keys {
		if id, ok := strings.CutPrefix(identity, "group\x00"); ok && bound == key {
			if parsed, err := canonicalid.Read(id); err == nil {
				return parsed
			}
		}
	}
	return uuid.Nil
}

// loadPersistedKeys reads the bounded apply-key mapping in the same snapshot.
// An over-bound mapping is a whole-request refusal, never a truncated read.
func loadPersistedKeys(ctx context.Context, q Queryer) (persistedKeys, error) {
	rows, err := q.Query(ctx, `SELECT resource_class,resource_id::text,resource_key FROM fleet_config_resource_keys ORDER BY resource_key LIMIT $1`, int64(fleetBounds.SnapshotRowsTotal)+1) // #nosec G115 -- limits authorities reject values at or above MaxInt64.
	if err != nil {
		return nil, failure("unavailable")
	}
	defer rows.Close()
	keys := persistedKeys{}
	for rows.Next() {
		var class, id, key string
		if rows.Scan(&class, &id, &key) != nil || !canonicalid.Valid(id) || !validKey(key) || (!codeownership.ValidClass(class) && class != adeDefinitionClass) {
			return nil, failure("unavailable")
		}
		keys[class+"\x00"+id] = key
		if uint64(len(keys)) > fleetBounds.SnapshotRowsTotal {
			return nil, failure("unavailable")
		}
	}
	if rows.Err() != nil {
		return nil, failure("unavailable")
	}
	return keys, nil
}
