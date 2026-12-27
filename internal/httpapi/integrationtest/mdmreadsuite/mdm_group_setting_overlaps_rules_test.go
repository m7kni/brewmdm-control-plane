package mdmreadsuite

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
)

// overlapRules is the group overlap route over a real database, with one group
// of two agent-matched members.
type overlapRules struct {
	*updateGuardRoutes
	ctx                  context.Context
	service              *layerread.Service
	memberA, memberB     uuid.UUID
	endpointA, endpointB string
	group                string
}

func newOverlapRules(t *testing.T) *overlapRules {
	t.Helper()
	o := &overlapRules{updateGuardRoutes: newUpdateGuardRoutes(t), ctx: t.Context()}
	o.memberA, o.memberB = o.enrolment("a"), o.enrolment("b")
	owner := o.identity.session.UserID
	o.endpointA, o.endpointB = groupOverlapMember(t, o.harness, owner, o.memberA), groupOverlapMember(t, o.harness, owner, o.memberB)
	o.group = groupOverlapGroup(t, o.harness, o.identity.session, "Rule members", o.endpointA, o.endpointB)
	service, err := layerread.NewService(o.harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	o.service = service
	if err := httpapi.MountMDMConfigurationRoutes(o.router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(o.harness.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *overlapRules) exec(sql string, args ...any) {
	o.t.Helper()
	if _, err := o.harness.MigrationPool().Exec(o.ctx, sql, args...); err != nil {
		o.t.Fatalf("%s: %v", sql, err)
	}
}

func (o *overlapRules) read(kind string, source uuid.UUID, groups ...string) groupOverlapView {
	o.t.Helper()
	view, _ := readGroupOverlaps(o.t, o.router, o.identity, url.Values{"kind": {kind}, "sourceId": {source.String()}, "groupId": groups}, http.StatusOK)
	return view
}

func (o *overlapRules) standing(assignment uuid.UUID) groupOverlapView {
	o.t.Helper()
	view, _ := readGroupOverlaps(o.t, o.router, o.identity, url.Values{"layerAssignmentId": {assignment.String()}}, http.StatusOK)
	return view
}

// declaration stores a passcode settings declaration assigned to nobody here.
func (o *overlapRules) declaration(identifier, payload string) uuid.UUID {
	o.t.Helper()
	return uuid.MustParse(o.mustSave("", deviceLockSettingsType, identifier, payload, o.identity.enrolment))
}

// layerAssignment stores a standing group assignment of one profile, or of
// absent keys only.
func (o *overlapRules) layerAssignment(group string, profile *uuid.UUID, absent ...string) uuid.UUID {
	o.t.Helper()
	id := uuid.New()
	tx, err := o.harness.MigrationPool().Begin(o.ctx)
	if err != nil {
		o.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(o.ctx) }()
	if absent == nil {
		absent = []string{}
	}
	session := o.identity.session
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,group_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','group',$2,'Standing',1,$3,clock_timestamp())`, []any{id, group, session.UserID}},
		{`INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,absent_keys,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$6,$6,clock_timestamp())`, []any{id, profile, absent, session.UserID, session.ID, sha256Slice(id.String())}},
	} {
		if _, err := tx.Exec(o.ctx, statement.sql, statement.args...); err != nil {
			o.t.Fatal(err)
		}
	}
	if err := tx.Commit(o.ctx); err != nil {
		o.t.Fatal(err)
	}
	return id
}

// dynamic makes a group a dynamic one; agentless adds an enrolment to its
// current revision as an agentless member.
func (o *overlapRules) dynamic(group string) {
	o.t.Helper()
	o.exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{}',$2,clock_timestamp(),clock_timestamp())`, group, o.identity.session.UserID)
}

func (o *overlapRules) agentless(group string, enrolments ...uuid.UUID) {
	o.t.Helper()
	for _, enrolment := range enrolments {
		o.exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT id,current_revision,$2 FROM device_groups WHERE id=$1`, group, enrolment)
	}
}

// Reading a group's members needs device-groups.read beside fleet.read, and a
// standing group assignment is an operations.read object. A caller without
// every authority is refused the same way whether or not what it names exists.
func TestGroupOverlapReadNeedsEveryAuthority(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	source := o.declaration("com.example.authority.declaration", `{"MinimumLength":8}`)
	profile := storeProfile(t, h, nil, "com.example.authority.profile", "Authority profile", passcodeProfileRaw("com.example.authority.profile", `<key>minLength</key><integer>9</integer>`))
	assignment := o.layerAssignment(o.group, &profile)
	named := func(source, group string) url.Values {
		return url.Values{"kind": {"declaration"}, "sourceId": {source}, "groupId": {group}}
	}
	cases := []url.Values{
		named(source.String(), o.group),
		named(source.String(), uuid.NewString()),
		named(uuid.NewString(), o.group),
		{"layerAssignmentId": {assignment.String()}},
		{"layerAssignmentId": {uuid.NewString()}},
	}
	statuses := []int{http.StatusOK, http.StatusNotFound, http.StatusNotFound, http.StatusOK, http.StatusNotFound}
	for index, role := range []struct {
		name         string
		capabilities []authz.Capability
		named        bool
		standing     bool
	}{
		{"fleet only", []authz.Capability{authz.FleetRead}, false, false},
		{"groups only", []authz.Capability{authz.DeviceGroupsRead}, false, false},
		{"fleet and operations", []authz.Capability{authz.FleetRead, authz.OperationsRead}, false, false},
		{"groups and operations", []authz.Capability{authz.DeviceGroupsRead, authz.OperationsRead}, false, false},
		{"fleet and groups", []authz.Capability{authz.FleetRead, authz.DeviceGroupsRead}, true, false},
		{"all three", []authz.Capability{authz.FleetRead, authz.DeviceGroupsRead, authz.OperationsRead}, true, true},
	} {
		reader := seedMountedSyncIdentity(o.ctx, t, h, index+1, struct {
			name       string
			role       string
			stale      bool
			disabled   bool
			unproved   bool
			wrongScope bool
			want       int
		}{name: role.name, role: "auditor"})
		roleID := uuid.New()
		tx, err := h.MigrationPool().Begin(o.ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(o.ctx, `INSERT INTO custom_roles(id,name,revision,created_by_user_id,created_at,updated_by_user_id,updated_at) VALUES($1,$2,1,$3,now(),$3,now())`, roleID, "Overlap "+role.name, o.identity.session.UserID); err != nil {
			t.Fatal(err)
		}
		for _, capability := range role.capabilities {
			if _, err := tx.Exec(o.ctx, `INSERT INTO custom_role_capabilities(role_id,capability) VALUES($1,$2)`, roleID, capability); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := tx.Exec(o.ctx, `UPDATE access_assignments SET role='custom',custom_role_id=$2 WHERE user_id=$1`, reader.session.UserID, roleID); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(o.ctx); err != nil {
			t.Fatal(err)
		}
		refusal := ""
		requestID := regexp.MustCompile(`"requestId":"[^"]*"`)
		for i, query := range cases {
			want := statuses[i]
			if standing := query.Get("layerAssignmentId") != ""; standing && !role.standing || !standing && !role.named {
				want = http.StatusForbidden
			}
			_, body := readGroupOverlaps(t, o.router, reader, query, want)
			if want != http.StatusForbidden {
				continue
			}
			body = requestID.ReplaceAllString(body, "")
			if refusal == "" {
				refusal = body
			}
			if body != refusal || strings.Contains(body, o.group) || strings.Contains(body, o.memberA.String()) {
				t.Fatalf("%s: refusal %d differs or discloses: %s", role.name, i, body)
			}
		}
	}
}

// A dynamic group's agentless members are compared for a cohort publish, as the
// cohort evaluation judges them. What the assignment does not reach is counted,
// never hidden: a static group's agentless member, and a device with no enabled
// enrolment of a channel the assignment targets. The layer composer applies a
// standing assignment to the agentless members of any group.
func TestGroupOverlapCountsAgentlessAndIneligibleMembers(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	session := o.identity.session
	source := o.declaration("com.example.agentless.declaration", `{"MinimumLength":8}`)
	profile := storeProfile(t, h, nil, "com.example.agentless.profile", "Agentless profile", passcodeProfileRaw("com.example.agentless.profile", `<key>minLength</key><integer>9</integer>`))
	static, dynamic := groupOverlapGroup(t, h, session, "Static agentless"), groupOverlapGroup(t, h, session, "Dynamic agentless")
	o.dynamic(dynamic)
	agentless := o.enrolment("agentless")
	o.mustSave("", deviceLockSettingsType, "com.example.agentless.other", `{"MinimumLength":6}`, agentless)
	o.agentless(static, agentless)
	o.agentless(dynamic, agentless)

	view := o.read("declaration", source, dynamic)
	if view.Members != 1 || view.Checked != 1 || view.Agentless != 0 || view.Unmatched != 0 || len(view.Affected) != 1 || view.Affected[0].EnrolmentID != agentless.String() {
		t.Fatalf("dynamic agentless member: %+v", view)
	}
	if view = o.read("declaration", source, static); view.Members != 0 || view.Checked != 0 || view.Agentless != 1 || len(view.Affected) != 0 {
		t.Fatalf("static agentless member: %+v", view)
	}
	// One device in both kinds of group is one device, and it is reached.
	if view = o.read("declaration", source, static, dynamic); view.Members != 1 || view.Agentless != 0 {
		t.Fatalf("agentless member of both: %+v", view)
	}
	// An excluded group leaves its agentless members out.
	view, _ = readGroupOverlaps(t, o.router, o.identity, url.Values{"kind": {"declaration"}, "sourceId": {source.String()}, "groupId": {dynamic}, "excludeGroupId": {static}}, http.StatusOK)
	if view.Members != 0 || view.Agentless != 0 || view.Unmatched != 0 {
		t.Fatalf("excluded agentless member: %+v", view)
	}
	for _, group := range []string{static, dynamic} {
		if view = o.standing(o.layerAssignment(group, &profile)); view.Members != 1 || view.Checked != 1 || view.Agentless != 0 || len(view.Affected) != 1 {
			t.Fatalf("standing assignment agentless member: %+v", view)
		}
	}

	// One agent-matched device whose channel also has a user enrolment is one
	// device; the user channel is not a target.
	o.exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) SELECT 'overlap-user',device_channel_id FROM mdm_enrolments WHERE id=$1`, o.memberA)
	o.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally) SELECT gen_random_uuid(),device_channel_id||':overlap-user',device_channel_id,'overlap-user','user','topic','magic','aa',true,1 FROM mdm_enrolments WHERE id=$1`, o.memberA)
	if view = o.read("declaration", source, o.group); view.Members != 2 || view.Checked != 2 || view.Unmatched != 0 {
		t.Fatalf("user channel counted as a device: %+v", view)
	}
	standing := o.layerAssignment(o.group, &profile)
	if view = o.standing(standing); view.Members != 2 {
		t.Fatalf("user channel counted as a device of a standing assignment: %+v", view)
	}
	// A disabled, checked out or non-macOS enrolment is not a device the
	// assignment reaches: its device is counted as not matched.
	o.exec(`UPDATE mdm_enrolments SET checked_out=true WHERE id=$1`, o.memberB)
	if view = o.read("declaration", source, o.group); view.Members != 1 || view.Unmatched != 1 {
		t.Fatalf("checked out member: %+v", view)
	}
	o.exec(`UPDATE mdm_enrolments SET checked_out=false,enabled=false,token_update_tally=0,topic=NULL,push_magic=NULL,token_hex=NULL WHERE id=$1`, o.memberB)
	if view = o.read("declaration", source, o.group); view.Members != 1 || view.Unmatched != 1 {
		t.Fatalf("disabled member: %+v", view)
	}
	if view = o.standing(standing); view.Members != 1 || view.Unmatched != 1 {
		t.Fatalf("disabled member of a standing assignment: %+v", view)
	}
	o.exec(`UPDATE mdm_devices SET platform='ios',model_family='iPhone',operating_system='iOS' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, agentless)
	if view = o.read("declaration", source, dynamic); view.Members != 0 || view.Unmatched != 1 {
		t.Fatalf("iOS agentless member: %+v", view)
	}
	// A match below the confidence the composer accepts is not a match.
	o.exec(`UPDATE mdm_agent_device_correlations SET status='conflict',confidence='none',agent_device_id=NULL WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, o.memberA)
	if view = o.read("declaration", source, o.group); view.Members != 0 || view.Unmatched != 2 {
		t.Fatalf("unmatched members: %+v", view)
	}
}

// The candidate is exactly the source the cohort names, and a comparison that
// covers none or only some of it says so.
func TestGroupOverlapComparesTheNamedSourceAndSaysWhatItCannot(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	storeProfile(t, h, &o.memberA, "com.example.member.direct", "Member profile", passcodeProfileRaw("com.example.member.direct", `<key>minLength</key><integer>12</integer>`))
	body := func(keys string) []byte { return passcodeProfileRaw("com.example.source", keys) }
	older := storeProfile(t, h, nil, "com.example.source", "Older", body(`<key>minLength</key><integer>9</integer>`))
	newer := storeProfile(t, h, nil, "com.example.source", "Newer", body(`<key>maxInactivity</key><integer>9</integer>`))
	if view := o.read("profile", older, o.group); len(view.Affected) != 1 || *view.Payload.Name != "Older" || view.Comparison != "full" {
		t.Fatalf("older source: %+v", view)
	}
	if view := o.read("profile", newer, o.group); len(view.Affected) != 0 || *view.Payload.Name != "Newer" {
		t.Fatalf("newer source: %+v", view)
	}
	// A compiled layer unit is not a source anyone authored.
	o.exec(`UPDATE mdm_profiles SET source='layer_compiled' WHERE id=$1`, newer)
	for _, query := range []url.Values{
		{"kind": {"profile"}, "sourceId": {newer.String()}, "groupId": {o.group}},
		{"kind": {"declaration"}, "sourceId": {older.String()}, "groupId": {o.group}},
		{"kind": {"profile"}, "sourceId": {older.String()}, "groupId": {o.group}, "excludeGroupId": {uuid.NewString()}},
	} {
		readGroupOverlaps(t, o.router, o.identity, query, http.StatusNotFound)
	}
	// A member that already has the payload does not overlap with itself.
	own := uuid.MustParse(o.mustSave("", deviceLockSettingsType, "com.example.own.declaration", `{"MaximumFailedAttempts":8}`, o.memberB))
	if view := o.read("declaration", own, o.group); len(view.Affected) != 0 || view.Checked != 2 {
		t.Fatalf("payload overlaps with itself: %+v", view)
	}
	// What cannot be compared is said, and then nobody is checked.
	custom := overlapProfile("com.example.custom", `<dict>
<key>PayloadType</key><string>com.example.app</string>
<key>PayloadIdentifier</key><string>com.example.custom.app</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000008</string>
<key>PayloadVersion</key><integer>1</integer>
<key>HomePage</key><string>private-page</string>
</dict>`)
	for name, source := range map[string]uuid.UUID{
		"custom domain": storeProfile(t, h, nil, "com.example.custom", "Custom", custom),
		"unreadable":    storeProfile(t, h, nil, "com.example.unreadable", "Unreadable", []byte("private-profile")),
	} {
		if view := o.read("profile", source, o.group); view.Comparison != "none" || view.Checked != 0 || view.Members != 2 || view.Truncated {
			t.Fatalf("%s: %+v", name, view)
		}
	}
	for name, source := range map[string]uuid.UUID{
		"empty settings":      o.declaration("com.example.empty", `{}`),
		"instance or account": uuid.MustParse(o.mustSave("", "com.apple.configuration.services.configuration-files", "com.example.files", `{"ServiceType":"com.apple.sshd","DataAssetReference":"com.example.asset"}`, o.identity.enrolment)),
	} {
		if view := o.read("declaration", source, o.group); view.Comparison != "none" || view.Checked != 0 {
			t.Fatalf("%s: %+v", name, view)
		}
	}
	mixed := storeProfile(t, h, nil, "com.example.mixed", "Mixed", passcodeProfileRaw("com.example.mixed", `<key>minLength</key><integer>9</integer><key>private-key</key><integer>1</integer>`))
	if view := o.read("profile", mixed, o.group); view.Comparison != "partial" || len(view.Affected) != 1 {
		t.Fatalf("partly comparable: %+v", view)
	}
	// A member with a payload that cannot be read is counted.
	storeProfile(t, h, &o.memberB, "com.example.member.unreadable", "Unreadable", []byte("private-profile"))
	if view := o.read("profile", older, o.group); view.Uncomparable != 1 || view.Checked != 2 {
		t.Fatalf("unreadable member payload: %+v", view)
	}

	// A standing assignment that only withholds keys sets nothing to compare;
	// once retracted it is gone.
	assignment := o.layerAssignment(o.group, nil, "pppc/example")
	if view := o.standing(assignment); view.Comparison != "none" || view.Members != 2 || *view.Payload.Name != "Standing" {
		t.Fatalf("absent keys only: %+v", view)
	}
	o.exec(`UPDATE mdm_layer_assignment_revisions SET state='retracted',absent_keys='{}' WHERE assignment_id=$1`, assignment)
	readGroupOverlaps(t, o.router, o.identity, url.Values{"layerAssignmentId": {assignment.String()}}, http.StatusNotFound)
}

// A member whose managed preferences profile may force what the payload sets is
// not reported clean: its keys cannot be named, so it is counted uncomparable.
func TestGroupOverlapCountsAMemberWithManagedPreferencesUncomparable(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	candidate := storeProfile(t, h, nil, "com.example.screensaver", "Screen saver", overlapProfile("com.example.screensaver", `<dict>
<key>PayloadType</key><string>com.apple.screensaver</string>
<key>PayloadIdentifier</key><string>com.example.screensaver.policy</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-00000000000A</string>
<key>PayloadVersion</key><integer>1</integer>
<key>idleTime</key><integer>300</integer>
</dict>`))
	if view := o.read("profile", candidate, o.group); view.Comparison != "full" || view.Checked != 2 || view.Uncomparable != 0 || len(view.Affected) != 0 {
		t.Fatalf("before: %+v", view)
	}
	storeProfile(t, h, &o.memberA, "com.example.member.managed", "Managed preferences", overlapProfile("com.example.member.managed", `<dict>
<key>PayloadType</key><string>com.apple.ManagedClient.preferences</string>
<key>PayloadIdentifier</key><string>com.example.member.managed.prefs</string>
<key>PayloadUUID</key><string>5A7B8C9D-0000-4000-8000-000000000009</string>
<key>PayloadVersion</key><integer>1</integer>
<key>PayloadContent</key><dict><key>com.apple.screensaver</key><dict><key>Forced</key><array><dict><key>mcx_preference_settings</key><dict><key>idleTime</key><integer>600</integer></dict></dict></array></dict></dict>
</dict>`))
	if view := o.read("profile", candidate, o.group); view.Comparison != "full" || view.Checked != 2 || view.Uncomparable != 1 {
		t.Fatalf("member with managed preferences: %+v", view)
	}
}

// The query is closed: a repeated, empty, undecodable, NUL or unknown value, or
// more groups than the limits file allows, is one 400.
func TestGroupOverlapQueryIsClosed(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	source := o.declaration("com.example.query", `{"MinimumLength":8}`).String()
	base := "kind=declaration&sourceId=" + source + "&groupId=" + o.group
	get := func(raw string) int {
		t.Helper()
		request := mountedSyncRequest(o.identity)
		request.Method, request.URL.Path, request.URL.RawQuery = http.MethodGet, "/api/v1/mdm/group-setting-overlaps", raw
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		o.router.ServeHTTP(response, request)
		return response.Code
	}
	limits, err := layerread.GroupOverlapLimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	many := strings.Repeat("&excludeGroupId="+o.group, limits.Groups)
	if got := get(base + many); got != http.StatusOK {
		t.Fatalf("as many groups as the limit = %d", got)
	}
	for _, raw := range []string{
		"", base + "&kind=declaration", base + "&sourceId=" + source, base + "&other=1", base + "&groupId=", base + "&groupId=%00",
		base + "&groupId=%ff", base + "&groupId=%zz", base + "&excludeGroupId=" + o.group + "%00", base + ";x=1", base + "&identifier=x",
		base + many + "&excludeGroupId=" + o.group, strings.Replace(base, "kind=declaration", "kind=app", 1), strings.Replace(base, source, "%00", 1),
		strings.Replace(base, source, strings.ToUpper(source), 1), base + "&layerAssignmentId=" + uuid.NewString(),
		"layerAssignmentId=" + uuid.NewString() + "&excludeGroupId=" + o.group, "layerAssignmentId=%00", "layerAssignmentId=",
	} {
		if got := get(raw); got != http.StatusBadRequest {
			t.Errorf("query %q = %d, want 400", raw, got)
		}
	}
}

// One read parses each distinct body once and stops before it would parse more
// than its bounds allow, leaving the members it did not reach unchecked.
func TestGroupOverlapBoundsTheBodiesItReads(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	source := o.declaration("com.example.bounds", `{"MinimumLength":8}`)
	raw := passcodeProfileRaw("com.example.shared", `<key>minLength</key><integer>12</integer>`)
	shared := storeProfile(t, h, &o.memberA, "com.example.shared", "Shared", raw)
	assign := func(member, profile uuid.UUID, identifier string) {
		o.exec(`INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner) VALUES($1,$2,$3,$4,$4,true,'declarative','declarative','declarative_eligible',$5,1,'effective','direct')`, uuid.New(), member, identifier, profile, bytes.Repeat([]byte{3}, 32))
	}
	assign(o.memberB, shared, "com.example.shared")
	read := func(limits layerread.GroupOverlapLimits) layerread.GroupOverlaps {
		t.Helper()
		service, err := layerread.NewService(h.ApplicationPool(), 100)
		if err != nil {
			t.Fatal(err)
		}
		result, err := service.WithGroupOverlapLimits(limits).GroupOverlaps(o.ctx, o.identity.session, layerread.GroupOverlapQuery{Kind: "declaration", SourceID: source.String(), Include: []string{o.group}})
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	// Two members with one shared body are one body.
	if view := read(layerread.GroupOverlapLimits{Bodies: 1, BodyBytes: int64(len(raw))}); view.Checked != 2 || view.Truncated || len(view.Affected) != 2 {
		t.Fatalf("shared body: %+v", view)
	}
	if view := read(layerread.GroupOverlapLimits{BodyBytes: int64(len(raw)) - 1}); view.Checked != 0 || !view.Truncated || view.Members != 2 || len(view.Affected) != 0 {
		t.Fatalf("body bytes bound: %+v", view)
	}
	// A second body for the second member passes a bound of one.
	second := o.memberA
	if o.memberB.String() > o.memberA.String() {
		second = o.memberB
	}
	other := storeProfile(t, h, nil, "com.example.second", "Second", passcodeProfileRaw("com.example.second", `<key>minLength</key><integer>10</integer>`))
	assign(second, other, "com.example.second")
	if view := read(layerread.GroupOverlapLimits{Bodies: 1}); view.Checked != 1 || !view.Truncated || len(view.Affected) != 1 {
		t.Fatalf("bodies bound: %+v", view)
	}
	if view := read(layerread.GroupOverlapLimits{Bodies: 2}); view.Checked != 2 || view.Truncated {
		t.Fatalf("bodies within bound: %+v", view)
	}
	// The byte bound is on the sum of the distinct bodies: the shared one counts
	// once, and the second member's own body is what passes it.
	var otherBytes int64
	if err := h.ApplicationPool().QueryRow(o.ctx, `SELECT octet_length(raw_profile) FROM mdm_profiles WHERE id=$1`, other).Scan(&otherBytes); err != nil {
		t.Fatal(err)
	}
	sum := int64(len(raw)) + otherBytes
	if view := read(layerread.GroupOverlapLimits{BodyBytes: sum - 1}); view.Checked != 1 || !view.Truncated {
		t.Fatalf("sum of bodies over the bound: %+v", view)
	}
	if view := read(layerread.GroupOverlapLimits{BodyBytes: sum}); view.Checked != 2 || view.Truncated {
		t.Fatalf("sum of bodies at the bound: %+v", view)
	}
}

// A profile assignment that is no longer wanted does not count as something the
// member has, and a member with more payloads than the per-enrolment maximum is
// refused rather than read in part.
func TestGroupOverlapIgnoresWithdrawnProfilesAndRefusesPastTheMaximum(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	source := o.declaration("com.example.withdrawn", `{"MinimumLength":8}`)
	storeProfile(t, h, &o.memberA, "com.example.withdrawn.profile", "Withdrawn", passcodeProfileRaw("com.example.withdrawn.profile", `<key>minLength</key><integer>12</integer>`))
	if view := o.read("declaration", source, o.group); len(view.Affected) != 1 {
		t.Fatalf("wanted profile: %+v", view)
	}
	o.exec(`UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL WHERE enrolment_id=$1`, o.memberA)
	if view := o.read("declaration", source, o.group); len(view.Affected) != 0 || view.Checked != 2 || view.Uncomparable != 0 {
		t.Fatalf("withdrawn profile: %+v", view)
	}
	o.exec(`UPDATE mdm_profile_assignments SET desired_present=true,desired_profile_id=effective_profile_id WHERE enrolment_id=$1`, o.memberA)
	storeProfile(t, h, &o.memberA, "com.example.withdrawn.second", "Second", passcodeProfileRaw("com.example.withdrawn.second", `<key>maxInactivity</key><integer>3</integer>`))
	for maximum, wantErr := range map[uint64]bool{1: true, 2: false} {
		service, err := layerread.NewService(h.ApplicationPool(), maximum)
		if err != nil {
			t.Fatal(err)
		}
		_, err = service.GroupOverlaps(o.ctx, o.identity.session, layerread.GroupOverlapQuery{Kind: "declaration", SourceID: source.String(), Include: []string{o.group}})
		if wantErr != errors.Is(err, layerread.ErrUnavailable) || (!wantErr && err != nil) {
			t.Fatalf("maximum %d: %v, want refusal %t", maximum, err, wantErr)
		}
	}
}

// Pending errs towards "not settled": any queued, withheld, refused or blocked
// work that can change what a compared member has assigned makes the answer
// provisional, whichever group or assignment it comes through, and the member's
// own configuration read agrees.
func TestGroupOverlapPendingIsConservative(t *testing.T) {
	t.Parallel()
	o := newOverlapRules(t)
	h := o.harness
	session := o.identity.session
	source := o.declaration("com.example.pending", `{"MinimumLength":8}`)
	elsewhere := groupOverlapGroup(t, h, session, "Another group of member a", o.endpointA)
	unrelated := groupOverlapGroup(t, h, session, "Unrelated group")
	profile := storeProfile(t, h, nil, "com.example.pending.profile", "Pending profile", passcodeProfileRaw("com.example.pending.profile", `<key>maxInactivity</key><integer>1</integer>`))
	assignment, unrelatedAssignment := o.layerAssignment(elsewhere, &profile), o.layerAssignment(unrelated, &profile)

	// Both members start settled: evaluated, with nothing withheld.
	evaluations := map[uuid.UUID]uuid.UUID{}
	for member, endpoint := range map[uuid.UUID]string{o.memberA: o.endpointA, o.memberB: o.endpointB} {
		evaluations[member] = uuid.New()
		o.exec(`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,generation,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at) VALUES($1,$2,1,'selected','live','c1',1,0,'[]','[]','{}',clock_timestamp())`, evaluations[member], member)
		o.exec(`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq,correlation_agent_device_id,correlation_status) VALUES($1,1,$2,$2,1,1,1,$3,'verified')`, member, evaluations[member], endpoint)
	}
	// Cohort work for member a: one grant materialised and its authority, and one
	// of an earlier workload that was blocked and is no longer anyone's authority.
	outbox := uuid.New()
	var generation uuid.UUID
	if err := h.MigrationPool().QueryRow(o.ctx, `UPDATE mdm_devices SET authentication_generation=COALESCE(authentication_generation,gen_random_uuid()) WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1) RETURNING authentication_generation`, o.memberA).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	for id, state := range map[uuid.UUID]string{outbox: "materialised", uuid.New(): "blocked"} {
		preview, publication, revision, workload := uuid.New(), uuid.New(), uuid.New(), uuid.New()
		o.exec(`INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES($1,$2,$3,'{}',$4,'{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())`, preview, session.UserID, session.ID, sha256Slice("preview"))
		o.exec(`INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,oidc_identity_id,published_at) VALUES($1,$2,$3,$4,(SELECT oidc_identity_id FROM sessions WHERE id=$4),clock_timestamp())`, publication, preview, session.UserID, session.ID)
		o.exec(`INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body) VALUES($1,$2,$3,'declaration','r',jsonb_build_object('proposal',jsonb_build_object('id',($3::uuid)::text,'kind','declaration','revision','r')))`, revision, publication, workload)
		o.exec(`INSERT INTO mdm_cohort_outbox(id,revision_id,enrolment_id,authentication_generation,desired_present,state,updated_at,workload_id) VALUES($1,$2,$3,$4,true,$5,clock_timestamp(),$6)`, id, revision, o.memberA, generation, state, workload)
		if id == outbox {
			o.exec(`INSERT INTO mdm_cohort_target_heads(workload_id,enrolment_id,effective_revision_id,authority_outbox_id,authentication_generation,desired_present) VALUES($1,$2,$3,$4,$5,true)`, workload, o.memberA, revision, outbox, generation)
		}
	}

	// Cohort work of one kind for member b (who has none), by its own ids.
	cohortWork := func(kind string) (string, []string) {
		id, preview, publication, revision, workload := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
		return id.String(), []string{
			`INSERT INTO mdm_cohort_previews(id,actor_user_id,session_id,request,source_digest,decisions,created_at,expires_at,source_snapshot) VALUES('` + preview.String() + `','` + session.UserID + `','` + session.ID + `','{}',sha256('preview-` + kind + `'::bytea),'{}',clock_timestamp(),clock_timestamp()+interval '1 hour',pg_current_snapshot())`,
			`INSERT INTO mdm_cohort_publications(id,preview_id,actor_user_id,session_id,oidc_identity_id,published_at) VALUES('` + publication.String() + `','` + preview.String() + `','` + session.UserID + `','` + session.ID + `',(SELECT oidc_identity_id FROM sessions WHERE id='` + session.ID + `'),clock_timestamp())`,
			`INSERT INTO mdm_cohort_desired_revisions(id,publication_id,workload_id,kind,revision,body) VALUES('` + revision.String() + `','` + publication.String() + `','` + workload.String() + `','` + kind + `','r',jsonb_build_object('proposal',jsonb_build_object('id','` + workload.String() + `','kind','` + kind + `','revision','r')))`,
			`INSERT INTO mdm_cohort_outbox(id,revision_id,enrolment_id,authentication_generation,desired_present,state,updated_at,workload_id) VALUES('` + id.String() + `','` + revision.String() + `','` + o.memberB.String() + `',gen_random_uuid(),true,'pending',clock_timestamp(),'` + workload.String() + `')`,
		}
	}
	appOutbox, appWork := cohortWork("app")
	profileOutbox, profileWork := cohortWork("profile")
	settle := func(id string) string {
		return `UPDATE mdm_cohort_outbox SET state='superseded' WHERE id='` + id + `'`
	}

	// The work of these cases belongs to member b, whom the member a read below
	// does not cover.
	groupOnly := map[string]bool{"pending app work is not a change to a profile or declaration": true, "pending profile work": true}
	check := func(name string, want bool) {
		t.Helper()
		view := o.read("declaration", source, o.group)
		if view.Pending != want || view.Checked != 2 {
			t.Errorf("%s: pending %t checked %d, want pending %t", name, view.Pending, view.Checked, want)
		}
		if groupOnly[name] {
			return
		}
		configuration, err := o.service.Configuration(o.ctx, session, o.memberA.String())
		if err != nil || configuration.Pending != want {
			t.Errorf("%s: member configuration pending %t (%v), want %t", name, configuration.Pending, err, want)
		}
	}
	check("settled", false)
	noTriggers := `DELETE FROM mdm_layer_triggers`
	head := func(set string) string {
		return `UPDATE mdm_layer_device_state SET ` + set + ` WHERE enrolment_id='` + o.memberA.String() + `'`
	}
	// An evaluation is immutable once committed, so a later one is made latest.
	later := func(sequence, column, value string) []string {
		return []string{
			`INSERT INTO mdm_layer_evaluations(id,enrolment_id,sequence,status,targeting,adapter_version,retained_generation,claim_inputs,causing_revisions,trigger_kinds,evaluated_at,` + column + `) VALUES(gen_random_uuid(),'` + o.memberA.String() + `',` + sequence + `,'unchanged','live','c1',1,'[]','[]','{}',clock_timestamp(),'` + value + `')`,
			head("latest_evaluation_id=(SELECT id FROM mdm_layer_evaluations WHERE enrolment_id='" + o.memberA.String() + "' AND sequence=" + sequence + ")"),
		}
	}
	settled := []string{head("latest_evaluation_id='" + evaluations[o.memberA].String() + "'")}
	trigger := func(kind, column, id string) string {
		return `INSERT INTO mdm_layer_triggers(kind,` + column + `) VALUES('` + kind + `','` + id + `')`
	}
	grant := func(state string) string {
		return `UPDATE mdm_cohort_outbox SET state='` + state + `' WHERE id='` + outbox.String() + `'`
	}
	priority := func(expanded string) string {
		return `INSERT INTO mdm_layer_group_priorities(group_id,priority,priority_revision,last_expanded_revision,assigned_by_user_id,assigned_at) SELECT id,1,1,` + expanded + `,created_by_user_id,clock_timestamp() FROM device_groups WHERE id='` + elsewhere + `'`
	}
	cite := func(kind, id string) string {
		return `INSERT INTO mdm_layer_enrolment_citations(enrolment_id,cited_kind,cited_id) VALUES('` + o.memberA.String() + `','` + kind + `','` + id + `')`
	}
	noCitations := `DELETE FROM mdm_layer_enrolment_citations`
	for _, c := range []struct {
		name string
		do   []string
		undo []string
		want bool
	}{
		{"enrolment trigger", []string{trigger("enrolment", "enrolment_id", o.memberA.String())}, []string{noTriggers}, true},
		{"another group's trigger", []string{trigger("group_priority", "group_id", elsewhere)}, []string{noTriggers}, true},
		{"another group's assignment trigger", []string{trigger("assignment", "assignment_id", assignment.String())}, []string{noTriggers}, true},
		{"unrelated group trigger", []string{trigger("group_priority", "group_id", unrelated)}, []string{noTriggers}, false},
		{"unrelated assignment trigger", []string{trigger("assignment", "assignment_id", unrelatedAssignment.String())}, []string{noTriggers}, false},
		{"unrelated enrolment trigger", []string{trigger("enrolment", "enrolment_id", o.identity.enrolment.String())}, []string{noTriggers}, false},
		{"cited assignment trigger", []string{cite("assignment", unrelatedAssignment.String()), trigger("assignment", "assignment_id", unrelatedAssignment.String())}, []string{noTriggers, noCitations}, true},
		{"cited group trigger", []string{cite("group", unrelated), trigger("group_priority", "group_id", unrelated)}, []string{noTriggers, noCitations}, true},
		{"dirty sequence", []string{head("dirty_seq=2")}, []string{head("dirty_seq=1")}, true},
		{"withheld change", later("2", "withheld_changes", `[{"key":"k","kind":"grant","withheldSince":"2026-10-01T00:00:00Z"}]`), settled, true},
		{"unit rejection", later("3", "unit_rejections", `[{"compileUnit":"u"}]`), settled, true},
		{"changed agent binding", []string{head("correlation_status='high'")}, []string{head("correlation_status='verified'")}, true},
		{"unexpanded revision of another group", []string{priority("0")}, []string{`DELETE FROM mdm_layer_group_priorities`}, true},
		{"expanded revision of another group", []string{priority("current_revision")}, []string{`DELETE FROM mdm_layer_group_priorities`}, false},
		{"no evaluation started, with a claim", []string{`DELETE FROM mdm_layer_device_state WHERE enrolment_id='` + o.memberA.String() + `'`}, []string{`INSERT INTO mdm_layer_device_state(enrolment_id,accepted_generation,accepted_evaluation_id,latest_evaluation_id,latest_sequence,dirty_seq,evaluated_seq,correlation_agent_device_id,correlation_status) SELECT enrolment_id,1,id,id,1,1,1,'` + o.endpointA + `','verified' FROM mdm_layer_evaluations WHERE id='` + evaluations[o.memberA].String() + `'`}, true},
		{"cohort work pending", []string{grant("pending")}, []string{grant("materialised")}, true},
		{"cohort work blocked", []string{grant("blocked")}, []string{grant("materialised")}, true},
		{"cohort work superseded", []string{grant("superseded")}, []string{grant("materialised")}, false},
		{"pending app work is not a change to a profile or declaration", appWork, []string{settle(appOutbox)}, false},
		{"pending profile work", profileWork, []string{settle(profileOutbox)}, true},
	} {
		for _, sql := range c.do {
			o.exec(sql)
		}
		check(c.name, c.want)
		for _, sql := range c.undo {
			o.exec(sql)
		}
	}
	check("settled again", false)
	// A claim through another group for a member nothing has evaluated is not
	// pending for a member outside that group.
	o.exec(`DELETE FROM mdm_layer_device_state WHERE enrolment_id=$1`, o.memberB)
	check("no evaluation started, without a claim", false)
	// A device without an agent is in its other groups by its enrolment.
	agentless, phones := o.enrolment("agentless"), groupOverlapGroup(t, h, session, "Agentless members")
	o.dynamic(phones)
	o.agentless(phones, agentless)
	if view := o.read("declaration", source, phones); view.Pending || view.Checked != 1 {
		t.Errorf("agentless member without a claim: %+v", view)
	}
	o.agentless(elsewhere, agentless)
	if view := o.read("declaration", source, phones); !view.Pending || view.Checked != 1 {
		t.Errorf("agentless member with a claim through another group: %+v", view)
	}
}
