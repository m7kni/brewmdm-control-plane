package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

const deviceLockSettingsType = "com.apple.configuration.passcode.settings"

// groupOverlapMember matches an enrolment to a fresh managed endpoint, as the
// layer composer's membership walk expects, and returns the endpoint id.
func groupOverlapMember(t *testing.T, h *testdb.Harness, owner string, enrolment uuid.UUID) string {
	t.Helper()
	ctx := context.Background()
	pool := h.ApplicationPool()
	endpoint := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$3,'test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, owner, "Member "+endpoint.String()); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := pool.QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("group overlap correlation " + endpoint.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:]); err != nil {
		t.Fatal(err)
	}
	return endpoint.String()
}

func groupOverlapService(h *testdb.Harness) *groups.Service {
	return groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})
}

func groupOverlapGroup(t *testing.T, h *testdb.Harness, session auth.Session, name string, endpoints ...string) string {
	t.Helper()
	key := sha256.Sum256([]byte("group overlap key " + name))
	fingerprint := sha256.Sum256([]byte("group overlap request " + name))
	created, err := groupOverlapService(h).Create(context.Background(), groups.CreateInput{UserID: session.UserID, SessionID: session.ID, Name: name, EndpointIDs: endpoints, IdempotencyDigest: key[:], RequestFingerprint: fingerprint[:]})
	if err != nil {
		t.Fatal(err)
	}
	return created.Group.ID
}

func passcodeProfileRaw(identifier, keys string) []byte {
	return overlapProfile(identifier, `<dict>
<key>PayloadType</key><string>com.apple.mobiledevice.passwordpolicy</string>
<key>PayloadIdentifier</key><string>`+identifier+`.policy</string>
<key>PayloadUUID</key><string>`+strings.ToUpper(uuid.NewString())+`</string>
<key>PayloadVersion</key><integer>1</integer>
`+keys+`
</dict>`)
}

// storeProfile stores a profile body and returns its id; with an enrolment it
// is also that device's direct, wanted assignment.
func storeProfile(t *testing.T, h *testdb.Harness, enrolment *uuid.UUID, identifier, name string, raw []byte) uuid.UUID {
	t.Helper()
	pool := h.ApplicationPool()
	id := uuid.New()
	if _, err := pool.Exec(context.Background(), `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,raw_profile,raw_sha256,payload_types,source,display_name) VALUES($1,$2,$3,$4,sha256($4),ARRAY['com.apple.mobiledevice.passwordpolicy'],'raw_upload',$5)`, id, identifier, uuid.New(), raw, name); err != nil {
		t.Fatal(err)
	}
	if enrolment != nil {
		if _, err := pool.Exec(context.Background(), `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,effective_profile_id,desired_present,desired_route,effective_route,route_reason,route_input_digest,generation,transition_state,owner) VALUES($1,$2,$3,$4,$4,true,'declarative','declarative','declarative_eligible',$5,1,'effective','direct')`, uuid.New(), *enrolment, identifier, id, bytes.Repeat([]byte{3}, 32)); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

type groupOverlapView struct {
	Payload struct {
		Kind       string  `json:"kind"`
		Identifier string  `json:"identifier"`
		Name       *string `json:"name"`
	} `json:"payload"`
	Comparison   string `json:"comparison"`
	Members      int    `json:"members"`
	Checked      int    `json:"checked"`
	Unmatched    int    `json:"unmatched"`
	Agentless    int    `json:"agentless"`
	Held         int    `json:"held"`
	Uncomparable int    `json:"uncomparable"`
	Truncated    bool   `json:"truncated"`
	Pending      bool   `json:"pending"`
	Affected     []struct {
		EnrolmentID string `json:"enrolmentId"`
		Overlaps    []struct {
			Setting string `json:"setting"`
			Sources []struct {
				Kind       string `json:"kind"`
				Identifier string `json:"identifier"`
				Key        string `json:"key"`
			} `json:"sources"`
		} `json:"overlaps"`
		SingleCopyClashes []clashView `json:"singleCopyClashes"`
	} `json:"affected"`
}

type clashView struct {
	PayloadType string `json:"payloadType"`
	Sources     []struct {
		Identifier string `json:"identifier"`
	} `json:"sources"`
}

// clashLabels renders each affected member's single-copy clashes as
// "<member>: <payload type> = <identifier> | ...".
func (v groupOverlapView) clashLabels() []string {
	out := []string{}
	for _, member := range v.Affected {
		for _, clash := range member.SingleCopyClashes {
			identifiers := []string{}
			for _, source := range clash.Sources {
				identifiers = append(identifiers, source.Identifier)
			}
			out = append(out, member.EnrolmentID+": "+clash.PayloadType+" = "+strings.Join(identifiers, " | "))
		}
	}
	return out
}

func notificationsProfileRaw(identifier string) []byte {
	return overlapProfile(identifier, `<dict>
<key>PayloadType</key><string>com.apple.notificationsettings</string>
<key>PayloadIdentifier</key><string>`+identifier+`.notifications</string>
<key>PayloadUUID</key><string>`+strings.ToUpper(uuid.NewString())+`</string>
<key>PayloadVersion</key><integer>1</integer>
<key>NotificationSettings</key><array><dict><key>BundleIdentifier</key><string>com.example.app</string></dict></array>
</dict>`)
}

// overlapLabels renders each affected member's overlaps as
// "<member>: <setting> = <kind> <identifier> <key> | ...", so a test names
// both payloads and the key.
func (v groupOverlapView) labels() []string {
	out := []string{}
	for _, member := range v.Affected {
		for _, overlap := range member.Overlaps {
			parts := []string{}
			for _, source := range overlap.Sources {
				parts = append(parts, source.Kind+" "+source.Identifier+" "+source.Key)
			}
			out = append(out, member.EnrolmentID+": "+strings.Join(parts, " | "))
		}
	}
	return out
}

func readGroupOverlaps(t *testing.T, router http.Handler, identity mountedSyncIdentity, query url.Values, want int) (groupOverlapView, string) {
	t.Helper()
	request := mountedSyncRequest(identity)
	request.Method = http.MethodGet
	request.URL.Path = "/api/v1/mdm/group-setting-overlaps"
	request.URL.RawQuery = query.Encode()
	request.Body = http.NoBody
	request.ContentLength = 0
	request.Header.Del("Content-Type")
	request.Header.Del("Idempotency-Key")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("group overlaps %v = %d %s, want %d", query, response.Code, response.Body, want)
	}
	var view groupOverlapView
	if want == http.StatusOK {
		if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(response.Body.String(), "private-") {
			t.Fatalf("group overlap read leaked a payload value: %s", response.Body)
		}
	}
	return view, response.Body.String()
}

func TestMDMGroupAssignmentWarnsAboutMembersSettingTheSameKey(t *testing.T) {
	t.Parallel()
	g := newUpdateGuardRoutes(t)
	ctx := context.Background()
	h := g.harness
	pool := h.ApplicationPool()
	session := g.identity.session
	memberA, memberB, elsewhere := g.enrolment("a"), g.enrolment("b"), g.enrolment("c")
	endpointA, endpointB := groupOverlapMember(t, h, session.UserID, memberA), groupOverlapMember(t, h, session.UserID, memberB)
	groupAB := groupOverlapGroup(t, h, session, "Both members", endpointA, endpointB)
	groupA := groupOverlapGroup(t, h, session, "Member a only", endpointA)
	empty := groupOverlapGroup(t, h, session, "Nobody yet")

	// Member a has a passcode profile (minLength, with a private regex that
	// must never be echoed). Member b has a declaration for a different key.
	storeProfile(t, h, &memberA, "com.example.group.direct", "Direct passcode", passcodeProfileRaw("com.example.group.direct", `<key>minLength</key><integer>12</integer>
<key>customRegex</key><dict><key>passwordContentRegex</key><string>private-regex</string></dict>`))
	g.mustSave("", deviceLockSettingsType, "com.example.group.grace", `{"MaximumGracePeriodInMinutes":5}`, memberB)
	// The payloads about to be assigned to the group.
	declaration := g.mustSave("", deviceLockSettingsType, "com.example.group.declaration", `{"MinimumLength":8}`, elsewhere)
	profile := storeProfile(t, h, nil, "com.example.group.profile", "Group passcode profile", passcodeProfileRaw("com.example.group.profile", `<key>maxGracePeriod</key><integer>1</integer>`))

	service, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := httpapi.MountMDMConfigurationRoutes(g.router, httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	named := func(kind, source string, include ...string) url.Values {
		return url.Values{"kind": {kind}, "sourceId": {source}, "groupId": include}
	}

	// A declaration assigned to the group: member a (profile minLength) is
	// affected and the warning names both payloads and the key; member b, which
	// sets a different key, is not. Nothing is refused (the read is a GET).
	view, _ := readGroupOverlaps(t, g.router, g.identity, named("declaration", declaration, groupAB), http.StatusOK)
	want := memberA.String() + ": declaration com.example.group.declaration MinimumLength | profile com.example.group.direct minLength"
	if got := view.labels(); len(got) != 1 || got[0] != want || view.Members != 2 || view.Checked != 2 || view.Truncated || view.Pending || view.Unmatched != 0 {
		t.Fatalf("declaration by group: labels %v (want %q) view %+v", got, want, view)
	}
	// A profile assigned to the group overlaps member b's declaration.
	view, _ = readGroupOverlaps(t, g.router, g.identity, named("profile", profile.String(), groupAB), http.StatusOK)
	want = memberB.String() + ": declaration com.example.group.grace MaximumGracePeriodInMinutes | profile com.example.group.profile maxGracePeriod"
	if got := view.labels(); len(got) != 1 || got[0] != want {
		t.Fatalf("profile by group: labels %v want %q", got, want)
	}
	// Members of an excluded group are left out: only b is compared.
	view, _ = readGroupOverlaps(t, g.router, g.identity, func() url.Values {
		q := named("declaration", declaration, groupAB)
		q["excludeGroupId"] = []string{groupA}
		return q
	}(), http.StatusOK)
	if len(view.Affected) != 0 || view.Members != 1 || view.Checked != 1 || view.Pending {
		t.Fatalf("excluded member compared: %+v", view)
	}
	// An empty group has nobody to warn about and says so, rather than
	// implying a comparison happened.
	view, _ = readGroupOverlaps(t, g.router, g.identity, named("declaration", declaration, empty), http.StatusOK)
	if len(view.Affected) != 0 || view.Members != 0 || view.Checked != 0 || view.Truncated || view.Pending {
		t.Fatalf("empty group: %+v", view)
	}
	// A queued layer evaluation for the group makes the answer provisional.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_layer_triggers(kind,group_id) VALUES('group_priority',$1)`, groupAB); err != nil {
		t.Fatal(err)
	}
	view, _ = readGroupOverlaps(t, g.router, g.identity, named("declaration", declaration, groupAB), http.StatusOK)
	if !view.Pending || len(view.Affected) != 1 {
		t.Fatalf("pending evaluation not reported: %+v", view)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_layer_triggers WHERE group_id=$1`, groupAB); err != nil {
		t.Fatal(err)
	}
	// A device in the group that BrewMDM has not matched to an enrolment is
	// counted, not silently skipped.
	unmatched := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Unmatched device','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, unmatched, session.UserID); err != nil {
		t.Fatal(err)
	}
	groupU := groupOverlapGroup(t, h, session, "With unmatched", unmatched.String())
	view, _ = readGroupOverlaps(t, g.router, g.identity, named("declaration", declaration, groupU), http.StatusOK)
	if view.Unmatched != 1 || view.Members != 0 {
		t.Fatalf("unmatched device: %+v", view)
	}
	// The compared members are bounded and the read says more exist.
	capped, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	result, err := capped.WithGroupOverlapLimits(layerread.GroupOverlapLimits{Members: 1}).GroupOverlaps(ctx, session, layerread.GroupOverlapQuery{Kind: "declaration", SourceID: declaration, Include: []string{groupAB}})
	if err != nil || result.Members != 2 || result.Checked != 1 || !result.Truncated {
		t.Fatalf("capped read: %+v %v", result, err)
	}
	// Bad requests and unknown things are refused as reads, with no partial answer.
	readGroupOverlaps(t, g.router, g.identity, url.Values{"kind": {"declaration"}, "sourceId": {declaration}}, http.StatusBadRequest)
	readGroupOverlaps(t, g.router, g.identity, url.Values{"kind": {"declaration"}, "sourceId": {declaration}, "groupId": {groupAB}, "limit": {"9"}}, http.StatusBadRequest)
	readGroupOverlaps(t, g.router, g.identity, named("declaration", uuid.NewString(), groupAB), http.StatusNotFound)
	readGroupOverlaps(t, g.router, g.identity, named("declaration", declaration, uuid.NewString()), http.StatusNotFound)
}

// A group profile import (a standing layer assignment) warns about the members
// whose composed payloads already set the same key, before its evaluation has
// run, leaves out the devices the layer does not compose onto, and a member
// that joins afterwards shows the overlap on its own effective configuration
// once the evaluation composes the profiles onto it.
func TestGroupProfileImportWarnsAndALateMemberShowsTheOverlap(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	admin := layerHTTPPrincipal(t, h, "admin", false)
	importer := layerHTTPPrincipal(t, h, "admin", false)
	token := profileRemovalHTTPDigest("brewmdm.session-token/v1", bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	if _, err := pool.Exec(ctx, `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, importer.ID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	steady, _ := layerHTTPEnrolment(t, h)
	late, _ := layerHTTPEnrolment(t, h)
	direct, _ := layerHTTPEnrolment(t, h)
	steadyEndpoint := groupOverlapMember(t, h, admin.UserID, steady)
	lateEndpoint := groupOverlapMember(t, h, admin.UserID, late)
	directEndpoint := groupOverlapMember(t, h, admin.UserID, direct)
	// This device keeps a direct profile, so no group profile lands on it.
	storeProfile(t, h, &direct, "com.example.direct.passcode", "Direct passcode", passcodeProfileRaw("com.example.direct.passcode", `<key>minLength</key><integer>12</integer>`))
	first := groupOverlapGroup(t, h, admin, "Overlap first group", steadyEndpoint)
	second := groupOverlapGroup(t, h, admin, "Overlap second group", steadyEndpoint, directEndpoint)

	validator, err := profiles.NewValidator(64 << 10)
	if err != nil {
		t.Fatal(err)
	}
	authoring := layercompose.NewAuthoring(pool, validator, nil)
	correlation, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 10)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{
		ReleaseVersion: "group-overlap-test", Ready: mdmProfileOpenAPIReadiness{},
		MDMLayer: &httpapi.MDMLayerRoutesConfig{Sessions: auth.NewStore(pool), Authoring: authoring, Correlation: correlation,
			Control: layercompose.NewControlWriter(pool), ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 64 << 10, PageItems: 1},
		MDMConfiguration: &httpapi.MDMConfigurationRoutesConfig{Sessions: auth.NewStore(pool), Service: reader, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20},
	})
	if err != nil {
		t.Fatal(err)
	}
	for i, group := range []string{first, second} {
		if priority := layerHTTPWrite(t, router, http.MethodPut, "/api/v1/mdm/device-groups/"+group+"/layer-priority", fmt.Sprintf(`{"priority":%d}`, 20+i), fmt.Sprintf("group-overlap-priority-key-%d", i), true); priority.Code != http.StatusOK {
			t.Fatalf("group priority: %d %s", priority.Code, priority.Body)
		}
	}
	importRaw := func(group, identifier string, raw []byte) uuid.UUID {
		t.Helper()
		body := fmt.Sprintf(`{"authoringKind":"profile","selector":{"kind":"group","groupId":%q},"displayName":"Imported passcode","claim":{"profile":{"rawBase64":%q}}}`, group, base64.StdEncoding.EncodeToString(raw))
		created := layerHTTPWrite(t, router, http.MethodPost, "/api/v1/mdm/layer-assignments", body, "group-overlap-import-"+identifier, true)
		var receipt layercompose.AssignmentRevision
		if created.Code != http.StatusCreated || json.Unmarshal(created.Body.Bytes(), &receipt) != nil || receipt.AssignmentID == uuid.Nil {
			t.Fatalf("group import: %d %s", created.Code, created.Body)
		}
		return receipt.AssignmentID
	}
	importProfile := func(group, identifier, keys string) uuid.UUID {
		t.Helper()
		return importRaw(group, identifier, passcodeProfileRaw(identifier, keys))
	}
	overlaps := func(assignment uuid.UUID, want int) groupOverlapView {
		t.Helper()
		response := layerHTTPRead(t, router, "/api/v1/mdm/group-setting-overlaps?layerAssignmentId="+assignment.String())
		if response.Code != want {
			t.Fatalf("group overlaps: %d %s", response.Code, response.Body)
		}
		var view groupOverlapView
		if want == http.StatusOK {
			if err := json.Unmarshal(response.Body.Bytes(), &view); err != nil {
				t.Fatal(err)
			}
		}
		return view
	}
	tick := func() {
		t.Helper()
		if err := layercompose.NewWorker(pool, profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), nil).Tick(ctx); err != nil {
			t.Fatal(err)
		}
	}
	revise := func(group, name string, revision uint64, endpoints ...string) {
		t.Helper()
		changed, err := groupOverlapService(h).Revise(ctx, groups.ReviseInput{UserID: admin.UserID, SessionID: admin.ID, GroupID: group, Name: name,
			EndpointIDs: endpoints, IdempotencyDigest: sha256Slice("revise " + group + name), RequestFingerprint: sha256Slice("revise request " + group + name)})
		if err != nil || changed.Revision.Revision != revision {
			t.Fatalf("revise %s: %v", name, err)
		}
	}

	// The first group's profile is composed onto the steady member.
	const firstIdentifier, secondIdentifier = "com.example.group.first.passcode", "com.example.group.second.passcode"
	importProfile(first, firstIdentifier, `<key>minLength</key><integer>12</integer>`)
	tick()
	// The second group's profile sets the same key. Before its evaluation has
	// run the steady member's overlap is already named with both payloads and
	// the key, the read says the evaluation is pending, and the device with a
	// direct profile is counted as held, not warned about.
	assignment := importProfile(second, secondIdentifier, `<key>minLength</key><integer>14</integer>`)
	view := overlaps(assignment, http.StatusOK)
	want := steady.String() + ": profile " + firstIdentifier + " minLength | profile " + secondIdentifier + " minLength"
	if got := view.labels(); len(got) != 1 || got[0] != want || view.Members != 2 || view.Held != 1 || !view.Pending || view.Payload.Identifier != secondIdentifier {
		t.Fatalf("before evaluation: labels %v want %q view %+v", got, want, view)
	}
	// A member that joins afterwards is compared by the next read: it has
	// nothing else assigned yet, so it is counted but not affected.
	revise(second, "Overlap second group", 2, steadyEndpoint, directEndpoint, lateEndpoint)
	if view = overlaps(assignment, http.StatusOK); view.Members != 3 || len(view.Affected) != 1 {
		t.Fatalf("after the late join: %+v", view)
	}
	// Once the first group also takes it and the evaluation has run, its own
	// effective configuration lists the overlap between the two group profiles.
	revise(first, "Overlap first group", 2, steadyEndpoint, lateEndpoint)
	tick()
	response := layerHTTPRead(t, router, "/api/v1/mdm/enrolments/"+late.String()+"/configuration")
	var configuration layerread.Configuration
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &configuration) != nil {
		t.Fatalf("late member configuration: %d %s", response.Code, response.Body)
	}
	found := false
	for _, overlap := range configuration.SettingOverlaps {
		names := []string{}
		for _, source := range overlap.Sources {
			names = append(names, source.Identifier+" "+source.Key)
		}
		if strings.Join(names, "|") == firstIdentifier+" minLength|"+secondIdentifier+" minLength" {
			found = true
		}
	}
	if !found {
		t.Fatalf("late member configuration lacks the overlap: %s", response.Body)
	}
	if view = overlaps(assignment, http.StatusOK); view.Members != 3 || len(view.Affected) != 2 || view.Held != 1 || view.Pending {
		t.Fatalf("after the evaluation: %+v", view)
	}
	// A second notifications profile reaching an iPhone or iPad is named beside
	// the first, for the group and on the device. A Mac takes both.
	platform := func(value, family string) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_devices SET platform=$2,model_family=$3 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, steady, value, family); err != nil {
			t.Fatal(err)
		}
	}
	platform("ios", "iPad")
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, steady); err != nil {
		t.Fatal(err)
	}
	// An iPad has no agent, so it is in both groups by its enrolment. The composer
	// applies the groups' profiles to it all the same.
	tablet, _ := layerHTTPEnrolment(t, h)
	for _, statement := range []string{
		`UPDATE mdm_devices SET platform='ios',model_family='iPad' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`,
		`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, statement, tablet); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT id,current_revision,$1 FROM device_groups WHERE id=ANY($2::uuid[])`, tablet, []string{first, second}); err != nil {
		t.Fatal(err)
	}
	const firstNotifications, secondNotifications = "com.example.group.first.notifications", "com.example.group.second.notifications"
	importRaw(first, firstNotifications, notificationsProfileRaw(firstNotifications))
	tick()
	notifications := importRaw(second, secondNotifications, notificationsProfileRaw(secondNotifications))
	clash := steady.String() + ": com.apple.notificationsettings = " + firstNotifications + " | " + secondNotifications
	if view = overlaps(notifications, http.StatusOK); !slices.Contains(view.clashLabels(), clash) {
		t.Fatalf("iOS member: clashes %v want %q", view.clashLabels(), clash)
	}
	if clash = strings.Replace(clash, steady.String(), tablet.String(), 1); !slices.Contains(view.clashLabels(), clash) || view.Agentless != 0 {
		t.Fatalf("iOS member without an agent: clashes %v want %q, not reached %d", view.clashLabels(), clash, view.Agentless)
	}
	want = strings.Replace(want, steady.String(), tablet.String(), 1)
	if labels := overlaps(assignment, http.StatusOK).labels(); !slices.Contains(labels, want) {
		t.Fatalf("iOS member without an agent: overlaps %v want %q", labels, want)
	}
	tick()
	response = layerHTTPRead(t, router, "/api/v1/mdm/enrolments/"+steady.String()+"/configuration")
	configuration = layerread.Configuration{}
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &configuration) != nil {
		t.Fatalf("iOS member configuration: %d %s", response.Code, response.Body)
	}
	if len(configuration.SingleCopyClashes) != 1 || configuration.SingleCopyClashes[0].PayloadType != "com.apple.notificationsettings" || len(configuration.SingleCopyClashes[0].Sources) != 2 {
		t.Fatalf("iOS member configuration clashes: %s", response.Body)
	}
	platform("macos", "Mac")
	view = overlaps(notifications, http.StatusOK)
	for _, label := range view.clashLabels() {
		if strings.HasPrefix(label, steady.String()) {
			t.Fatalf("macOS member: %v", view.clashLabels())
		}
	}

	// An unknown assignment is a 404, a malformed one a 400, never an empty answer.
	if missing := layerHTTPRead(t, router, "/api/v1/mdm/group-setting-overlaps?layerAssignmentId="+uuid.NewString()); missing.Code != http.StatusNotFound {
		t.Fatalf("unknown assignment: %d %s", missing.Code, missing.Body)
	}
	if bad := layerHTTPRead(t, router, "/api/v1/mdm/group-setting-overlaps?layerAssignmentId=x"); bad.Code != http.StatusBadRequest {
		t.Fatalf("malformed assignment: %d %s", bad.Code, bad.Body)
	}
}

func sha256Slice(text string) []byte {
	sum := sha256.Sum256([]byte(text))
	return sum[:]
}
