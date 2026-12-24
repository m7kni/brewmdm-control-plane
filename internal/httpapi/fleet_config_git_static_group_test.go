package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

// One file names devices by serial number for both environments. The plan says
// who joins, leaves and is not enrolled yet. Apply writes a Mac's agent and a
// phone's MDM enrolment, sets the layer priority and assigns a profile in one go.
func TestGitConnectionPlanAppliesStaticGroups(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	exec := func(query string, args ...any) {
		t.Helper()
		_, err := pool.Exec(f.ctx, query, args...)
		must(err)
	}
	mac := func(serial string) string {
		t.Helper()
		id, observation := f.endpoint(), uuid.New()
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,now(),now(),$3,jsonb_build_object('hardware',jsonb_build_object('serialNumber',$4::text)))`, observation, id, bytes.Repeat([]byte{0x44}, 32), serial)
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,now(),now())`, id, observation)
		return id
	}
	phone := func(serial string) string {
		t.Helper()
		id, channel := uuid.New(), "git-phone-"+uuid.NewString()
		exec(`INSERT INTO mdm_devices(device_channel_id,serial_number,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,$2,'ios','iPhone','iOS','26.1',gen_random_uuid())`, channel, serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, id, channel)
		return id.String()
	}
	firstMac, secondMac, firstPhone := mac("EXAMPLE-MAC-1"), mac("EXAMPLE-MAC-2"), phone("EXAMPLE-PHONE-1")

	validator, err := profiles.NewValidator(1 << 20)
	must(err)
	library, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	must(err)
	console := layercompose.NewAuthoring(pool, validator, nil)
	const identifier = "com.example.git-studio-wifi"
	profile, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
		"PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Studio Wi-Fi",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
			"PayloadUUID": uuid.NewString(), "SSID_STR": "Studio", "EncryptionType": "None",
		}},
	})
	must(err)
	imported, err := library.Import(f.ctx, f.owner, profile, "git-static-import-01")
	must(err)
	sum := sha256.Sum256(profile)

	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	group := func(key, name, priority string, serials ...string) string {
		return fmt.Sprintf(`{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":%q,"desiredState":"present","spec":{"name":%q%s,"serialNumbers":["%s"]}}`, key, name, priority, strings.Join(serials, `","`))
	}
	static := func(folder string, documents ...string) {
		source.files[folder+"/static-groups.json"] = "[" + strings.Join(documents, ",") + "]"
	}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.FleetConfigApply.Service.UseProfileAssignments(console)
	}))
	t.Cleanup(server.Close)
	client := func(token string) *fleetclient.Client {
		t.Helper()
		c, err := fleetclient.New(server.URL, token, server.Client().Transport)
		must(err)
		return c
	}
	planner, applier := client(f.plan.Secret), client(f.apply.Secret)
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}
	refused := func(err error, code, adoptable string) {
		t.Helper()
		var failure fleetclient.APIError
		if !errors.As(err, &failure) || failure.Code != code || failure.AdoptableKeys != adoptable || strings.Contains(err.Error(), "EXAMPLE") {
			t.Fatalf("err=%v, want %s adoptable=%q and no serial number", err, code, adoptable)
		}
	}
	// plan checks the first entry, which is the static group.
	plan := func(action string, want fleetconfig.PlanMembers, adopt ...string) fleetclient.ReviewedPlan {
		t.Helper()
		reviewed, err := planner.PlanGit(f.ctx, adopt...)
		must(err)
		entry := reviewed.Plan.Entries[0]
		if entry.Kind != "StaticGroup" || entry.Action != action || entry.Members == nil || !slices.Equal(entry.Members.Joining, want.Joining) || !slices.Equal(entry.Members.Leaving, want.Leaving) ||
			!slices.Equal(entry.Members.Waiting, want.Waiting) || !slices.Equal(entry.Members.Ambiguous, want.Ambiguous) || entry.Members.LeavingUnidentified != want.LeavingUnidentified {
			t.Fatalf("plan = %s %+v, want %s %+v", entry.Action, entry.Members, action, want)
		}
		return reviewed
	}
	applied := 0
	apply := func(reviewed fleetclient.ReviewedPlan) error {
		applied++
		_, err := applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, fmt.Sprintf("git-static-apply-%04d", applied))
		return err
	}
	bound := func(key string) string {
		t.Helper()
		var id string
		must(pool.QueryRow(f.ctx, `SELECT resource_id::text FROM fleet_config_resource_keys WHERE resource_key=$1 AND resource_class='group'`, key).Scan(&id))
		return id
	}
	members := func(id string, want ...string) {
		t.Helper()
		var got []string
		must(pool.QueryRow(f.ctx, `SELECT coalesce(array_agg(m.id ORDER BY m.id),'{}') FROM device_groups g JOIN LATERAL (
SELECT endpoint_id::text AS id FROM device_group_memberships WHERE group_id=g.id AND revision=g.current_revision
UNION ALL SELECT enrolment_id::text FROM device_group_enrolment_memberships WHERE group_id=g.id AND revision=g.current_revision) m ON true WHERE g.id=$1`, id).Scan(&got))
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Fatalf("members = %v, want %v", got, want)
		}
	}
	drift := func(id, state, want string) {
		t.Helper()
		read, err := f.groups.Read(f.ctx, f.owner.UserID, f.owner.ID, id)
		must(err)
		if owner := read.Group.Ownership; owner == nil || owner.State != state || owner.Drift != want {
			t.Fatalf("ownership = %+v, want %s %s", owner, state, want)
		}
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		must(pool.QueryRow(f.ctx, query, args...).Scan(&n))
		return n
	}

	// An assignment to a group in the same commit needs that group's priority.
	assignment := func(key, group string) string {
		return fmt.Sprintf(`[{"apiVersion":"config.brewmdm.io/v2","kind":"ProfileAssignment","key":%q,"desiredState":"present","spec":{"groupKey":%q,"payloadIdentifier":%q,"revision":1,"contentDigest":%q}}]`, key, group, identifier, hex.EncodeToString(sum[:]))
	}
	source.files["base/profile-assignments.json"] = assignment("studio-wifi", "studio")
	static("base", group("studio", "Studio", "", "example-mac-1"))
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "")

	// Preprod names other devices than prod, and one of them is not enrolled.
	const priority = `,"layerPriority":20`
	static("base", group("studio", "Studio", priority, "EXAMPLE-MAC-2"))
	static("environments/preprod", group("studio", "Studio", priority, "example-mac-1", "EXAMPLE-PHONE-1", "EXAMPLE-MAC-3"))
	reviewed := plan("create", fleetconfig.PlanMembers{Joining: []string{"EXAMPLE-MAC-1", "EXAMPLE-PHONE-1"}, Waiting: []string{"EXAMPLE-MAC-3"}})
	if entries := reviewed.Plan.Entries; len(entries) != 2 || entries[1].Kind != "ProfileAssignment" || entries[1].Action != "create" {
		t.Fatalf("plan = %+v", entries)
	}
	if differences := reviewed.EnvironmentDifferences; len(differences) != 1 || differences[0].Key != "studio" {
		t.Fatalf("environment differences = %+v", differences)
	}
	var printed bytes.Buffer
	must(fleetclient.HumanPlan(&printed, reviewed.Plan))
	if !strings.Contains(printed.String(), `reported by the agent only "EXAMPLE-MAC-1"`) {
		t.Fatalf("missing source for agent-only member: %s", printed.String())
	}
	if !strings.Contains(printed.String(), `  waiting "EXAMPLE-MAC-3"`) {
		t.Fatalf("the command line does not say who waits:\n%s", printed.String())
	}
	if n := count(`SELECT count(*) FROM device_groups`); n != 0 {
		t.Fatalf("planning wrote %d groups", n)
	}
	must(apply(reviewed))
	studio := bound("studio")
	members(studio, firstMac, firstPhone)
	drift(studio, "code-owned", "in-sync")
	if n := count(`SELECT count(*) FROM mdm_layer_group_priorities p JOIN mdm_layer_group_priority_revisions r USING(group_id,priority_revision)
JOIN api_token_audit_events e ON e.id=r.agent_use_id WHERE p.group_id=$1 AND p.priority=20 AND r.actor_user_id=$2 AND r.actor_session_id IS NULL AND e.actor_token_id=$3`, studio, f.owner.UserID, f.apply.Token.ID); n != 1 {
		t.Fatal("the priority is not attributed to the apply token's use")
	}
	if n := count(`SELECT count(*) FROM mdm_layer_assignments WHERE group_id=$1`, studio); n != 1 {
		t.Fatalf("%d assignments to the new group, want one", n)
	}
	reviewed = plan("noop", fleetconfig.PlanMembers{Waiting: []string{"EXAMPLE-MAC-3"}})

	// The device enrols after the review, so that plan is stale and the next
	// one adds it.
	thirdMac := mac("EXAMPLE-MAC-3")
	refused(apply(reviewed), "stale-plan", "")
	drift(studio, "code-owned", "different")
	must(apply(plan("update", fleetconfig.PlanMembers{Joining: []string{"EXAMPLE-MAC-3"}})))
	members(studio, firstMac, firstPhone, thirdMac)

	// Leaving, and a serial that two devices report: neither device is guessed.
	mac("EXAMPLE-MAC-2")
	static("environments/preprod", group("studio", "Studio", priority, "EXAMPLE-PHONE-1", "EXAMPLE-MAC-2"))
	must(apply(plan("update", fleetconfig.PlanMembers{Leaving: []string{"EXAMPLE-MAC-1", "EXAMPLE-MAC-3"}, Ambiguous: []string{"EXAMPLE-MAC-2"}})))
	members(studio, firstPhone)
	drift(studio, "code-owned", "in-sync")

	// Git owns the members until an Owner suspends that. The next apply puts
	// them back.
	revise := func(key string) error {
		_, err := f.groups.Revise(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: studio, Name: "Studio", EndpointIDs: []string{firstMac}, IdempotencyDigest: digestOf(key), RequestFingerprint: digestOf(key + " fingerprint")})
		return err
	}
	var conflict *codeownership.Conflict
	if err := revise("owned"); !errors.As(err, &conflict) || conflict.ResourceKey != "studio" {
		t.Fatalf("console change to an owned group: %v", err)
	}
	_, err = codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "group", ResourceID: studio, Reason: "Studio emergency"})
	must(err)
	must(revise("suspended"))
	drift(studio, "suspended", "different")
	must(apply(plan("update", fleetconfig.PlanMembers{Leaving: []string{"EXAMPLE-MAC-1"}, Ambiguous: []string{"EXAMPLE-MAC-2"}})))
	members(studio, firstPhone)
	drift(studio, "code-owned", "in-sync")

	// A console group is changed only after it is adopted, and then a member
	// that Git cannot name leaves with the rest.
	nameless := f.endpoint()
	console2 := f.consoleGroup("Lab", secondMac, firstMac, nameless)
	static("environments/preprod", group("lab", "Lab", "", "EXAMPLE-MAC-1", "EXAMPLE-PHONE-1"))
	delete(source.files, "base/static-groups.json")
	delete(source.files, "base/profile-assignments.json")
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "lab")
	members(console2, secondMac, firstMac, nameless)
	reviewed = plan("adopt", fleetconfig.PlanMembers{Joining: []string{"EXAMPLE-PHONE-1"}, Leaving: []string{"EXAMPLE-MAC-2"}, LeavingUnidentified: 1}, "lab")
	must(apply(reviewed))
	if bound("lab") != console2 {
		t.Fatal("adoption moved the key to another group")
	}
	members(console2, firstMac, firstPhone)

	// Leaving a group out of Git keeps it. Only absent deletes it.
	static("environments/preprod")
	empty, err := planner.PlanGit(f.ctx)
	must(err)
	if len(empty.Plan.Entries) != 0 {
		t.Fatalf("omission planned %+v", empty.Plan.Entries)
	}
	members(console2, firstMac, firstPhone)
	static("environments/preprod", `{"apiVersion":"config.brewmdm.io/v2","kind":"StaticGroup","key":"lab","desiredState":"absent"}`)
	reviewed, err = planner.PlanGit(f.ctx)
	must(err)
	must(apply(reviewed))
	if n := count(`SELECT count(*) FROM device_groups WHERE id=$1`, console2); n != 0 {
		t.Fatal("absent did not delete the group")
	}

	// A console group that already has the profile is adopted with its
	// assignment in one plan, wherever its priority comes from. Each refusal on
	// the way names the next key to adopt, and both keep their identity.
	f.router = server.Config.Handler
	// cause reads the refusal a person sees, which the client leaves out.
	cause := func(adopt ...string) string {
		body := map[string]any{"source": "connection"}
		if len(adopt) > 0 {
			body["adopt"] = adopt
		}
		raw, err := json.Marshal(body)
		must(err)
		return f.post("plan", f.plan.Secret, "", raw, nil).Body.String()
	}
	profileID := uuid.MustParse(imported.ProfileID)
	adoptTogether := func(key, name, priority string) error {
		id := f.consoleGroup(name, firstMac)
		groupID := uuid.MustParse(id)
		if _, err := console.SetGroupPriority(f.ctx, f.owner, groupID, 30, "git-static-priority-"+key); err != nil {
			return err
		}
		existing, err := console.Create(f.ctx, f.owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: groupID, DisplayName: name + " Wi-Fi", LibraryProfileID: &profileID}, "git-static-console-"+key)
		if err != nil {
			return err
		}
		static("environments/preprod", group(key, name, priority, "EXAMPLE-MAC-1"))
		source.files["environments/preprod/profile-assignments.json"] = assignment(key+"-wifi", key)
		for _, step := range []struct {
			adopt []string
			offer string
		}{{nil, key}, {[]string{key}, key + "-wifi"}} {
			var failure fleetclient.APIError
			if _, err := planner.PlanGit(f.ctx, step.adopt...); !errors.As(err, &failure) || failure.AdoptableKeys != step.offer {
				return fmt.Errorf("a plan that adopts %q does not offer %s: %w: %s", step.adopt, step.offer, err, cause(step.adopt...))
			}
		}
		together, err := planner.PlanGit(f.ctx, key, key+"-wifi")
		if err != nil {
			return fmt.Errorf("adopting the group and its assignment together: %w: %s", err, cause(key, key+"-wifi"))
		}
		if entries := together.Plan.Entries; len(entries) != 2 || entries[0].Key != key || entries[0].Action != "adopt" || entries[1].Key != key+"-wifi" || entries[1].Action != "adopt" {
			return fmt.Errorf("adoption plan = %+v", entries)
		}
		if err := apply(together); err != nil {
			return fmt.Errorf("apply both adoptions: %w", err)
		}
		if n := count(`SELECT count(*) FROM fleet_config_resource_keys WHERE (resource_key,resource_class,resource_id) IN (($1::text,'group',$2::uuid),($1::text||'-wifi','profile_assignment',$3::uuid))`, key, id, existing.AssignmentID); n != 2 {
			return fmt.Errorf("%d of 2 keys name the console's own group and assignment", n)
		}
		members(id, firstMac)
		if entries := plan("noop", fleetconfig.PlanMembers{}).Plan.Entries; len(entries) != 2 || entries[1].Action != "noop" {
			return fmt.Errorf("plan after adoption = %+v", entries)
		}
		return nil
	}
	// The two cases are independent, so report both.
	if err := adoptTogether("design", "Design", `,"layerPriority":30`); err != nil {
		t.Errorf("priority in Git: %v", err)
	}
	if err := adoptTogether("workshop", "Workshop", ""); err != nil {
		t.Errorf("priority set in the console: %v", err)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE data::text LIKE '%EXAMPLE-%'`); n != 0 {
		t.Fatalf("%d audit events hold a serial number", n)
	}
}
