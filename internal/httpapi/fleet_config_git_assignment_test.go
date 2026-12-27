package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/micromdm/plist"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// One Git pin creates, moves, restores and adopts the console's own kind of
// assignment. Git then owns it, and a suspension or a console change after review
// makes the plan stale.
func TestGitConnectionPlanAppliesProfileAssignments(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	pool := f.h.ApplicationPool()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	validator, err := profiles.NewValidator(1 << 20)
	must(err)
	library, err := profiles.NewService(profiles.NewPostgresStore(pool, audit.NewPostgresAppender()), validator)
	must(err)
	console := layercompose.NewAuthoring(pool, validator, nil)

	const identifier = "com.example.git-wifi"
	file := func(name string) ([]byte, string) {
		t.Helper()
		raw, err := plist.Marshal(map[string]any{
			"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier,
			"PayloadUUID": uuid.NewString(), "PayloadDisplayName": name,
			"PayloadContent": []any{map[string]any{
				"PayloadType": "com.apple.wifi.managed", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload",
				"PayloadUUID": uuid.NewString(), "SSID_STR": name, "EncryptionType": "None",
			}},
		})
		must(err)
		sum := sha256.Sum256(raw)
		return raw, hex.EncodeToString(sum[:])
	}
	firstRaw, firstDigest := file("Office Wi-Fi")
	secondRaw, secondDigest := file("Office Wi-Fi 2")
	imported, err := library.Import(f.ctx, f.owner, firstRaw, "git-assignment-import-01")
	must(err)
	replaced, err := library.Replace(f.ctx, f.owner, imported.ProfileID, secondRaw, 1, true, "git-assignment-replace-01")
	must(err)
	first, second := uuid.MustParse(imported.ProfileID), uuid.MustParse(replaced.ProfileID)

	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	pin := func(key, group string, revision int, digest string) string {
		return fmt.Sprintf(`{"apiVersion":"config.brewmdm.io/v2","kind":"ProfileAssignment","key":%q,"desiredState":"present","spec":{"groupKey":%q,"payloadIdentifier":%q,"revision":%d,"contentDigest":%q}}`, key, group, identifier, revision, digest)
	}
	assign := func(pins ...string) {
		source.files["base/profile-assignments.json"] = "[" + strings.Join(pins, ",") + "]"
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
		_, err := pool.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
		must(err)
	}
	refused := func(err error, code, adoptable string) {
		t.Helper()
		var failure fleetclient.APIError
		if !errors.As(err, &failure) || failure.Code != code || failure.AdoptableKeys != adoptable {
			t.Fatalf("err=%v, want %s adoptable=%q", err, code, adoptable)
		}
	}
	plan := func(action string, adopt ...string) fleetclient.ReviewedPlan {
		t.Helper()
		reviewed, err := planner.PlanGit(f.ctx, adopt...)
		must(err)
		last := reviewed.Plan.Entries[len(reviewed.Plan.Entries)-1]
		if last.Kind != "ProfileAssignment" || last.Action != action {
			t.Fatalf("plan = %+v, want %s", reviewed.Plan.Entries, action)
		}
		return reviewed
	}
	applied := 0
	apply := func(reviewed fleetclient.ReviewedPlan) error {
		applied++
		_, err := applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, fmt.Sprintf("git-assignment-apply-%04d", applied))
		return err
	}
	type claim struct {
		id, profile uuid.UUID
		revision    int64
		state       string
	}
	current := func(key string) claim {
		t.Helper()
		var c claim
		var profile *uuid.UUID
		must(pool.QueryRow(f.ctx, `SELECT a.id,a.current_revision,r.state,r.profile_id FROM fleet_config_resource_keys k
JOIN fleet_config_resource_ownership o USING(resource_key)
JOIN mdm_layer_assignments a ON a.id=k.resource_id
JOIN mdm_layer_assignment_revisions r ON (r.assignment_id,r.revision)=(a.id,a.current_revision)
WHERE k.resource_key=$1 AND k.resource_class='profile_assignment'`, key).Scan(&c.id, &c.revision, &c.state, &profile))
		if profile != nil {
			c.profile = *profile
		}
		return c
	}
	count := func(query string, args ...any) int {
		t.Helper()
		var n int
		must(pool.QueryRow(f.ctx, query, args...).Scan(&n))
		return n
	}

	// A pin needs a group key bound here and a layer priority.
	assign(pin("office-wifi", "office", 1, firstDigest))
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "")
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"design", "office"}},
		applyResource{"StaticGroup", "design", map[string]any{"name": "Design", "members": []string{}}},
		applyResource{"StaticGroup", "office", map[string]any{"name": "Office", "members": []string{}}})
	if response := f.post("apply", f.apply.Secret, "git-assignment-groups-01", applyBody(bundle, f.planOf(bundle)), nil); response.Code != http.StatusOK {
		t.Fatalf("bind groups = %d %s", response.Code, response.Body)
	}
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "")
	groups := map[string]uuid.UUID{}
	for _, key := range []string{"design", "office"} {
		var id uuid.UUID
		must(pool.QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key=$1`, key).Scan(&id))
		_, err := console.SetGroupPriority(f.ctx, f.owner, id, 10, "git-assignment-priority-"+key)
		must(err)
		groups[key] = id
	}

	// Different bytes under the same number are not the pinned revision.
	assign(pin("office-wifi", "office", 1, secondDigest))
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "")

	assign(pin("office-wifi", "office", 1, firstDigest))
	reviewed := plan("create")
	if n := count(`SELECT count(*) FROM mdm_layer_assignments`); n != 0 {
		t.Fatalf("planning wrote %d assignments", n)
	}
	must(apply(reviewed))
	created := current("office-wifi")
	if created.profile != first || created.revision != 1 || created.state != "claim" {
		t.Fatalf("created = %+v", created)
	}
	if n := count(`SELECT count(*) FROM mdm_layer_assignment_revisions r JOIN api_token_audit_events e ON e.id=r.agent_use_id
WHERE r.assignment_id=$1 AND r.actor_session_id IS NULL AND r.actor_user_id=$2 AND e.operation='use' AND e.actor_token_id=$3`, created.id, f.owner.UserID, f.apply.Token.ID); n != 1 {
		t.Fatal("the revision is not attributed to the apply token's use")
	}
	if n := count(`SELECT count(*) FROM mdm_layer_triggers WHERE assignment_id=$1 AND group_id=$2`, created.id, groups["office"]); n != 1 {
		t.Fatalf("queued %d deliveries, want one", n)
	}
	plan("noop")

	// Git owns the assignment until an Owner suspends that, so the console can
	// neither move nor remove it, one at a time or with the whole profile.
	ownership := func(state, drift string) {
		t.Helper()
		page, err := console.ListGroupAssignments(f.ctx, f.owner, "", 10)
		must(err)
		if len(page.Items) != 1 || page.Items[0].Ownership == nil || page.Items[0].Ownership.State != state || page.Items[0].Ownership.Drift != drift || page.Items[0].Ownership.ResourceKey != "office-wifi" {
			t.Fatalf("listed ownership = %+v, want %s %s", page.Items, state, drift)
		}
	}
	ownership("code-owned", "in-sync")
	retract := layercompose.RevisionInput{State: "retracted", ExpectedRevision: 1}
	refuseOwned := func(err error) {
		t.Helper()
		var conflict *codeownership.Conflict
		if !errors.As(err, &conflict) || conflict.ResourceKey != "office-wifi" || conflict.SourceRevision != source.commit {
			t.Fatalf("console change to an owned assignment: %v", err)
		}
	}
	t.Run("form save preserves Git pin", func(t *testing.T) {
		router, _ := buildFullProfileScopeRouter(t, pool)
		operator := seedProfileScopeActor(f.ctx, t, f.h, "operator", nil)
		scopeActorToGroups(f.ctx, t, pool, f.owner.UserID, operator, groups["design"], groups["office"])
		body := fmt.Sprintf(`{"expectedRevision":2,"settings":{"displayName":"Revised Wi-Fi","payloadType":"com.apple.wifi.managed","payload":{"SSID_STR":"Revised Wi-Fi","EncryptionType":"None"}},"reinstall":false,"groupIds":[%q,%q],"copy":false}`, groups["design"].String(), groups["office"].String())
		result := sendProfileScopeHTTP(router, operator, http.MethodPost, "/api/v1/mdm/profiles/library/"+second.String()+"/form-revisions", body)
		var conflict codeownership.Conflict
		if result.Code != http.StatusConflict || json.Unmarshal(result.Body.Bytes(), &conflict) != nil || conflict.Code != "code-owned" || conflict.ResourceKey != "office-wifi" || conflict.SourceRevision != source.commit {
			t.Errorf("form save = %d %s, want Git ownership conflict", result.Code, result.Body)
		}
		if got := current("office-wifi"); got != created {
			t.Errorf("form save changed the pin: %+v", got)
		}
		for query, want := range map[string]int{
			`SELECT count(*) FROM mdm_profiles`:                               2,
			`SELECT count(*) FROM mdm_profile_library_revisions`:              2,
			`SELECT count(*) FROM mdm_layer_assignments`:                      1,
			`SELECT count(*) FROM mdm_layer_assignment_revisions`:             1,
			`SELECT count(*) FROM mdm_layer_triggers WHERE kind='assignment'`: 1,
		} {
			if got := count(query); got != want {
				t.Errorf("after refused form save: %s = %d, want %d", query, got, want)
			}
		}
	})
	_, err = console.Revise(f.ctx, f.owner, created.id, retract, "git-assignment-owned-01")
	refuseOwned(err)
	_, err = console.Revise(f.ctx, f.owner, created.id, layercompose.RevisionInput{State: "claim", ExpectedRevision: 1, LibraryProfileID: &second}, "git-assignment-owned-02")
	refuseOwned(err)
	refuseOwned(store.WithTx(f.ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
		return console.RetractClaimsTx(f.ctx, tx, nil, f.owner, []layercompose.ClaimRetraction{{Assignment: created.id, Key: "git-assignment-owned-03"}})
	}))
	if got := current("office-wifi"); got.revision != 1 || got.state != "claim" {
		t.Fatalf("a refused change wrote %+v", got)
	}

	// Suspending makes a reviewed plan stale, before anything else changes.
	assign(pin("office-wifi", "office", 2, secondDigest))
	reviewed = plan("update")
	suspended, err := codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "profile_assignment", ResourceID: created.id.String(), Reason: "Wi-Fi outage"})
	must(err)
	if suspended.State != "suspended" || suspended.ResourceKey != "office-wifi" {
		t.Fatalf("suspended = %+v", suspended)
	}
	ownership("suspended", "suspended")
	refused(apply(reviewed), "stale-plan", "")

	// The console removes the assignment after the move was reviewed again.
	reviewed = plan("update")
	_, err = console.Revise(f.ctx, f.owner, created.id, retract, "git-assignment-retract-01")
	must(err)
	refused(apply(reviewed), "stale-plan", "")
	if got := current("office-wifi"); got.state != "retracted" || got.revision != 2 {
		t.Fatalf("a stale plan wrote %+v", got)
	}
	must(apply(plan("update")))
	if got := current("office-wifi"); got.id != created.id || got.profile != second || got.revision != 3 || got.state != "claim" {
		t.Fatalf("moved = %+v", got)
	}
	ownership("code-owned", "in-sync")
	// A retry of the console's earlier removal must not read as still in force.
	_, err = console.Revise(f.ctx, f.owner, created.id, retract, "git-assignment-retract-01")
	refuseOwned(err)

	// An existing console assignment is adopted by choice, and keeps its identity.
	existing, err := console.Create(f.ctx, f.owner, layercompose.AssignmentInput{SelectorKind: "group", GroupID: groups["design"], DisplayName: "Design Wi-Fi", LibraryProfileID: &first}, "git-assignment-console-01")
	must(err)
	// A console change during an apply that adopts it as it is stops the apply.
	assign(pin("design-wifi", "design", 1, firstDigest), pin("office-wifi", "office", 2, secondDigest))
	reviewed, err = planner.PlanGit(f.ctx, "design-wifi")
	must(err)
	revise := func(expected int64, profile uuid.UUID, key string) {
		t.Helper()
		_, err := console.Revise(f.ctx, f.owner, existing.AssignmentID, layercompose.RevisionInput{State: "claim", ExpectedRevision: expected, LibraryProfileID: &profile}, key)
		must(err)
	}
	refused(f.whileApplying(func() error { return apply(reviewed) }, func(func(string)) { revise(1, second, "git-assignment-during-01") }), "apply-conflict", "")
	revise(2, first, "git-assignment-during-02")

	assign(pin("design-wifi", "design", 2, secondDigest), pin("office-wifi", "office", 2, secondDigest))
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "design-wifi")
	reviewed, err = planner.PlanGit(f.ctx, "design-wifi")
	must(err)
	if entries := reviewed.Plan.Entries; len(entries) != 2 || entries[0].Key != "design-wifi" || entries[0].Action != "adopt" || entries[1].Action != "noop" {
		t.Fatalf("adoption plan = %+v", entries)
	}
	must(apply(reviewed))
	if got := current("design-wifi"); got.id != existing.AssignmentID || got.profile != second || got.revision != 4 {
		t.Fatalf("adopted = %+v, want %s", got, existing.AssignmentID)
	}

	// A key never moves to another group, and omission removes nothing.
	assign(pin("office-wifi", "design", 2, secondDigest))
	_, err = planner.PlanGit(f.ctx)
	refused(err, "unrepresentable-resource", "")
	assign()
	empty, err := planner.PlanGit(f.ctx)
	must(err)
	if len(empty.Plan.Entries) != 0 || current("office-wifi").state != "claim" {
		t.Fatalf("omission planned %+v", empty.Plan.Entries)
	}
	if n := count(`SELECT count(*) FROM audit_events WHERE event_type='fleet-config.resource.applied' AND data->>'kind'='ProfileAssignment'`); n != 3 {
		t.Fatalf("audited %d assignment changes, want create, update and adopt", n)
	}

	// The same kind round-trips through a partial export, never a complete one.
	for scope, want := range map[string]int{`{"mode":"partial","kinds":["ProfileAssignment"]}`: 2, `{"mode":"complete"}`: 0} {
		response := f.post("export", f.export.Secret, "", []byte(`{"sourceRevision":"0123456789abcdef0123456789abcdef01234567","scope":`+scope+`}`), nil)
		var export fleetconfig.ExportResponse
		if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &export) != nil {
			t.Fatalf("export %s = %d %s", scope, response.Code, response.Body)
		}
		found := 0
		for _, exported := range export.Files {
			if strings.HasPrefix(exported.Path, "resources/profile-assignments/") {
				found++
			}
		}
		if found != want {
			t.Fatalf("export %s has %d assignments, want %d", scope, found, want)
		}
	}
}
