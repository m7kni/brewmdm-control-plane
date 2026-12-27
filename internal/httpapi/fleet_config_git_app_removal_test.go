package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
)

// A device that leaves a group through Git loses the group's app exactly as it
// does when the same person takes it out in the console. The plan names the app
// and the device first, and a priority set in Git is read-only elsewhere.
func TestGitApplyRemovesAppsFromLeavingDevices(t *testing.T) {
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
		_, err := f.h.MigrationPool().Exec(f.ctx, query, args...)
		must(err)
	}
	const adam, bundle = "123456", "com.example.studio-app"
	unit := uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-git-removal','{}')`, unit)
	exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, adam, bundle)
	queue := command.NewPostgresQueue(pool)
	phone := func(serial string) uuid.UUID {
		t.Helper()
		id, channel := uuid.New(), "git-removal-"+uuid.NewString()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPhone',$2,$3)`, channel, uuid.New(), serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
		must(pgx.BeginFunc(f.ctx, pool, func(tx pgx.Tx) error {
			scope, err := mdm.LockTargetMutationScope(f.ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
			if err != nil {
				return err
			}
			queueID, err := command.QueueManagedAppInstall(f.ctx, tx, scope, id, json.RawMessage(`{"iTunesStoreID":123456}`), time.Now().UTC())
			if err != nil {
				return err
			}
			_, err = tx.Exec(f.ctx, `INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation)
 SELECT gen_random_uuid(),$1,$2,'STDQ',$3,$4,$5,clock_timestamp(),authentication_generation FROM mdm_devices WHERE device_channel_id=$6`, unit, adam, id, serial, queueID, channel)
			return err
		}))
		reply, err := queue.ReportAndNext(f.ctx, id, command.Result{Status: "Idle"})
		must(err)
		if reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
			t.Fatalf("install fixture command = %+v", reply.Command)
		}
		_, err = queue.ReportAndNext(f.ctx, id, command.Result{Status: "Acknowledged", CommandUUID: reply.Command.UUID})
		must(err)
		return id
	}
	leaver, moved, kept, twin := phone("EXAMPLE-PHONE-1"), phone("EXAMPLE-PHONE-2"), phone("EXAMPLE-PHONE-3"), phone("EXAMPLE-PHONE-4")
	assign := func(group string) {
		t.Helper()
		exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES(gen_random_uuid(),$1,$2,'STDQ',$3,$4,clock_timestamp(),true)`, unit, adam, group, f.owner.UserID)
	}
	consoleGroup := func(name string, member uuid.UUID) string {
		t.Helper()
		created, err := f.groups.Create(f.ctx, groups.CreateInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Name: name, EndpointIDs: []string{}, EnrolmentIDs: []string{member.String()}, IdempotencyDigest: digestOf("create " + name), RequestFingerprint: digestOf("fingerprint " + name)})
		must(err)
		assign(created.Group.ID)
		return created.Group.ID
	}
	console := layercompose.NewAuthoring(pool, nil, nil)
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	static := func(studio, lab []string) {
		t.Helper()
		raw, err := json.Marshal([]any{
			map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": "lab", "desiredState": "present", "spec": map[string]any{"name": "Lab", "serialNumbers": lab}},
			map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": "studio", "desiredState": "present", "spec": map[string]any{"name": "Studio", "layerPriority": 20, "serialNumbers": studio}},
		})
		must(err)
		source.files["base/static-groups.json"] = string(raw)
	}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = source
		config.FleetConfigApply.Service.UseProfileAssignments(console)
	}))
	t.Cleanup(server.Close)
	planner, err := fleetclient.New(server.URL, f.plan.Secret, server.Client().Transport)
	must(err)
	applier, err := fleetclient.New(server.URL, f.apply.Secret, server.Client().Transport)
	must(err)
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}
	// plan returns the app removals of the lab and studio groups, as JSON.
	plan := func() (fleetclient.ReviewedPlan, []string) {
		t.Helper()
		reviewed, err := planner.PlanGit(f.ctx)
		must(err)
		entries := reviewed.Plan.Entries
		if len(entries) != 2 || entries[0].Key != "lab" || entries[1].Key != "studio" || entries[0].Members == nil || entries[1].Members == nil {
			t.Fatalf("plan = %+v", entries)
		}
		shown := []string{}
		for _, entry := range entries {
			var members struct {
				AppRemovals json.RawMessage `json:"appRemovals"`
			}
			raw, err := json.Marshal(entry.Members)
			must(err)
			must(json.Unmarshal(raw, &members))
			shown = append(shown, string(members.AppRemovals))
		}
		return reviewed, shown
	}
	apply := func(reviewed fleetclient.ReviewedPlan, key string) error {
		_, err := applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-removal-apply-"+key)
		return err
	}
	// removals counts the uninstall checks for a device that name this person.
	removals := func(enrolment uuid.UUID) int {
		t.Helper()
		var n int
		must(pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id JOIN mdm_commands c ON c.id=q.command_id
JOIN audit_events e ON e.event_type='mdm.remote-operation.requested' AND e.subject_id=q.enrolment_id AND e.data->>'commandUuid'=c.command_uuid AND e.data->>'command'='RemoveApplication'
WHERE q.enrolment_id=$1 AND a.bundle_identifier=$2 AND e.actor_user_id=$3`, enrolment, bundle, f.owner.UserID).Scan(&n))
		return n
	}

	static([]string{"EXAMPLE-PHONE-1", "EXAMPLE-PHONE-2", "EXAMPLE-PHONE-3"}, []string{})
	created, _ := plan()
	must(apply(created, "create"))
	bound := func(key string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		must(pool.QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key=$1 AND resource_class='group'`, key).Scan(&id))
		return id
	}
	studio, lab := bound("studio"), bound("lab")
	assign(studio.String())
	assign(lab.String())
	consoleGroup("Other", kept)
	twinGroup := consoleGroup("Console twin", twin)

	// Every phone leaves the group. One joins another planned group that gives
	// it the app, and one is in a console group that does.
	static([]string{}, []string{"EXAMPLE-PHONE-2"})
	reviewed, shown := plan()
	if want := []string{"", fmt.Sprintf(`[{"bundleIdentifier":%q,"serialNumbers":["EXAMPLE-PHONE-1"]}]`, bundle)}; !slices.Equal(shown, want) {
		t.Errorf("the plan shows app removals %q, want %q", shown, want)
	}
	var printed bytes.Buffer
	must(fleetclient.HumanPlan(&printed, reviewed.Plan))
	if line := fmt.Sprintf("  remove-app %q from %q", bundle, "EXAMPLE-PHONE-1"); !strings.Contains(printed.String(), line) {
		t.Errorf("the command line does not show %s:\n%s", line, printed.String())
	}
	if !strings.Contains(printed.String(), "does not list apps that a dynamic group may remove later") {
		t.Errorf("the command line does not say what the plan leaves out:\n%s", printed.String())
	}
	if n := removals(leaver); n != 0 {
		t.Fatalf("%d removals before any apply", n)
	}
	must(apply(reviewed, "leave"))
	_, err = f.groups.ReviseAt(f.ctx, groups.ReviseInput{UserID: f.owner.UserID, SessionID: f.owner.ID, GroupID: twinGroup, Name: "Console twin", EndpointIDs: []string{}, EnrolmentIDs: []string{}, IdempotencyDigest: digestOf("twin"), RequestFingerprint: digestOf("twin fingerprint")}, 1)
	must(err)
	if git, byConsole := removals(leaver), removals(twin); git != 1 || byConsole != 1 {
		t.Errorf("Git queued %d removals and the console %d, want one each", git, byConsole)
	}
	// The audit event leads to the token, the receipt and the reviewed plan.
	attributed := func(enrolment uuid.UUID) int {
		t.Helper()
		var n int
		must(pool.QueryRow(f.ctx, `SELECT count(DISTINCT e.id) FROM audit_events e
JOIN api_agent_domain_events link ON link.event_id=e.id
JOIN api_token_audit_events used ON used.id=link.use_event_id
JOIN api_agent_domain_events other ON other.use_event_id=link.use_event_id
JOIN audit_events applied ON applied.id=other.event_id AND applied.event_type='fleet-config.resource.applied'
JOIN fleet_config_apply_receipts receipt ON receipt.id::text=applied.data->>'receiptId' AND receipt.token_id=used.actor_token_id
WHERE e.event_type='mdm.remote-operation.requested' AND e.subject_id=$1 AND receipt.plan_digest=decode($2,'hex')`, enrolment, reviewed.Plan.PlanDigest).Scan(&n))
		return n
	}
	if git, byConsole := attributed(leaver), attributed(twin); git != 1 || byConsole != 0 {
		t.Errorf("%d Git and %d console removals name the token and plan, want 1 and 0", git, byConsole)
	}
	if removals(moved) != 0 || removals(kept) != 0 {
		t.Error("a device that still gets the app lost it")
	}
	if _, shown = plan(); !slices.Equal(shown, []string{"", ""}) {
		t.Errorf("the applied removals are planned again: %q", shown)
	}

	// A plan whose removals no longer hold is not applied.
	static([]string{}, []string{})
	reviewed, _ = plan()
	exec(`UPDATE mdm_apps_books_group_assignments SET remove_on_unassign=false WHERE group_id=$1`, lab)
	var refusal fleetclient.APIError
	if err := apply(reviewed, "stale"); !errors.As(err, &refusal) || refusal.Code != "stale-plan" {
		t.Errorf("apply after the assignment changed: %v", err)
	}
	if n := removals(moved); n != 0 {
		t.Errorf("a refused plan queued %d removals", n)
	}

	// Removing an app also needs the token owner's current authority over every
	// device. The same reviewed plan applies once that is back, so nothing else
	// refused it.
	exec(`UPDATE mdm_apps_books_group_assignments SET remove_on_unassign=true WHERE group_id=$1`, lab)
	reviewed, _ = plan()
	admin := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Admin)
	minted, err := f.tokens.Mint(f.ctx, admin, apitoken.MintInput{Name: "admin apply", Scopes: []apitoken.Scope{apitoken.FleetConfigApply}, ExpiresAt: time.Now().Add(time.Hour)})
	must(err)
	byAdmin, err := fleetclient.New(server.URL, minted.Secret, server.Client().Transport)
	must(err)
	applyAs := func(key string) error {
		_, err := byAdmin.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-removal-admin-"+key)
		return err
	}
	checks := func() int {
		t.Helper()
		var n int
		must(pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id WHERE q.enrolment_id=$1`, moved).Scan(&n))
		return n
	}
	// An Admin cannot retain the preset and take a group limit. The same
	// token must also stop working after a move to a limited Operator.
	var constraint *pgconn.PgError
	if _, err := pool.Exec(f.ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, admin.UserID, f.owner.UserID); !errors.As(err, &constraint) || constraint.Code != "23514" {
		t.Fatalf("limited Admin = %v, want check violation", err)
	}
	exec(`UPDATE access_assignments SET role='operator',limited=true,set_by_user_id=$2,set_at=clock_timestamp() WHERE user_id=$1`, admin.UserID, f.owner.UserID)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, admin.UserID, lab)
	if err := applyAs("limited-01"); !errors.As(err, &refusal) || refusal.Status != http.StatusForbidden {
		t.Errorf("apply for an Operator limited to the group: %v, want 403", err)
	}
	if n := checks(); n != 0 {
		t.Errorf("the refused apply queued %d removals", n)
	}
	// Every role that can apply can also remove apps today, so the second check
	// is called directly. Moved still has the app from the group, so an
	// accepted call leaves that removal out and says so.
	queueAs := func(user uuid.UUID) (skipped int, err error) {
		t.Helper()
		tx, err := pool.Begin(f.ctx)
		must(err)
		defer func() { _ = tx.Rollback(f.ctx) }()
		exits := []appsbooks.StaticGroupExit{{Enrolment: moved, Bundle: bundle}}
		scope, err := appsbooks.LockStaticGroupExits(f.ctx, tx, exits)
		must(err)
		return appsbooks.QueueStaticGroupExits(f.ctx, tx, scope, user, exits)
	}
	operator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	if _, err := queueAs(uuid.MustParse(operator.UserID)); !errors.Is(err, appsbooks.ErrAssignmentForbidden) {
		t.Errorf("removal for a role that cannot remove apps: %v, want a refusal", err)
	}
	if skipped, err := queueAs(uuid.MustParse(f.owner.UserID)); err != nil || skipped != 1 {
		t.Errorf("removal of an app the device still gets: skipped %d, %v, want 1", skipped, err)
	}
	exec(`WITH restored AS (UPDATE access_assignments SET role='admin',custom_role_id=NULL,limited=false,set_by_user_id=NULL,set_at=NULL WHERE user_id=$1 RETURNING id)
		DELETE FROM access_assignment_groups WHERE assignment_id IN (SELECT id FROM restored)`, admin.UserID)
	if err := applyAs("allowed-01"); err != nil {
		t.Errorf("apply for an Admin with every device: %v", err)
	}
	if n := checks(); n != 1 {
		t.Errorf("the allowed apply queued %d removals, want one", n)
	}

	// Only the priority that Git sets is read-only, and suspension lifts that.
	setInGit := func(group uuid.UUID, want bool) {
		t.Helper()
		read, err := console.ReadGroupPriority(f.ctx, f.owner, group)
		must(err)
		raw, err := json.Marshal(read)
		must(err)
		if !strings.Contains(string(raw), fmt.Sprintf(`"setInGit":%t`, want)) {
			t.Errorf("priority = %s, want setInGit %t", raw, want)
		}
	}
	var conflict *codeownership.Conflict
	if _, err := console.SetGroupPriority(f.ctx, f.owner, studio, 30, "git-removal-priority-01"); !errors.As(err, &conflict) || conflict.ResourceKey != "studio" {
		t.Errorf("a change to the priority Git sets: %v", err)
	}
	setInGit(studio, true)
	setInGit(lab, false)
	_, err = console.SetGroupPriority(f.ctx, f.owner, lab, 30, "git-removal-priority-02")
	must(err)
	_, err = codeownership.NewService(pool).Suspend(f.ctx, codeownership.SuspendInput{UserID: f.owner.UserID, SessionID: f.owner.ID, Class: "group", ResourceID: studio.String(), Reason: "Studio emergency"})
	must(err)
	setInGit(studio, false)
	_, err = console.SetGroupPriority(f.ctx, f.owner, studio, 30, "git-removal-priority-03")
	must(err)
	var leaked int
	must(pool.QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE data::text LIKE '%EXAMPLE-%'`).Scan(&leaked))
	if leaked != 0 {
		t.Fatalf("%d audit events hold a serial number", leaked)
	}
}
