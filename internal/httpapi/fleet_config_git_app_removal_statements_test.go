package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

// statementTally counts the statements a pool sends. A batched statement
// counts as one, so moving a loop into a batch does not hide it.
type statementTally struct {
	mu     sync.Mutex
	counts map[string]int
}

func (l *statementTally) add(sql string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.counts == nil {
		l.counts = map[string]int{}
	}
	l.counts[strings.Join(strings.Fields(sql), " ")]++
}

func (l *statementTally) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	l.add(data.SQL)
	return ctx
}
func (*statementTally) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
func (*statementTally) TraceBatchStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceBatchStartData) context.Context {
	return ctx
}
func (l *statementTally) TraceBatchQuery(_ context.Context, _ *pgx.Conn, data pgx.TraceBatchQueryData) {
	l.add(data.SQL)
}
func (*statementTally) TraceBatchEnd(context.Context, *pgx.Conn, pgx.TraceBatchEndData) {}

// take returns the counts since the last take.
func (l *statementTally) take() map[string]int {
	l.mu.Lock()
	defer l.mu.Unlock()
	counts := l.counts
	l.counts = nil
	return counts
}

// A plan and an apply have a time limit, so what they ask the database must not
// grow with the devices that leave a group or with the apps those devices lose.
func TestGitDepartureStatementsDoNotGrowWithTheFleet(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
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
	apps := []struct{ adam, bundle string }{{"123456", "com.example.editor"}, {"234567", "com.example.notes"}}
	unit := uuid.New()
	exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-git-departure','{}')`, unit)
	for _, app := range apps {
		exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES($1,$2,clock_timestamp())`, app.adam, app.bundle)
	}
	// phone is an iPhone that has acknowledged the install of every app.
	phone := func(serial string, rights int) uuid.UUID {
		t.Helper()
		id, generation, channel := uuid.New(), uuid.New(), "git-departure-"+uuid.NewString()
		exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) VALUES($1,'iOS','18.4','ios','iPhone',$2,$3)`, channel, generation, serial)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rights)
		for position, app := range apps {
			command, queue := uuid.New(), uuid.New()
			exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,'InstallApplication','fixture',clock_timestamp()+interval '1 day')`, command, uuid.NewString())
			exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'acknowledged')`, queue, id, command, position+1)
			exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation) VALUES(gen_random_uuid(),$1,$2,'STDQ',$3,$4,$5,clock_timestamp(),$6)`, unit, app.adam, id, serial, queue, generation)
		}
		return id
	}

	tally := &statementTally{}
	config := f.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = tally
	pool, err := pgxpool.NewWithConfig(f.ctx, config)
	must(err)
	t.Cleanup(pool.Close)
	limits := fleetconfig.Limits{MaximumTargets: 100}
	reads, err := fleetconfig.NewService(pool, limits)
	must(err)
	writes, err := fleetconfig.NewApplyService(pool, limits, f.tokens, f.groups, f.brews, f.policy, audit.NewPostgresAppender())
	must(err)
	source := &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.Service = reads
		config.FleetConfig.gitTransport = source
		config.FleetConfigApply.Service = writes
	}))
	t.Cleanup(server.Close)
	planner, err := fleetclient.New(server.URL, f.plan.Secret, server.Client().Transport)
	must(err)
	applier, err := fleetclient.New(server.URL, f.apply.Secret, server.Client().Transport)
	must(err)
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}
	members := func(serials []string) {
		t.Helper()
		raw, err := json.Marshal([]any{map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": "studio", "desiredState": "present", "spec": map[string]any{"name": "Studio", "serialNumbers": serials}}})
		must(err)
		source.files["base/static-groups.json"] = string(raw)
	}
	plan := func() fleetclient.ReviewedPlan {
		t.Helper()
		reviewed, err := planner.PlanGit(f.ctx)
		must(err)
		if len(reviewed.Plan.Entries) != 1 || reviewed.Plan.Entries[0].Members == nil {
			t.Fatalf("plan = %+v", reviewed.Plan.Entries)
		}
		return reviewed
	}
	apply := func(reviewed fleetclient.ReviewedPlan, key string) {
		t.Helper()
		_, err := applier.Apply(f.ctx, reviewed, reviewed.Plan.PlanDigest, "git-departure-"+key)
		must(err)
	}

	assigned := false
	// departure puts this many phones in the group, takes them all out again and
	// returns the statements of the last plan and the last apply.
	departure := func(phones int) (planned, applied map[string]int) {
		t.Helper()
		ids, serials := make([]uuid.UUID, phones), make([]string, phones)
		for i := range phones {
			serials[i] = fmt.Sprintf("EXAMPLE-%d-OF-%d", i+1, phones)
			ids[i] = phone(serials[i], 8191)
		}
		// Two more phones leave with them and keep both apps: the server may not
		// remove an app from one, and cannot tell which Mac agent the other is.
		weak, unclear := fmt.Sprintf("EXAMPLE-RIGHTS-%d", phones), fmt.Sprintf("EXAMPLE-UNCLEAR-%d", phones)
		kept := map[string]uuid.UUID{weak: phone(weak, 1), unclear: phone(unclear, 8191)}
		members(append(slices.Clone(serials), weak, unclear))
		apply(plan(), fmt.Sprintf("join-%d", phones))
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,status,confidence,evidence,evidence_digest,evaluated_at)
 SELECT gen_random_uuid(),device_channel_id,'conflict','none','{}',sha256('correlation'::bytea),clock_timestamp() FROM mdm_enrolments WHERE id=$1`, kept[unclear])
		if !assigned {
			assigned = true
			for _, app := range apps {
				exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign)
 SELECT gen_random_uuid(),$1,$2,'STDQ',resource_id,$3,clock_timestamp(),true FROM fleet_config_resource_keys WHERE resource_key='studio' AND resource_class='group'`, unit, app.adam, f.owner.UserID)
			}
		}
		// The first phone also has the first app in its own right, so it keeps it.
		exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at) VALUES(gen_random_uuid(),$1,$2,'STDQ',$3,$4,clock_timestamp())`, unit, apps[0].adam, ids[0], f.owner.UserID)

		members([]string{})
		tally.take()
		reviewed := plan()
		planned = tally.take()
		want := []fleetconfig.PlanAppRemoval{{BundleIdentifier: apps[0].bundle, SerialNumbers: serials[1:]}, {BundleIdentifier: apps[1].bundle, SerialNumbers: serials}}
		if got := reviewed.Plan.Entries[0].Members.AppRemovals; !reflect.DeepEqual(got, want) {
			t.Fatalf("the plan for %d phones removes %+v, want %+v", phones, got, want)
		}
		apply(reviewed, fmt.Sprintf("leave-%d", phones))
		applied = tally.take()

		for serial, id := range kept {
			var asked int
			must(f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id WHERE q.enrolment_id=$1`, id).Scan(&asked))
			if asked != 0 {
				t.Errorf("%s was asked about %d apps, want none", serial, asked)
			}
		}
		// Each phone is asked about its own apps, at its next queue positions,
		// and each request is audited, linked to the token and published once.
		for i, id := range ids {
			lost := []string{apps[0].bundle, apps[1].bundle}
			if i == 0 {
				lost = lost[1:]
			}
			var bundles []string
			var first, last, facts int
			must(f.h.ApplicationPool().QueryRow(f.ctx, `SELECT array_agg(a.bundle_identifier ORDER BY q.queue_position),min(q.queue_position),max(q.queue_position),count(DISTINCT o.id)
 FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id AND q.state='queued' JOIN mdm_commands c ON c.id=q.command_id AND c.command_uuid=a.request_id::text AND c.request_type='ManagedApplicationList'
 JOIN mdm_enrolments e ON e.id=q.enrolment_id JOIN mdm_devices d ON d.device_channel_id=e.device_channel_id AND d.authentication_generation=a.authentication_generation
 JOIN audit_events event ON event.event_type='mdm.remote-operation.requested' AND event.subject_id=q.enrolment_id AND event.actor_user_id=$2 AND event.data->>'commandUuid'=c.command_uuid AND event.data->>'command'='RemoveApplication'
 JOIN api_agent_domain_events link ON link.event_id=event.id
 JOIN outbox_events o ON o.topic='audit.event-recorded' AND o.payload->>'auditEventId'=event.id::text
 WHERE q.enrolment_id=$1`, id, f.owner.UserID).Scan(&bundles, &first, &last, &facts))
			if !reflect.DeepEqual(bundles, lost) || first != len(apps)+1 || last != len(apps)+len(lost) || facts != len(lost) {
				t.Errorf("phone %d of %d: removals %v at positions %d to %d with %d published events, want %v from position %d", i+1, phones, bundles, first, last, facts, lost, len(apps)+1)
			}
		}
		return planned, applied
	}

	const few, many = 2, 6
	fewPlanned, fewApplied := departure(few)
	manyPlanned, manyApplied := departure(many)
	for _, step := range []struct {
		name      string
		few, many map[string]int
	}{{"plan", fewPlanned, manyPlanned}, {"apply", fewApplied, manyApplied}} {
		var before, after int
		grown := []string{}
		for sql, n := range step.many {
			after += n
			if n > step.few[sql] {
				grown = append(grown, fmt.Sprintf("%d to %d: %.90s", step.few[sql], n, sql))
			}
		}
		for _, n := range step.few {
			before += n
		}
		t.Logf("%s: %d statements for %d phones, %d for %d", step.name, before, few, after, many)
		if len(grown) > 0 {
			t.Errorf("the %s statements grow with the devices that leave, from %d to %d:\n%s", step.name, before, after, strings.Join(grown, "\n"))
		}
	}
}
