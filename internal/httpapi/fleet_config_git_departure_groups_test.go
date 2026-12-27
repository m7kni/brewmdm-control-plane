package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appsbooks"
)

// gitDeparture is a fleet of iPhones in static groups that Git owns. Every
// phone has installed two apps, and leaving its group removes both.
type gitDeparture struct {
	*fleetApplyFixture
	t                *testing.T
	phones, perGroup int
	source           *gitGroupsSource
	server           *httptest.Server
	planner, applier *fleetclient.Client
	tally            *statementTally
}

func newGitDeparture(t *testing.T, phones, perGroup int) *gitDeparture {
	t.Helper()
	d := &gitDeparture{fleetApplyFixture: newFleetApplyFixture(t), t: t, phones: phones, perGroup: perGroup, tally: &statementTally{},
		source: &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]"}}}
	unit := uuid.New()
	d.exec(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,'fixture-git-departure','{"id":"fixture","metadata":"fixture","name":"fixture"}')`, unit)
	d.exec(`INSERT INTO mdm_apps_books_asset_bundles(adam_id,bundle_identifier,verified_at) VALUES('123456','com.example.editor',clock_timestamp()),('234567','com.example.notes',clock_timestamp())`)
	// Each phone has acknowledged the install of both apps.
	d.exec(`CREATE TABLE fixture_phone AS SELECT 'EXAMPLE'||i AS serial,'git-departure-'||i AS channel,gen_random_uuid() AS id,gen_random_uuid() AS generation FROM generate_series(1,$1::int) AS i`, phones)
	d.exec(`CREATE TABLE fixture_install AS SELECT phone.*,app.adam,app.position,gen_random_uuid() AS command,gen_random_uuid() AS queue FROM fixture_phone AS phone CROSS JOIN (VALUES ('123456',1),('234567',2)) AS app(adam,position)`)
	d.exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) SELECT channel,'iOS','18.4','ios','iPhone',generation,serial FROM fixture_phone`)
	d.exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) SELECT id,channel,channel,'device',true,1,'fixture.topic','fixture-magic','aa',true FROM fixture_phone`)
	d.exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,8191 FROM fixture_phone`)
	d.exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) SELECT command,gen_random_uuid()::text,'InstallApplication','fixture',clock_timestamp()+interval '1 day' FROM fixture_install`)
	d.exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT queue,id,command,position,'acknowledged' FROM fixture_install`)
	d.exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation) SELECT gen_random_uuid(),$1,adam,'STDQ',id,serial,queue,clock_timestamp(),generation FROM fixture_install`, unit)
	d.exec(`ANALYZE`)

	config := d.h.ApplicationPool().Config()
	config.ConnConfig.Tracer = d.tally
	pool, err := pgxpool.NewWithConfig(d.ctx, config)
	d.must(err)
	t.Cleanup(pool.Close)
	display, err := adminapi.LimitsV1()
	d.must(err)
	limits := fleetconfig.Limits{MaximumTargets: perGroup}
	reads, err := fleetconfig.NewService(pool, limits)
	d.must(err)
	writer := groups.NewService(pool, groups.Limits{PageItems: 50, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, NameUTF8Bytes: display.DeviceGroupNameUTF8Bytes, DescriptionUTF8Bytes: display.DeviceGroupDescriptionUTF8Bytes, MaximumTargets: uint64(perGroup)}) // #nosec G115 -- the tests pass small positive sizes.
	writes, err := fleetconfig.NewApplyService(pool, limits, d.tokens, writer, d.brews, d.policy, audit.NewPostgresAppender())
	d.must(err)
	store, err := appsbooks.NewCatalogueService(pool, display)
	d.must(err)
	writes.UseAppStoreAssignments(store)
	d.server = httptest.NewTLSServer(d.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.Service = reads
		config.FleetConfig.gitTransport = d.source
		config.FleetConfigApply.Service = writes
	}))
	t.Cleanup(d.server.Close)
	d.planner, err = fleetclient.New(d.server.URL, d.plan.Secret, d.server.Client().Transport)
	d.must(err)
	d.applier, err = fleetclient.New(d.server.URL, d.apply.Secret, d.server.Client().Transport)
	d.must(err)
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		d.exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, d.owner.UserID, uuid.New())
	}

	d.leave(0)
	d.applyGit("join")
	d.exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign)
 SELECT gen_random_uuid(),$1,adam,'STDQ',resource_id,$2,clock_timestamp(),true FROM fleet_config_resource_keys CROSS JOIN (VALUES ('123456'),('234567')) AS app(adam) WHERE resource_class='group'`, unit, d.owner.UserID)
	return d
}

func (d *gitDeparture) must(err error) {
	d.t.Helper()
	if err != nil {
		d.t.Fatal(err)
	}
}

func (d *gitDeparture) exec(query string, args ...any) {
	d.t.Helper()
	_, err := d.h.MigrationPool().Exec(d.ctx, query, args...)
	d.must(err)
}

// leave writes files that keep every phone in its group but the first few.
func (d *gitDeparture) leave(leaving int) {
	d.t.Helper()
	list := []any{}
	for first := 1; first <= d.phones; first += d.perGroup {
		serials := []string{}
		for phone := max(first, leaving+1); phone < min(first+d.perGroup, d.phones+1); phone++ {
			serials = append(serials, fmt.Sprintf("EXAMPLE%d", phone))
		}
		list = append(list, map[string]any{"apiVersion": "config.brewmdm.io/v2", "kind": "StaticGroup", "key": fmt.Sprintf("studio-%d", first), "desiredState": "present", "spec": map[string]any{"name": fmt.Sprintf("Studio %d", first), "serialNumbers": serials}})
	}
	raw, err := json.Marshal(list)
	d.must(err)
	d.source.files["base/static-groups.json"] = string(raw)
}

func planRemovals(plan fleetclient.ReviewedPlan) (removals int) {
	for _, entry := range plan.Plan.Entries {
		if entry.Members != nil {
			for _, removal := range entry.Members.AppRemovals {
				removals += len(removal.SerialNumbers)
			}
		}
	}
	return removals
}

// deviceReads returns how many sets of devices were read since the last call.
func (d *gitDeparture) deviceReads() (reads int) {
	for sql, count := range d.tally.take() {
		if strings.HasPrefix(sql, "WITH") && strings.Contains(sql, "JOIN mdm_devices") {
			reads += count
		}
	}
	return reads
}

// applyGit plans and applies the files. It returns how often each step read the
// devices, and the apps the plan takes off them.
func (d *gitDeparture) applyGit(key string) (planned, applied, removals int) {
	d.t.Helper()
	d.tally.take()
	planStart := time.Now()
	reviewed, err := d.planner.PlanGit(d.ctx)
	planElapsed := time.Since(planStart)
	d.t.Logf("Git %s: plan elapsed=%s", key, planElapsed)
	d.must(err)
	planned, removals = d.deviceReads(), planRemovals(reviewed)
	applyStart := time.Now()
	_, err = d.applier.Apply(d.ctx, reviewed, reviewed.Plan.PlanDigest, "git-departure-"+key)
	applyElapsed := time.Since(applyStart)
	d.t.Logf("Git %s: apply elapsed=%s (%d planned app removals)", key, applyElapsed, removals)
	d.must(err)
	return planned, d.deviceReads(), removals
}

func (d *gitDeparture) requireQueuedRemovals(want int) {
	d.t.Helper()
	var queued int
	d.must(d.h.ApplicationPool().QueryRow(d.ctx, `SELECT count(DISTINCT (q.enrolment_id,a.bundle_identifier)) FROM mdm_managed_app_removal_checks a JOIN mdm_enrolment_queue q ON q.id=a.queue_id`).Scan(&queued))
	if queued != want {
		d.t.Errorf("%d app removals were queued, want %d", queued, want)
	}
}

// Matching serial numbers reads every device in the fleet. A plan names up to
// 256 groups and has a time limit, so it must not read the fleet for each one.
func TestGitDepartureReadsTheFleetOnceForEveryGroup(t *testing.T) {
	t.Parallel()
	const phones = 5
	d := newGitDeparture(t, phones, 1)
	d.leave(1)
	onePlanned, oneApplied, one := d.applyGit("one")
	d.leave(phones)
	restPlanned, restApplied, rest := d.applyGit("rest")
	if one != 2 || rest != 2*(phones-1) {
		t.Fatalf("the plans make %d and then %d app removals, want 2 and %d", one, rest, 2*(phones-1))
	}
	d.requireQueuedRemovals(2 * phones)
	// A plan reads the devices once to match serials and once for their apps.
	if onePlanned != 2 || restPlanned != onePlanned || restApplied > oneApplied {
		t.Errorf("one group leaving read the devices %d times to plan and %d to apply, and %d groups %d and %d: want 2 to plan and no growth", onePlanned, oneApplied, phones-1, restPlanned, restApplied)
	}
}

// Apply writes several rows for each app it takes off a device, in one
// transaction with a time limit. A plan that is too large for that is refused
// with a reason, and the largest one that is allowed does apply.
func TestGitDepartureRefusesMoreAppRemovalsThanOneApplyCanMake(t *testing.T) {
	t.Parallel()
	// planAppRemovals in api/fleet-config-limits.v1.json, which the Git guide also states.
	const limit = 10000
	const phones = limit/2 + 1
	d := newGitDeparture(t, phones, 256)

	d.leave(phones)
	request, err := http.NewRequestWithContext(d.ctx, http.MethodPost, d.server.URL+"/api/v1/fleet-config/plan", strings.NewReader(`{"source":"connection"}`))
	d.must(err)
	request.Header.Set("Authorization", "Bearer "+d.plan.Secret)
	request.Header.Set("Content-Type", "application/json")
	response, err := d.server.Client().Do(request)
	d.must(err)
	defer func() { _ = response.Body.Close() }()
	var refusal struct{ Error, Cause string }
	d.must(json.NewDecoder(response.Body).Decode(&refusal))
	if response.StatusCode != http.StatusUnprocessableEntity || refusal.Error != "unrepresentable-resource" || !strings.Contains(refusal.Cause, fmt.Sprintf("at most %d removals", limit)) {
		t.Errorf("a plan with %d app removals got %d %+v, want a refusal that names the limit", 2*phones, response.StatusCode, refusal)
	}

	d.leave(phones - 1)
	if _, _, removals := d.applyGit("largest"); removals != limit {
		t.Errorf("the largest allowed plan makes %d app removals, want %d", removals, limit)
	}
	d.requireQueuedRemovals(limit)
}
