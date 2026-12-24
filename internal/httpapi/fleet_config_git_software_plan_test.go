package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/fleetclient"
	"github.com/m7kni/brewmdm-control-plane/internal/fleetconfig"
)

const (
	gitSoftwareAdam    = "1234567890"
	gitSoftwarePricing = "STDQ"
)

// gitSoftwareFixture is an installation with two bound groups, a package
// catalogue and an Apps and Books location, planned from a saved repository.
type gitSoftwareFixture struct {
	*fleetApplyFixture
	source  *gitGroupsSource
	planner *fleetclient.Client
	applier *fleetclient.Client
	groups  map[string]uuid.UUID
}

func newGitSoftwareFixture(t *testing.T, configure func(*RouterConfig)) *gitSoftwareFixture {
	t.Helper()
	base := newFleetApplyFixture(t)
	f := &gitSoftwareFixture{fleetApplyFixture: base, groups: map[string]uuid.UUID{}, source: &gitGroupsSource{commit: strings.Repeat("a", 40), files: map[string]string{
		"base/groups.json": "[]", "environments/preprod/groups.json": "[]", "environments/prod/groups.json": "[]",
	}}}
	server := httptest.NewTLSServer(f.composeWith(false, func(config *RouterConfig) {
		config.FleetConfig.gitTransport = f.source
		if configure != nil {
			configure(config)
		}
	}))
	t.Cleanup(server.Close)
	client := func(token string) *fleetclient.Client {
		c, err := fleetclient.New(server.URL, token, server.Client().Transport)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	f.planner, f.applier = client(f.plan.Secret), client(f.apply.Secret)
	for key, value := range map[string]string{"fleet.git.repository": `"example/config"`, "fleet.git.environment": `"preprod"`} {
		f.seed(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,now())`, key, value, f.owner.UserID, uuid.New())
	}
	bundle := f.bundle(fleetconfig.Scope{Mode: "partial", Keys: []string{"design", "office"}},
		applyResource{"StaticGroup", "design", map[string]any{"name": "Design", "members": []string{}}},
		applyResource{"StaticGroup", "office", map[string]any{"name": "Office", "members": []string{}}})
	if response := f.post("apply", f.apply.Secret, "git-software-groups-01", applyBody(bundle, f.planOf(bundle)), nil); response.Code != http.StatusOK {
		t.Fatalf("bind groups = %d %s", response.Code, response.Body)
	}
	for _, key := range []string{"design", "office"} {
		var id uuid.UUID
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT resource_id FROM fleet_config_resource_keys WHERE resource_key=$1`, key).Scan(&id); err != nil {
			t.Fatal(err)
		}
		f.groups[key] = id
	}
	return f
}

func (f *gitSoftwareFixture) seed(sql string, args ...any) {
	f.t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
		f.t.Fatalf("%v\n%s", err, sql)
	}
}

func (f *gitSoftwareFixture) count(sql string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, sql, args...).Scan(&n); err != nil {
		f.t.Fatalf("%v\n%s", err, sql)
	}
	return n
}

// item adds a catalogue item whose bundle identifier is its installer
// identifier with ".app" after it.
func (f *gitSoftwareFixture) item(installer, route string) uuid.UUID {
	f.t.Helper()
	id := uuid.New()
	f.seed(`INSERT INTO mdm_package_catalogue_items(id,display_name,installer_identifier,publisher_team_id,target_bundle_identifier,target_version_field,delivery_route,created_by_user_id,created_at)
VALUES($1,$2::text,$2::text,'EXAMPLE001',$2::text||'.app','CFBundleShortVersionString',$3,$4,now())`, id, installer, route, f.owner.UserID)
	return id
}

// revision adds one revision and returns its id and the digest Git names it by.
func (f *gitSoftwareFixture) revision(item uuid.UUID, number int, approved bool) (uuid.UUID, string) {
	f.t.Helper()
	id := uuid.New()
	sum := sha256.Sum256(fmt.Appendf(nil, "package %s %d", item, number))
	f.seed(`INSERT INTO mdm_package_catalogue_revisions(id,item_id,revision_number,package_sha256,package_size,installer_version,target_version,signer_team_id,signer_common_name,
 signer_leaf_sha256,toc_checksum,verification_policy_version,verifier_version,verified_at,admitted_by_user_id,admitted_at,approved_by_user_id,approved_at)
VALUES($1,$2,$3::integer,$4,5,$7::text,$7::text,'EXAMPLE001','Fixture',sha256('leaf'::bytea),'sha256','fixture','fixture',now(),$5::uuid,now(),CASE WHEN $6::boolean THEN $5::uuid END,CASE WHEN $6::boolean THEN now() END)`,
		id, item, number, sum[:], f.owner.UserID, approved, fmt.Sprintf("%d.0", number))
	return id, hex.EncodeToString(sum[:])
}

// location adds an Apps and Books location whose last read holds the app with
// this many free licences.
func (f *gitSoftwareFixture) location(available int) uuid.UUID {
	f.t.Helper()
	unit, snapshot := uuid.New(), uuid.New()
	f.seed(`INSERT INTO mdm_apps_books_units(id,library_uid,mdm_info) VALUES($1,$2,'{"id":"fixture","metadata":"fixture","name":"fixture"}')`, unit, unit.String())
	f.seed(`INSERT INTO mdm_apps_books_catalogue_snapshots(id,unit_id,recorded_at,coverage,unlimited,page_index,next_page_index,total_pages,page_size,version_id) VALUES($1,$2,now(),'complete',false,0,NULL,1,1,'fixture')`, snapshot, unit)
	f.seed(`INSERT INTO mdm_apps_books_catalogue_rows(snapshot_id,unlimited,row_position,adam_id,pricing_param,product_type,device_assignable,revocable,supported_platforms,assigned_count,available_count,total_count,retired_count)
VALUES($1,false,0,$2,$3,'App',true,true,'{macOS}',0,$4,$4,0)`, snapshot, gitSoftwareAdam, gitSoftwarePricing, available)
	f.seed(`INSERT INTO mdm_apps_books_catalogue_asset_observations(unit_id,snapshot_id,latest_attempt_outcome,latest_attempt_at) VALUES($1,$2,'recorded',now())`, unit, snapshot)
	return unit
}

// member enrols a Mac without the BrewMDM agent and puts it in a group.
func (f *gitSoftwareFixture) member(group string, serial string) uuid.UUID {
	f.t.Helper()
	enrolment, channel := uuid.New(), "git-software-"+serial
	f.seed(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,serial_number,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',$2,gen_random_uuid())`, channel, serial)
	f.seed(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, enrolment, channel)
	f.join(group, enrolment)
	return enrolment
}

func (f *gitSoftwareFixture) join(group string, enrolment uuid.UUID) {
	f.t.Helper()
	f.seed(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT id,current_revision,$2::uuid FROM device_groups WHERE id=$1`, f.groups[group], enrolment)
}

// gitSoftware renders one resource. An empty spec is an absent resource.
func gitSoftware(kind, key, spec string) string {
	state := `"absent"`
	if spec != "" {
		state = `"present","spec":` + spec
	}
	return fmt.Sprintf(`{"apiVersion":"config.brewmdm.io/v2","kind":%q,"key":%q,"desiredState":%s}`, kind, key, state)
}

func gitPackage(key, spec string) string { return gitSoftware("PackageAssignment", key, spec) }
func gitApp(key, spec string) string     { return gitSoftware("AppStoreAssignment", key, spec) }

func (f *gitSoftwareFixture) packages(documents ...string) {
	f.source.files["base/package-assignments.json"] = "[" + strings.Join(documents, ",") + "]"
}

func (f *gitSoftwareFixture) apps(documents ...string) {
	f.source.files["base/app-store-assignments.json"] = "[" + strings.Join(documents, ",") + "]"
}

func (f *gitSoftwareFixture) refused(err error, code, adoptable string) {
	f.t.Helper()
	var failure fleetclient.APIError
	if !errors.As(err, &failure) || failure.Code != code || failure.AdoptableKeys != adoptable {
		f.t.Fatalf("err=%v, want %s adoptable=%q", err, code, adoptable)
	}
}

// A plan reads both software files and writes nothing.
func TestGitConnectionPlansSoftwareAssignments(t *testing.T) {
	t.Parallel()
	f := newGitSoftwareFixture(t, nil)
	_, digest := f.revision(f.item("com.example.editor", "command"), 1, true)
	f.location(5)
	f.packages(gitPackage("office-editor", `{"groupKey":"office","installerIdentifier":"com.example.editor","versionPolicy":"fixed","contentDigest":"`+digest+`"}`))
	f.apps(gitApp("office-notes", `{"groupKey":"office","adamId":"`+gitSoftwareAdam+`","pricingParam":"`+gitSoftwarePricing+`"}`))

	reviewed, err := f.planner.PlanGit(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, entry := range reviewed.Plan.Entries {
		got = append(got, entry.Kind+" "+entry.Key+" "+entry.Action)
	}
	if want := "PackageAssignment office-editor create, AppStoreAssignment office-notes create"; strings.Join(got, ", ") != want {
		t.Fatalf("software plan = %q, want %q", strings.Join(got, ", "), want)
	}
	if n := f.count(`SELECT (SELECT count(*) FROM mdm_package_catalogue_assignments)+(SELECT count(*) FROM mdm_apps_books_group_assignments)`); n != 0 {
		t.Fatalf("planning wrote %d assignments", n)
	}
}
