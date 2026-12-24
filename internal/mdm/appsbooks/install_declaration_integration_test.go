package appsbooks

import (
	"crypto/sha256"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
)

// A supervised iPhone on 17.2 with declarative management enabled and the
// app.managed configuration in its reported capabilities: the planner sends it
// to the declaration route.
func (f catalogueStoreFixture) seedDeclarativeInstallDevice(t *testing.T, serial string) uuid.UUID {
	t.Helper()
	enrolment := f.seedInstallDevice(t, serial)
	f.enableDeclarativeInstall(t, enrolment)
	return enrolment
}

func (f catalogueStoreFixture) enableDeclarativeInstall(t *testing.T, enrolment uuid.UUID) {
	t.Helper()
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'fixture')`, []any{enrolment}},
		{`UPDATE mdm_enrolments SET ddm_client_capabilities=$2 WHERE id=$1`, []any{enrolment, declarativeCapabilities}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	f.capabilityReport(t, enrolment)
}

// reportManagedApps stores app.managed.list through the typed projector and the
// target's actual allowed set, with a current-generation report witness.
func (f catalogueStoreFixture) reportManagedApps(t *testing.T, enrolment uuid.UUID, list string) uuid.UUID {
	t.Helper()
	return f.reportManagedAppsAt(t, enrolment, list, false, time.Now().UTC())
}

func (f catalogueStoreFixture) reportManagedAppsAt(t *testing.T, enrolment uuid.UUID, list string, full bool, observed time.Time) uuid.UUID {
	t.Helper()
	var allowed []string
	if err := f.tx(func(tx pgx.Tx) error {
		target, err := validationtarget.Read(f.ctx, mdmdb.New(tx), enrolment)
		allowed = declarative.StatusItemsForTarget(target)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	report := uuid.New()
	items := []statusfacts.ItemValue{{Name: "app.managed.list", Value: json.RawMessage(list)}}
	document, err := statusfacts.Apply(statusfacts.Unreported(), items, full, report, observed, allowed)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	reportJSON := []byte(`{"StatusItems":{"app.managed.list":` + list + `},"Errors":[]}`)
	if full {
		reportJSON = []byte(`{"StatusItems":{"app.managed.list":` + list + `},"Errors":[],"FullReport":true}`)
	}
	digest := sha256.Sum256(reportJSON)
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,e.id,$3,$4,d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$2`, []any{report, enrolment, reportJSON, digest[:]}},
		{`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,authentication_generation,updated_at) SELECT e.id,$2,$3,$4,d.authentication_generation,clock_timestamp() FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1
 ON CONFLICT (enrolment_id) DO UPDATE SET device_facts=EXCLUDED.device_facts,last_applied_report_id=EXCLUDED.last_applied_report_id,updated_at=EXCLUDED.updated_at`, []any{enrolment, statusfacts.CurrentSchemaVersion, raw, report}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	projection, err := declarative.ProjectStatusReport(reportJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, fact := range projection.Facts {
		if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at)
 VALUES($1,'app.managed.list',$2,$3,$4,$5)
 ON CONFLICT(enrolment_id,path) DO UPDATE SET value=EXCLUDED.value,report_id=EXCLUDED.report_id,observed_at=EXCLUDED.observed_at`, enrolment, fact.Path, fact.Value, report, observed); err != nil {
			t.Fatal(err)
		}
	}
	return report
}

func TestMacAssignmentObservesExactManagedAppBeforeFullReport(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	const adam, pricing, bundle, serial = "123456", "STDQ", "app.example.fixture", "fixture-serial-1"
	mac := f.seedInstallMac(t, serial)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET os_version='26.0' WHERE serial_number=$1`, serial)
	f.enableDeclarativeInstall(t, mac)
	group := f.seedGroup(t, "Mac managed app report group")
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, mac)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),'required')`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, serial}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Enrolment: mac, Adam: adam, Pricing: pricing, Serial: serial, Bundle: bundle}
	if err := pool.QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, mac).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	var published, observed time.Time
	var declaration string
	if err := pool.QueryRow(f.ctx, `SELECT d.identifier,i.declared_at,clock_timestamp()
 FROM mdm_apps_books_installs i JOIN mdm_declarations d ON d.id=i.declaration_id WHERE i.id=$1`, target.ID).Scan(&declaration, &published, &observed); err != nil {
		t.Fatalf("Mac fixture did not publish the declaration: %v", err)
	}
	assertObservation := func(coverage string, want time.Time) {
		t.Helper()
		read, err := f.service.ReadDeviceInstalls(f.ctx, f.session, mac)
		if err != nil || read.Assignments == nil || len(*read.Assignments) != 1 {
			t.Fatalf("want one exact Mac assignment: %+v, %v", read, err)
		}
		row := (*read.Assignments)[0]
		if row.UnitID != f.uid || row.AdamID != adam || row.PricingParam != pricing || row.Coverage != coverage {
			t.Fatalf("wrong exact assignment: %+v", row)
		}
		if want.IsZero() && row.Observation != nil || !want.IsZero() && (row.Observation == nil || row.Observation.Source != "declaration" || !row.Observation.At.Equal(want)) {
			t.Fatalf("%s observation = %+v, want declaration time %v (zero means unknown)", coverage, row.Observation, want)
		}
	}
	entry := func(bundleID, declarationID string) string {
		return `{"identifier":"` + bundleID + `","declaration-identifier":"` + declarationID + `","state":"managed"}`
	}
	exact := entry(bundle, declaration)
	assertObservation("covered", time.Time{})
	for _, list := range []string{
		`[` + entry(bundle, "other-declaration") + `,` + entry("other.example.fixture", declaration) + `]`,
		`[` + exact + `,{"state":"managed"}]`,
	} {
		f.reportManagedAppsAt(t, mac, list, false, observed)
		assertObservation("covered", time.Time{}) // Unrelated entries and invalid lists cannot supply evidence.
	}
	older := strings.TrimSuffix(exact, "}") + `,"version":"1"}`
	f.reportManagedAppsAt(t, mac, `[`+older+`]`, false, published.Add(-time.Second))
	assertObservation("covered", time.Time{}) // An older observation cannot satisfy the current publication.
	f.reportManagedAppsAt(t, mac, `[`+exact+`]`, false, observed)
	var projectedState string
	if err := f.tx(func(tx pgx.Tx) error {
		facts, err := statusfacts.ReadEnrolment(f.ctx, tx, mac)
		for _, item := range facts.Items {
			if item.StatusItem == "app.managed.list" {
				projectedState = item.State
			}
		}
		return err
	}); err != nil || projectedState != "partial" {
		t.Fatalf("expected an accepted partial projection, got %q: %v", projectedState, err)
	}
	assertObservation("covered", observed) // An exact positive entry needs no full-list baseline.
	f.reportManagedAppsAt(t, mac, `[`+exact+`]`, true, observed)
	assertObservation("covered", observed)
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE serial_number=$1`, serial)
	assertObservation("covered", time.Time{}) // The otherwise matching report is from the old generation.
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE unit_id=$1`, f.uid)
	f.syncInstalls(t)
	f.reportManagedAppsAt(t, mac, `[{"identifier":"`+bundle+`","_removed":true}]`, false, observed)
	assertObservation("withdrawn", time.Time{}) // A partial removal does not prove installation or absence.
}

// On a device that takes the app.managed declaration, a licensed group
// assignment publishes one configuration and activation pair into the device's
// declaration set (never the InstallApplication command), the manifest lists
// both, the outcome follows the device's app.managed.list, a reported managed
// app latches ownership, and retiring the install withdraws the pair while the
// licence stays.
func TestDeclarativeDeviceInstallsThroughAPublishedManagedAppDeclaration(t *testing.T) {
	t.Parallel()
	testDeclaredInstall(t, "required", "Required")
}

func TestOptionalManagedAppDeclaration(t *testing.T) {
	t.Parallel()
	testDeclaredInstall(t, "optional", "Optional")
}

func testDeclaredInstall(t *testing.T, mode, want string) {
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	adam, pricing, bundle := "123456", "STDQ", "app.example.fixture"
	device := f.seedDeclarativeInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "declared-install-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),$7)`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID, mode)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	a := Assignment{adam, pricing, "fixture-serial-1"}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{a})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	target := installTarget{Enrolment: device, Adam: adam, Pricing: pricing, Serial: "fixture-serial-1", Bundle: bundle}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, device).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	identifier := declarative.ManagedAppPrefix + target.ID.String()
	assignedPair := func() int {
		t.Helper()
		var count int
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_declaration_assignments a JOIN mdm_declarations d ON d.id=a.declaration_id WHERE a.enrolment_id=$1 AND d.identifier IN ($2::text,$2::text||'.activation')`, device, identifier).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	manifest := func() string {
		t.Helper()
		var text string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT COALESCE((SELECT manifest::text FROM mdm_enrolment_declaration_manifests WHERE enrolment_id=$1),'')`, device).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	deviceState := func() (string, string) {
		t.Helper()
		read, err := f.service.ReadDeviceInstalls(f.ctx, f.session, device)
		if err != nil || len(read.Installs) != 1 {
			t.Fatalf("device installs: %+v %v", read, err)
		}
		if read.Installs[0].InstallMode != want {
			t.Fatalf("install mode = %q, want %s", read.Installs[0].InstallMode, want)
		}
		reason := ""
		if read.Installs[0].Reason != nil {
			reason = *read.Installs[0].Reason
		}
		return read.Installs[0].State, reason
	}

	// An app.managed declaration for the same app already in the device's set
	// keeps the install waiting: the device would refuse a second one.
	operator, revision, operatorAssignment := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration','com.apple.configuration.app.managed','fixture.operator-app')`, operator)
	exec(`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,'{"AppStoreID":"123456"}')`, revision, operator)
	exec(`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, operator, revision)
	exec(`INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, operatorAssignment, operator, device)
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if state, reason := deviceState(); state != InstallBlocked || reason != "app-declared-elsewhere" || assignedPair() != 0 {
		t.Fatalf("an already declared app was published again: %s (%s), pair %d", state, reason, assignedPair())
	}
	exec(`DELETE FROM mdm_declaration_assignments WHERE id=$1`, operatorAssignment)

	for range 2 {
		if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
			t.Fatal(err)
		}
	}
	if count, _ := f.queuedInstalls(t, device); count != 0 {
		t.Fatal("a declarative device was sent InstallApplication")
	}
	if assignedPair() != 2 {
		t.Fatalf("the configuration and activation pair is not assigned once: %d", assignedPair())
	}
	var payload []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT r.payload FROM mdm_apps_books_installs i JOIN mdm_declarations d ON d.id=i.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE i.id=$1 AND d.identifier=$2 AND d.declaration_type='com.apple.configuration.app.managed'`, target.ID, identifier).Scan(&payload); err != nil {
		t.Fatalf("the install does not name its published declaration: %v", err)
	}
	var body struct {
		AppStoreID      string
		InstallBehavior struct {
			Install string
			License struct{ Assignment string }
		}
	}
	if err := json.Unmarshal(payload, &body); err != nil || body.AppStoreID != adam || body.InstallBehavior.Install != want || body.InstallBehavior.License.Assignment != "Device" {
		t.Fatalf("published payload %s: %v", payload, err)
	}
	if listed := manifest(); !strings.Contains(listed, `"`+identifier+`"`) || !strings.Contains(listed, identifier+".activation") {
		t.Fatalf("the device manifest does not list the pair: %s", listed)
	}
	if state, _ := deviceState(); state != InstallDeclarationAssigned {
		t.Fatalf("a published declaration reads %q", state)
	}

	// The outcome follows what the device reports for this declaration.
	if mode == "optional" {
		f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`","state":"optional"}]`)
		if state, reason := deviceState(); state != InstallDeclarationReported || reason != "optional" {
			t.Fatalf("an optional offer with no install reads %s (%s)", state, reason)
		}
	}
	f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`","state":"downloading"}]`)
	if state, reason := deviceState(); state != InstallDeclarationReported || reason != "downloading" {
		t.Fatalf("a downloading app reads %s (%s)", state, reason)
	}
	if mode == "required" {
		for _, tc := range []struct {
			name, stateFields, wantState, wantReason string
		}{
			{"kind of failure", `"state":"failed","reasons":[{"code":"Error.FutureUnknown"},{"code":"Error.DownloadFailed","description":"fixture private text","details":{"message":"fixture private detail"}}]`, InstallFailed, "Error.DownloadFailed"},
			{"generic failure", `"state":"failed"`, InstallFailed, ""},
			{"unknown reason", `"state":"failed","reasons":[{"code":"Error.FutureUnknown","description":"fixture private text"}]`, InstallFailed, ""},
			{"update reason", `"state":"managed","update-state":"failed","reasons":[{"code":"Error.UpdateFailed"},{"code":"Error.InstallFailed"}]`, InstallManaged, "failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`",`+tc.stateFields+`},{"identifier":"other.example.fixture","declaration-identifier":"another-app","state":"failed","reasons":[{"code":"Error.LicenseNotFound"}]}]`)
				page, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: adam, PricingParam: pricing}, uuid.Nil)
				if err != nil || len(page.Devices) != 1 || page.Devices[0].EnrolmentID != device || page.Devices[0].Install == nil {
					t.Fatalf("expected one matching assignment install: %+v %v", page, err)
				}
				install := page.Devices[0].Install
				reason := ""
				if install.Reason != nil {
					reason = *install.Reason
				}
				if install.State != tc.wantState || reason != tc.wantReason {
					t.Fatalf("assignment install = %s (%q), want %s (%q)", install.State, reason, tc.wantState, tc.wantReason)
				}
				if count, _ := f.queuedInstalls(t, device); count != 0 {
					t.Fatal("reading a declared install queued an install command")
				}
			})
		}
		// Report another download attempt with a distinct digest before testing ownership.
		f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`","state":"downloading","version":"2"}]`)
	}
	if err := confirmDeclaredOwnership(f.ctx, pool, f.uid); err != nil {
		t.Fatal(err)
	}
	var owned int
	ownership := func() int {
		t.Helper()
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_app_management_ownership WHERE enrolment_id=$1 AND bundle_identifier=$2 AND declaration_identifier=$3`, device, bundle, identifier).Scan(&owned); err != nil {
			t.Fatal(err)
		}
		return owned
	}
	if ownership() != 0 {
		t.Fatal("ownership latched before the device reported the app managed")
	}
	report := f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`","state":"managed"}]`)
	if state, _ := deviceState(); state != InstallManaged {
		t.Fatalf("a managed app reads %q", state)
	}
	if err := confirmDeclaredOwnership(f.ctx, pool, f.uid); err != nil {
		t.Fatal(err)
	}
	var latchedReport uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT report_id FROM mdm_app_management_ownership WHERE enrolment_id=$1 AND bundle_identifier=$2 AND declaration_identifier=$3`, device, bundle, identifier).Scan(&latchedReport); err != nil || latchedReport != report {
		t.Fatalf("ownership did not latch from the managed report: %s %v", latchedReport, err)
	}

	if mode == "optional" {
		// Update progress or failure must not erase the installed state. An
		// update to a different app must not appear, and clearing the report
		// must clear the earlier update evidence.
		for _, state := range []string{"available", "prompting-for-update", "updating", "failed", ""} {
			update := ""
			if state != "" {
				update = `,"update-state":"` + state + `"`
			}
			f.reportManagedApps(t, device, `[{"identifier":"`+bundle+`","declaration-identifier":"`+identifier+`","state":"managed"`+update+`},{"identifier":"other.example.fixture","declaration-identifier":"another-app","state":"managed","update-state":"updating"}]`)
			if got, reason := deviceState(); got != InstallManaged || reason != state {
				t.Fatalf("managed app update %q reads %s (%q)", state, got, reason)
			}
		}
	}

	// Withdrawing the assignment takes the pair out of the device's set. The
	// licence stays assigned and the ownership latch is kept.
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE unit_id=$1`, f.uid)
	f.syncInstalls(t)
	if err := withdrawRetiredDeclarations(f.ctx, pool, f.uid); err != nil {
		t.Fatal(err)
	}
	if assignedPair() != 0 {
		t.Fatalf("a device the assignment no longer reaches keeps the declaration pair: %d", assignedPair())
	}
	if listed := manifest(); strings.Contains(listed, identifier) {
		t.Fatalf("the device manifest still lists the withdrawn pair: %s", listed)
	}
	if licence, err := f.licence(a); err != nil || !licence.Assigned {
		t.Fatalf("withdrawing the assignment released the licence: %+v %v", licence, err)
	}
	if ownership() != 1 {
		t.Fatal("withdrawing the declaration lost the ownership latch")
	}
}
