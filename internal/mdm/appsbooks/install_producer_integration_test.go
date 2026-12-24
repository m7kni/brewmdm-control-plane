package appsbooks

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/micromdm/plist"
)

// An iPhone with no declarative channel plans the imperative install, the same
// fixture the ownership test uses as its positive control.
func (f catalogueStoreFixture) seedInstallDevice(t *testing.T, serial string) uuid.UUID {
	t.Helper()
	enrolment, generation := uuid.New(), uuid.New()
	channel := "apps-install-" + uuid.NewString()
	for _, query := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'ios','iPhone','iOS','17.2',$2,$3)`, []any{channel, generation, serial}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'fixture.topic','fixture-magic','aa',true)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, []any{enrolment}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, query.sql, query.args...); err != nil {
			t.Fatal(err)
		}
	}
	return enrolment
}

func (f catalogueStoreFixture) installStates(t *testing.T) map[uuid.UUID]string {
	t.Helper()
	states := map[uuid.UUID]string{}
	if err := f.tx(func(tx pgx.Tx) error {
		rows, err := readInstallProjection(f.ctx, tx, `i.unit_id=$1`, 50, f.uid)
		for _, row := range rows {
			states[row.Enrolment] = row.Install.State
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return states
}

func (f catalogueStoreFixture) syncInstalls(t *testing.T) {
	t.Helper()
	if err := f.tx(func(tx pgx.Tx) error { return syncInstalls(f.ctx, tx, f.uid) }); err != nil {
		t.Fatal(err)
	}
}

func (f catalogueStoreFixture) queuedInstalls(t *testing.T, enrolment uuid.UUID) (count int, payload string) {
	t.Helper()
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*),COALESCE(max(convert_from(c.raw_payload,'UTF8')),'') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstallApplication'`, enrolment).Scan(&count, &payload); err != nil {
		t.Fatal(err)
	}
	return count, payload
}

// A group assignment reaches the devices in its groups now and later; each
// install waits for a verified bundle identifier, then a licence, then queues
// InstallApplication once; leaving the group retires the row without undoing
// the install or the licence.
func TestInstallsFollowGroupAssignmentsFromBundleThroughLicenceToQueuedCommand(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	adam, pricing, bundle := "123456", "STDQ", "app.example.fixture"
	first := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "install-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, first)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)

	f.syncInstalls(t)
	f.syncInstalls(t)
	if states := f.installStates(t); len(states) != 1 || states[first] != InstallAwaitingBundle {
		t.Fatalf("a covered device did not get exactly one install waiting for its bundle: %v", states)
	}

	// A device that joins the group later gets its own install on the next pass.
	second := f.seedInstallDevice(t, "fixture-serial-2")
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, second)
	f.syncInstalls(t)
	if states := f.installStates(t); len(states) != 2 || states[second] != InstallAwaitingBundle {
		t.Fatalf("a later group member did not get an install: %v", states)
	}

	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle, Name: "Fixture", Kind: "iosSoftware"}); err != nil {
		t.Fatal(err)
	}
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: "app.example.other"}); err != nil {
		t.Fatal(err)
	}
	var stored string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT bundle_identifier FROM mdm_apps_books_asset_bundles WHERE adam_id=$1`, adam).Scan(&stored); err != nil || stored != bundle {
		t.Fatalf("a verified bundle identifier was replaced: %q %v", stored, err)
	}
	if states := f.installStates(t); states[first] != InstallAwaitingLicence || states[second] != InstallAwaitingLicence {
		t.Fatalf("a verified bundle did not release both installs to the licence step: %v", states)
	}

	// Apple confirms the first device's licence; only that device can be planned.
	a := Assignment{adam, pricing, "fixture-serial-1"}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{a})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	if states := f.installStates(t); states[first] != InstallAwaitingDelivery || states[second] != InstallAwaitingLicence {
		t.Fatalf("licence evidence did not move exactly one install: %v", states)
	}

	target := installTarget{Adam: adam, Pricing: pricing, Serial: "fixture-serial-1", Bundle: bundle, Enrolment: first}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, first).Scan(&target.ID); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
			t.Fatal(err)
		}
	}
	count, payload := f.queuedInstalls(t, first)
	if count != 1 || !strings.Contains(payload, "<key>iTunesStoreID</key>") || !strings.Contains(payload, "<integer>123456</integer>") {
		t.Fatalf("queued install commands = %d, payload %s", count, payload)
	}
	if states := f.installStates(t); states[first] != InstallQueued {
		t.Fatalf("a queued install reads %q", states[first])
	}
	if count, _ := f.queuedInstalls(t, second); count != 0 {
		t.Fatal("an unlicensed device was sent an install")
	}

	// Both reads show the outcome.
	page, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: adam, PricingParam: pricing}, uuid.Nil)
	if err != nil || len(page.Devices) != 2 {
		t.Fatalf("assignment devices: %+v %v", page, err)
	}
	for _, device := range page.Devices {
		want := InstallAwaitingLicence
		if device.EnrolmentID == first {
			want = InstallQueued
		}
		if device.Install == nil || device.Install.State != want || device.Install.BundleIdentifier == nil || *device.Install.BundleIdentifier != bundle {
			t.Fatalf("assignment device %s install = %+v, want %s", device.EnrolmentID, device.Install, want)
		}
	}
	device, err := f.service.ReadDeviceInstalls(f.ctx, f.session, first)
	if err != nil || len(device.Installs) != 1 || device.Installs[0].State != InstallQueued || device.Installs[0].AdamID != adam || device.Installs[0].UnitID.String() != f.unit.ID {
		t.Fatalf("device installs: %+v %v", device, err)
	}

	// Report a terminal device error through the queue, then read it from both
	// views. The numeric code is useful; the device's free text is not safe.
	queue := command.NewPostgresQueue(pool)
	next, err := queue.ReportAndNext(f.ctx, first, command.Result{Status: "Idle"})
	if err != nil || next.Command == nil || next.Command.RequestType != "InstallApplication" {
		t.Fatalf("next install = %+v, %v", next, err)
	}
	var channel string
	if err := pool.QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, first).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	raw, err := plist.Marshal(map[string]any{
		"CommandUUID": next.Command.UUID, "Status": "Error", "UDID": channel,
		"ErrorChain": []map[string]any{{
			"ErrorCode": 12, "ErrorDomain": "MCInstallationErrorDomain", "LocalizedDescription": "fixture-private-detail",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := queue.ReportAndNext(f.ctx, first, command.Result{CommandUUID: next.Command.UUID, Status: "Error", Raw: raw}); err != nil {
		t.Fatal(err)
	}
	const failureReason = "Device error code 12."
	page, err = f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: adam, PricingParam: pricing}, uuid.Nil)
	if err != nil || len(page.Devices) != 2 {
		t.Fatalf("assignment devices after failure: %+v %v", page, err)
	}
	for _, row := range page.Devices {
		if row.EnrolmentID == first {
			if row.Install == nil || row.Install.State != InstallFailed || row.Install.Reason == nil || *row.Install.Reason != failureReason {
				t.Fatalf("assignment device failure: %+v, want only the safe reason and error code", row.Install)
			}
		} else if row.Install == nil || row.Install.State != InstallAwaitingLicence || row.Install.Reason != nil {
			t.Fatalf("failure leaked to another device: %+v", row.Install)
		}
	}
	device, err = f.service.ReadDeviceInstalls(f.ctx, f.session, first)
	if err != nil || len(device.Installs) != 1 || device.Installs[0].State != InstallFailed || device.Installs[0].Reason == nil || *device.Installs[0].Reason != failureReason {
		t.Fatalf("device installs after failure: %+v %v", device, err)
	}

	// Withdrawing the assignment retires every row. Nothing is uninstalled and the
	// licence stays recorded.
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE unit_id=$1`, f.uid)
	f.syncInstalls(t)
	if states := f.installStates(t); len(states) != 0 {
		t.Fatalf("withdrawn assignment still has installs: %v", states)
	}
	if count, _ := f.queuedInstalls(t, first); count != 1 {
		t.Fatalf("withdrawing an assignment changed the queued commands: %d", count)
	}
	if licence, err := f.licence(a); err != nil || !licence.Assigned {
		t.Fatalf("withdrawing an assignment released the licence: %+v %v", licence, err)
	}
}

// The result on the wire, not the saved assignment bit, is what the device
// can enforce at management removal. Any covering assignment left off wins.
func TestInstallApplicationCarriesRemoveWithManagementPolicy(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	pool := f.h.ApplicationPool()
	const adam, pricing, bundle = "123456", "STDQ", "app.example.fixture"
	exec := func(t *testing.T, sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	opted := f.seedGroup(t, "Remove with management")
	defaultOff := f.seedGroup(t, "Retain without management")
	for group, value := range map[uuid.UUID]bool{opted: true, defaultOff: false} {
		exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unenroll)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),$6)`, f.uid, adam, pricing, group, f.session.UserID, value)
	}
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: adam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	queue := command.NewPostgresQueue(pool)
	for _, test := range []struct {
		name        string
		groups      []uuid.UUID
		direct      bool
		mac         bool
		wantRemoval bool
	}{
		{name: "opted-in Mac", groups: []uuid.UUID{opted}, mac: true, wantRemoval: true},
		{name: "opted-in iPhone", groups: []uuid.UUID{opted}, wantRemoval: true},
		{name: "default-off group", groups: []uuid.UUID{defaultOff}},
		{name: "overlapping groups", groups: []uuid.UUID{opted, defaultOff}},
		{name: "overlapping direct assignment", groups: []uuid.UUID{opted}, direct: true},
		{name: "opted-in direct assignment", direct: true, wantRemoval: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			serial := "fixture-serial-" + strings.ReplaceAll(test.name, " ", "-")
			var enrolment uuid.UUID
			if test.mac {
				enrolment = f.seedInstallMac(t, serial)
			} else {
				enrolment = f.seedInstallDevice(t, serial)
			}
			for _, group := range test.groups {
				exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment)
			}
			if test.direct {
				exec(t, `INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at,remove_on_unenroll)
 VALUES(gen_random_uuid(),$1,$2,$3,$4,$5,clock_timestamp(),$6)`, f.uid, adam, pricing, enrolment, f.session.UserID, test.wantRemoval)
			}
			at := time.Now().UTC()
			job := f.seedLedgerJob(t, "ASSOCIATE", "complete", at, adam, pricing, map[string]string{serial: "succeeded"})
			f.seedLicence(t, job, adam, pricing, serial, true, false, at)
			f.syncInstalls(t)
			target := installTarget{Adam: adam, Pricing: pricing, Serial: serial, Bundle: bundle, Enrolment: enrolment}
			if err := pool.QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1 AND retired_at IS NULL`, enrolment).Scan(&target.ID); err != nil {
				t.Fatal(err)
			}
			if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
				t.Fatal(err)
			}
			reply, err := queue.ReportAndNext(f.ctx, enrolment, command.Result{Status: "Idle"})
			if err != nil || reply.Command == nil || reply.Command.RequestType != "InstallApplication" {
				t.Fatalf("expected InstallApplication, got %+v, %v", reply.Command, err)
			}
			var wire struct {
				Command struct {
					ManagementFlags  int64
					InstallAsManaged bool
				}
			}
			if err := plist.Unmarshal(reply.Body, &wire); err != nil {
				t.Fatal(err)
			}
			if test.wantRemoval && wire.Command.ManagementFlags != 1 || !test.wantRemoval && wire.Command.ManagementFlags != 0 {
				t.Fatalf("InstallApplication ManagementFlags=%d, want remove-on-profile-removal bit present=%t", wire.Command.ManagementFlags, test.wantRemoval)
			}
			if test.mac != wire.Command.InstallAsManaged {
				t.Fatalf("InstallApplication InstallAsManaged=%v for Mac=%t", wire.Command.InstallAsManaged, test.mac)
			}
		})
	}
}

// A failed allocation is retried by the licence plan within its bound, so the
// install keeps waiting for a licence. Only once the plan has spent its attempts
// does the install end with a visible refusal instead of a retry on every pass.
func TestInstallRefusesADeviceOnlyOnceItsLicenceRetriesAreSpent(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	adam, pricing := "123456", "STDQ"
	device := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "failed-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: "app.example.fixture"}); err != nil {
		t.Fatal(err)
	}
	job := f.seedLedgerJob(t, "ASSOCIATE", "failed", time.Now().Add(time.Minute).UTC(), adam, pricing, map[string]string{"fixture-serial-1": "failed"})
	exec(`INSERT INTO mdm_apps_books_licence_plans(unit_id,adam_id,pricing_param,enabled) VALUES($1,$2,$3,true)`, f.uid, adam, pricing)
	exec(`INSERT INTO mdm_apps_books_licence_targets(unit_id,adam_id,pricing_param,enrolment_id,serial_number,job_id,attempts,polls,outcome,next_at) VALUES($1,$2,$3,$4,'fixture-serial-1',$5,1,0,'pending',clock_timestamp())`, f.uid, adam, pricing, device, job)
	f.syncInstalls(t)
	if states := f.installStates(t); states[device] != InstallAwaitingLicence {
		t.Fatalf("a failed allocation the licence plan will retry reads %v", states)
	}
	exec(`UPDATE mdm_apps_books_licence_targets SET job_id=NULL,attempts=$2,outcome='retry-exhausted' WHERE enrolment_id=$1`, device, limits.LicenceAttempts)
	f.syncInstalls(t)
	if states := f.installStates(t); states[device] != InstallLicenceFailed {
		t.Fatalf("an allocation whose retries are spent reads %v", states)
	}

	// A later allocation for the same serial succeeds. The install no longer
	// needs to request a licence, even though the earlier plan spent its retries.
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{adam, pricing, "fixture-serial-1"}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	setup := &OwnerSetup{custody: &Custody{config: CustodyConfig{Pool: f.h.ApplicationPool()}}}
	for range 2 {
		if err := setup.reconcileUnitInstalls(f.ctx, f.uid); err != nil {
			t.Fatal(err)
		}
	}
	if count, _ := f.queuedInstalls(t, device); count != 1 {
		t.Fatalf("confirmed licence left %d queued installs, want one, states=%v", count, f.installStates(t))
	}
}

func TestOptionalDirectInstallWaitsWithoutCommandAndRequiredGroupWins(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	device := f.seedInstallDevice(t, "fixture-serial-1")
	group := f.seedGroup(t, "required group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp(),'optional')`, uuid.New(), f.uid, device, f.session.UserID)
	f.syncInstalls(t)
	pool := f.h.ApplicationPool()
	target := installTarget{Enrolment: device, Adam: "123456", Pricing: "STDQ", Serial: "fixture-serial-1", Bundle: "app.example.fixture"}
	if err := recordBundle(f.ctx, pool, ContentMetadata{AdamID: target.Adam, BundleID: target.Bundle}); err != nil {
		t.Fatal(err)
	}
	if got := f.installStates(t)[device]; got != InstallAwaitingLicence {
		t.Fatalf("unlicensed optional app: %q", got)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{target.Adam, target.Pricing, target.Serial}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	check := func(want string) uuid.UUID {
		t.Helper()
		var mode string
		var id uuid.UUID
		if err := pool.QueryRow(f.ctx, `SELECT id,install_mode FROM mdm_apps_books_installs WHERE enrolment_id=$1 AND retired_at IS NULL AND queue_id IS NULL AND queued_at IS NULL`, device).Scan(&id, &mode); err != nil || mode != want {
			t.Fatalf("want %s, got %q: %v", want, mode, err)
		}
		return id
	}
	target.ID = check("Optional")
	read, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: target.Adam, PricingParam: target.Pricing}, uuid.Nil)
	if err != nil || len(read.Devices) != 1 || read.Devices[0].Install == nil || read.Devices[0].Install.InstallMode != "Optional" {
		t.Fatalf("direct assignment read: %+v %v", read, err)
	}
	if err := queueInstall(f.ctx, pool, f.uid, target); err != nil {
		t.Fatal(err)
	}
	if got := f.installStates(t)[device]; got != InstallBlocked {
		t.Fatalf("command-only device: %q", got)
	}
	if count, _ := f.queuedInstalls(t, device); count != 0 {
		t.Fatal("optional app queued InstallApplication")
	}
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, device)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,'123456','STDQ',$3,$4,clock_timestamp())`, uuid.New(), f.uid, group, f.session.UserID)
	f.syncInstalls(t)
	required := check("Required")
	f.syncInstalls(t)
	if check("Required") != required {
		t.Fatal("unchanged overlap replaced install")
	}
	exec(`UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE group_id=$1`, group)
	f.syncInstalls(t)
	if check("Optional") == target.ID {
		t.Fatal("retired optional row reused")
	}
}

// More assigned apps than one pass looks up, for which Apple gives no usable
// answer, must not keep the bundle identifiers of the others from being verified.
// They are asked for again after a wait, which grows for an app that Apple does not know.
func TestBundleLookupsContinueBehindAppsAppleDoesNotKnow(t *testing.T) {
	t.Parallel()
	f := newStoreRequestFixture(t, false)
	entry := func(id, bundle string) string {
		return fmt.Sprintf(`%q:{"id":%s,"bundleId":%q}`, id, id, bundle)
	}
	assign := func(id string) {
		f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at)
 VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, id, storePricing, f.group, f.session.UserID)
	}
	const known, later = "900001", "900002"
	entries := []string{entry(known, "app.example.known"), entry(later, "app.example.later"), entry(storeAdam, storeBundle)}
	var unusable []string
	malformed := map[string]bool{}
	for n := range bundleLookupsPerPass + 5 {
		id := fmt.Sprint(100001 + n)
		unusable = append(unusable, id)
		if n%2 == 0 { // Half are missing from Apple's answer. The others have a malformed entry.
			malformed[id] = true
			entries = append(entries, entry(id, "not a bundle"))
		}
		assign(id)
	}
	assign(known)
	// The fixture's own app is no longer assigned, but the library's catalogue lists it.
	f.exec(t, `UPDATE mdm_apps_books_group_assignments SET removed_at=clock_timestamp() WHERE id=$1`, f.assignment)
	f.exec(t, `DELETE FROM mdm_apps_books_asset_bundles`)

	var asked []string
	client := metadataFixture(t, metadataConfigURL, `{"results":{`+strings.Join(entries, ",")+`}}`, func(q url.Values) { asked = append(asked, q.Get("id")) })
	now := time.Now()
	setup := &OwnerSetup{custody: &Custody{config: CustodyConfig{Pool: f.h.ApplicationPool()}}, transport: client.http.Transport, now: func() time.Time { return now }}
	pass := func() []string {
		t.Helper()
		asked = nil
		_ = setup.resolveBundles(f.ctx) // A malformed entry is reported as a failure of the pass.
		if len(asked) > bundleLookupsPerPass {
			t.Fatalf("one pass sent %d lookups", len(asked))
		}
		return asked
	}
	verified := func(id string) bool {
		t.Helper()
		return f.count(t, `SELECT count(*) FROM mdm_apps_books_asset_bundles WHERE adam_id=$1`, id) == 1
	}
	pass()
	pass()
	if !verified(known) || !verified(storeAdam) {
		t.Fatalf("after two passes: assigned app verified %v, catalogue app verified %v", verified(known), verified(storeAdam))
	}
	if again := pass(); len(again) != 0 {
		t.Fatalf("asked again at once for %v", again)
	}
	// Once they are due, an app that was never asked for still goes first.
	wait := 2 * CatalogueRefreshInterval()
	now = now.Add(wait)
	assign(later)
	first := pass()
	if len(first) != bundleLookupsPerPass || first[0] != later || !verified(later) {
		t.Fatalf("when the first wait ended: asked for %v", first)
	}
	if all := slices.Concat(first[1:], pass()); len(all) != len(unusable) {
		t.Fatalf("asked for %d of %d unusable apps when they were due", len(all), len(unusable))
	}
	// A malformed entry is asked for after the same wait, an unknown app after a longer one.
	now = now.Add(wait)
	if again := pass(); len(again) != len(malformed) || slices.ContainsFunc(again, func(id string) bool { return !malformed[id] }) {
		t.Fatalf("after the same wait: asked for %v", again)
	}
	now = now.Add(wait)
	if again := slices.Concat(pass(), pass()); len(again) != len(unusable) {
		t.Fatalf("after twice the wait: asked for %d of %d unusable apps", len(again), len(unusable))
	}
}
