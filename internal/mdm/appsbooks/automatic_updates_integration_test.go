package appsbooks

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appconfig"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

const updatesAdam, updatesPricing = "123456", "STDQ"

type updatesFixture struct {
	catalogueStoreFixture
	device uuid.UUID
	group  uuid.UUID
	target installTarget
}

// One licensed app, assigned to one group that holds one iPhone on osVersion.
// Nothing is published yet.
func newUpdatesFixture(t *testing.T, osVersion string) updatesFixture {
	t.Helper()
	f := updatesFixture{catalogueStoreFixture: newCatalogueStoreFixture(t)}
	const serial, bundle = "fixture-serial-1", "app.example.fixture"
	f.device = f.seedDeclarativeInstallDevice(t, serial)
	f.setOS(t, osVersion)
	f.group = f.seedGroup(t, "updates-group")
	f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, f.group, f.device)
	// The row a server had before the choice existed: the column's default.
	f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,install_mode) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),'required')`, uuid.New(), f.uid, updatesAdam, updatesPricing, f.group, f.session.UserID)
	f.syncInstalls(t)
	if err := recordBundle(f.ctx, f.h.ApplicationPool(), ContentMetadata{AdamID: updatesAdam, BundleID: bundle}); err != nil {
		t.Fatal(err)
	}
	f.prepare(t, Associate, "fixture-event-associate", []Assignment{{updatesAdam, updatesPricing, serial}})
	secret := []byte("constructed-webhook-secret")
	if err := f.tx(func(tx pgx.Tx) error {
		return ApplyNotificationTx(f.ctx, tx, f.uid, secret, secret, fixture(t, "notification.json"))
	}); err != nil {
		t.Fatal(err)
	}
	f.target = installTarget{Enrolment: f.device, Adam: updatesAdam, Pricing: updatesPricing, Serial: serial, Bundle: bundle}
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id FROM mdm_apps_books_installs WHERE enrolment_id=$1`, f.device).Scan(&f.target.ID); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f updatesFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
}

func (f updatesFixture) setOS(t *testing.T, version string) {
	t.Helper()
	f.exec(t, `UPDATE mdm_devices SET os_version=$2 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, f.device, version)
}

func (f updatesFixture) publish(t *testing.T) {
	t.Helper()
	if err := queueInstall(f.ctx, f.h.ApplicationPool(), f.uid, f.target); err != nil {
		t.Fatal(err)
	}
}

// published returns the app's revision, its update value ("" when the key is
// absent) and the token the device sees for it.
func (f updatesFixture) published(t *testing.T) (revision uuid.UUID, updates, token string) {
	t.Helper()
	identifier := declarative.ManagedAppPrefix + f.target.ID.String()
	var payload []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT r.id,r.payload,
 COALESCE((SELECT e->>'ServerToken' FROM mdm_enrolment_declaration_manifests m,jsonb_path_query(m.manifest::jsonb,'$.** ? (@.Identifier == $id)',jsonb_build_object('id',$2::text)) e WHERE m.enrolment_id=$3 LIMIT 1),'')
 FROM mdm_apps_books_installs i JOIN mdm_declarations d ON d.id=i.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE i.id=$1`, f.target.ID, identifier, f.device).Scan(&revision, &payload, &token); err != nil {
		t.Fatal(err)
	}
	var body struct {
		UpdateBehavior struct{ AutomaticAppUpdates string }
	}
	if err := json.Unmarshal(payload, &body); err != nil || token == "" {
		t.Fatalf("published app %s, token %q: %v", payload, token, err)
	}
	return revision, body.UpdateBehavior.AutomaticAppUpdates, token
}

func TestNewAppCarriesTheAutomaticUpdateChoice(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		os, group, other, direct, want string
	}{
		"unset is always on":                {os: "26.0", want: "AlwaysOn"},
		"a group's choice":                  {os: "26.0", group: "always-off", want: "AlwaysOff"},
		"the store settings":                {os: "27.3", group: "store-settings", want: "StoreSettings"},
		"an older release gets no key":      {os: "18.7", want: ""},
		"on wins between groups":            {os: "26.0", group: "always-off", other: "always-on", want: "AlwaysOn"},
		"store settings win over off":       {os: "26.0", group: "always-off", other: "store-settings", want: "StoreSettings"},
		"a direct assignment wins over all": {os: "26.0", group: "always-on", other: "store-settings", direct: "always-off", want: "AlwaysOff"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newUpdatesFixture(t, tc.os)
			if tc.group != "" {
				f.exec(t, `UPDATE mdm_apps_books_group_assignments SET automatic_updates=$2 WHERE group_id=$1`, f.group, tc.group)
			}
			if tc.other != "" {
				other := f.seedGroup(t, "other-updates-group")
				f.exec(t, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, other, f.device)
				f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,automatic_updates) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),$7)`, uuid.New(), f.uid, updatesAdam, updatesPricing, other, f.session.UserID, tc.other)
				// A group that does not hold the device has no say.
				elsewhere := f.seedGroup(t, "updates-group-elsewhere")
				f.exec(t, `INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())`, uuid.New(), f.uid, updatesAdam, updatesPricing, elsewhere, f.session.UserID)
			}
			if tc.direct != "" {
				f.exec(t, `INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at,automatic_updates) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),$7)`, uuid.New(), f.uid, updatesAdam, updatesPricing, f.device, f.session.UserID, tc.direct)
			}
			f.publish(t)
			if _, got, _ := f.published(t); got != tc.want {
				t.Fatalf("AutomaticAppUpdates = %q, want %q", got, tc.want)
			}
		})
	}
}

// An app that a device already has gets the saved choice through one revision of
// the same declaration. Apple does not say that a revised app keeps its data, so
// a pass that finds the right value must change nothing.
func TestInstalledAppGetsTheAutomaticUpdateChoiceOnce(t *testing.T) {
	t.Parallel()
	f := newUpdatesFixture(t, "18.7")
	f.publish(t)
	revision, updates, token := f.published(t)
	if updates != "" {
		t.Fatalf("the app must start as delivered before the choice existed, got %q", updates)
	}
	pool := f.h.ApplicationPool()
	delivery := &appconfig.DeclarativeDelivery{Envelope: &brewcrypto.InstanceDEKManager{}, Publisher: declarativeEngine(pool)}
	declaration := func() (id uuid.UUID, rest string) {
		t.Helper()
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT d.id,(r.payload-'UpdateBehavior')::text FROM mdm_apps_books_installs i
 JOIN mdm_declarations d ON d.id=i.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id
 JOIN mdm_declaration_assignments a ON a.declaration_id=d.id AND a.enrolment_id=i.enrolment_id WHERE i.id=$1 AND i.retired_at IS NULL`, f.target.ID).Scan(&id, &rest); err != nil {
			t.Fatal(err)
		}
		return id, rest
	}
	firstID, firstRest := declaration()
	// Every pass a server makes. want is the value the device should now see.
	pass := func(when, want string) {
		t.Helper()
		f.syncInstalls(t)
		f.publish(t)
		if err := withdrawRetiredDeclarations(f.ctx, pool, f.uid); err != nil {
			t.Fatal(err)
		}
		if _, err := appconfig.SweepPage(f.ctx, pool, uuid.Nil, 32, time.Now().Add(time.Hour), delivery, nil, nil); err != nil {
			t.Fatal(err)
		}
		gotRevision, got, gotToken := f.published(t)
		if got != want {
			t.Fatalf("%s: AutomaticAppUpdates = %q, want %q", when, got, want)
		}
		if changed := want != updates; (gotRevision != revision) != changed || (gotToken != token) != changed {
			t.Fatalf("%s: revision %s to %s, token %q to %q, want changed %t", when, revision, gotRevision, token, gotToken, changed)
		}
		if id, rest := declaration(); id != firstID || rest != firstRest {
			t.Fatalf("%s: declaration %s %s became %s %s", when, firstID, firstRest, id, rest)
		}
		revision, updates, token = gotRevision, got, gotToken
	}
	installed := func(devices, alwaysOn uint64) {
		t.Helper()
		asset := Asset{AdamID: updatesAdam, PricingParam: updatesPricing}
		all, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := all.InstalledApps; got.Devices != devices || got.AlwaysOn != alwaysOn || len(got.Groups) != 1 || got.Groups[0] != (InstalledGroupApps{f.group, devices, alwaysOn}) {
			t.Fatalf("installed apps %+v, want %d devices, %d always on", got, devices, alwaysOn)
		}
		one, err := f.service.ReadAssignmentDevicePage(f.ctx, f.session, f.uid, asset, uuid.Nil, &f.device)
		if err != nil || one.InstalledApps.Devices != devices || one.InstalledApps.AlwaysOn != alwaysOn || one.InstalledApps.Groups != nil {
			t.Fatalf("one device: %+v: %v", one.InstalledApps, err)
		}
	}

	pass("on a release without the key", "")
	installed(0, 0)
	f.setOS(t, "26.0")
	installed(1, 0)
	pass("after the device can take the key", "AlwaysOn")
	installed(1, 1)
	pass("on a second pass", "AlwaysOn")

	// An edit needs the app in the library's recorded catalogue page.
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `UPDATE mdm_apps_books_catalogue_rows SET adam_id=$1 WHERE adam_id='opaque-id' AND pricing_param=$2`, updatesAdam, updatesPricing)
	for _, step := range []struct{ choice, want string }{
		{AutomaticUpdatesAlwaysOff, "AlwaysOff"}, {AutomaticUpdatesStoreSettings, "StoreSettings"}, {AutomaticUpdatesAlwaysOn, "AlwaysOn"},
	} {
		if err := f.service.ReplaceInstallAssignment(f.ctx, f.session, f.unit.ID, updatesAdam, updatesPricing, []string{f.group.String()}, nil, "", nil, nil, map[string]string{f.group.String(): step.choice}); err != nil {
			t.Fatal(err)
		}
		if got := f.assignment(t, updatesAdam, updatesPricing).Groups; len(got) != 1 || got[0].AutomaticUpdates != step.choice {
			t.Fatalf("saved %q, read %+v", step.choice, got)
		}
		pass("after choosing "+step.choice, step.want)
		pass("again after choosing "+step.choice, step.want)
	}

	// A direct assignment decides, so the group no longer counts the device.
	f.exec(t, `INSERT INTO mdm_apps_books_enrolment_assignments(id,unit_id,adam_id,pricing_param,enrolment_id,assigned_by_user_id,assigned_at,automatic_updates) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),'always-off')`, uuid.New(), f.uid, updatesAdam, updatesPricing, f.device, f.session.UserID)
	pass("after a direct assignment", "AlwaysOff")
	out, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, Asset{AdamID: updatesAdam, PricingParam: updatesPricing}, uuid.Nil)
	if err != nil || out.InstalledApps.Devices != 1 || out.InstalledApps.Groups[0].Devices != 0 {
		t.Fatalf("installed apps with a direct assignment %+v: %v", out.InstalledApps, err)
	}
}

// A pinned version turns updates off, so the app is left alone.
func TestPinnedAppKeepsItsDeclaration(t *testing.T) {
	t.Parallel()
	f := newUpdatesFixture(t, "18.7")
	f.publish(t)
	f.setOS(t, "26.0")
	pinned := uuid.New()
	f.exec(t, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) SELECT $2,d.id,jsonb_set(r.payload,'{InstallBehavior,Version}','123')
 FROM mdm_apps_books_installs i JOIN mdm_declarations d ON d.id=i.declaration_id JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE i.id=$1`, f.target.ID, pinned)
	f.exec(t, `UPDATE mdm_declarations d SET current_revision_id=$2 FROM mdm_apps_books_installs i WHERE i.id=$1 AND d.id=i.declaration_id`, f.target.ID, pinned)
	before, _, _ := f.published(t)
	pool := f.h.ApplicationPool()
	delivery := &appconfig.DeclarativeDelivery{Envelope: &brewcrypto.InstanceDEKManager{}, Publisher: declarativeEngine(pool)}
	if _, err := appconfig.SweepPage(f.ctx, pool, uuid.Nil, 32, time.Now().Add(time.Hour), delivery, nil, nil); err != nil {
		t.Fatal(err)
	}
	if after, updates, _ := f.published(t); after != before || updates != "" {
		t.Fatalf("a pinned app was revised: %s to %s, %q", before, after, updates)
	}
}

func TestReportedVersionFollowsTheDevice(t *testing.T) {
	t.Parallel()
	f := newUpdatesFixture(t, "26.0")
	f.publish(t)
	read := func() DeviceInstall {
		t.Helper()
		out, err := f.service.ReadDeviceInstalls(f.ctx, f.session, f.device)
		if err != nil || len(out.Installs) != 1 {
			t.Fatalf("device installs %+v: %v", out, err)
		}
		return out.Installs[0]
	}
	if got := read(); got.ReportedVersion != nil {
		t.Fatalf("an unreported app has version %q", *got.ReportedVersion)
	}
	entry := `{"identifier":"app.example.fixture","declaration-identifier":"` + declarative.ManagedAppPrefix + f.target.ID.String() + `","state":"managed","update-state":"failed","version":"451"`
	for list, want := range map[string]string{`[` + entry + `}]`: "451", `[` + entry + `,"short-version":"4.5"}]`: "4.5"} {
		f.reportManagedApps(t, f.device, list)
		got := read()
		if got.ReportedVersion == nil || *got.ReportedVersion != want || got.State != InstallManaged || got.Reason == nil || *got.Reason != "failed" {
			t.Fatalf("install %+v, want version %s with a failed update", got, want)
		}
	}
}
