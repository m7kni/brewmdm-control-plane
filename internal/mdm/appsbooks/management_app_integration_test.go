package appsbooks

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// An Optional offer shows on an iPhone or iPad only inside the management app,
// so both reads say whether that app is there. The state is advice: assigning
// an Optional app is never refused for it (#4391).
func TestHandheldManagementAppAdviceNeverBlocksOptionalAssignment(t *testing.T) {
	t.Parallel()
	f := newCatalogueStoreFixture(t)
	f.freshen(t)
	if _, err := f.record(f.observe(t, false, time.Date(2026, 11, 2, 9, 0, 0, 0, time.UTC))); err != nil {
		t.Fatal(err)
	}
	const adam, pricing, managementApp = "opaque-id", "STDQ", "com.example.selfservice"
	asset := Asset{AdamID: adam, PricingParam: pricing}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	phone := f.seedDeclarativeInstallDevice(t, "fixture-handheld-1")
	idle := f.seedDeclarativeInstallDevice(t, "fixture-handheld-2")
	mac := f.seedInstallMac(t, "fixture-mac-1")
	group := f.seedGroup(t, "optional offer group")
	for _, member := range []uuid.UUID{phone, mac} {
		exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, member)
	}
	// AC5: no management app is named, and the Optional assignment is accepted.
	if err := f.service.ReplaceInstallAssignment(f.ctx, f.session, f.unit.ID, adam, pricing, []string{group.String()}, nil, "optional", nil, nil, nil); err != nil {
		t.Fatalf("an Optional assignment was refused for a missing management app: %v", err)
	}
	f.syncInstalls(t)

	installs := func(enrolment uuid.UUID) DeviceInstallRead {
		t.Helper()
		read, err := f.service.ReadDeviceInstalls(f.ctx, f.session, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		return read
	}
	wantPhone := func(want string) {
		t.Helper()
		read := installs(phone)
		if len(read.Installs) != 1 || read.Installs[0].InstallMode != "Optional" {
			t.Fatalf("the iPhone has no Optional install: %+v", read.Installs)
		}
		if read.ManagementApp == nil || *read.ManagementApp != want {
			t.Fatalf("iPhone management app = %v, want %s", read.ManagementApp, want)
		}
	}
	wantGap := func(count uint64) {
		t.Helper()
		page, err := f.service.ReadAssignmentDevices(f.ctx, f.session, f.uid, asset, uuid.Nil)
		if err != nil {
			t.Fatal(err)
		}
		gap := page.OptionalWithoutManagementApp
		if gap == nil || gap.Count != count || uint64(len(gap.EnrolmentIDs)) != count || (count == 1 && gap.EnrolmentIDs[0] != phone) {
			t.Fatalf("optional offers without the management app = %+v, want %d (the Mac never counts)", gap, count)
		}
	}
	wantPhone(ManagementAppNotConfigured)
	wantGap(1)

	exec(`INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
VALUES('mdm.managementApp.bundleId',to_jsonb($1::text),1,$2,$3,clock_timestamp())`, managementApp, f.session.UserID, f.session.ID)
	wantPhone(ManagementAppNotReported)
	wantGap(1)

	// Only the named app in the managed state counts.
	f.reportManagedApps(t, phone, `[{"identifier":"com.example.other","state":"managed"},{"identifier":"`+managementApp+`","state":"optional"}]`)
	wantPhone(ManagementAppNotReported)
	f.reportManagedApps(t, phone, `[{"identifier":"`+managementApp+`","state":"managed"}]`)
	wantPhone(ManagementAppInstalled)
	wantGap(0)

	// An unreadable projection leaves its own device unconfirmed; it never
	// fails either read.
	exec(`UPDATE mdm_enrolment_device_facts SET device_facts=device_facts || '{"unexpected":true}'::jsonb WHERE enrolment_id=$1`, phone)
	wantPhone(ManagementAppNotReported)
	wantGap(1)
	exec(`UPDATE mdm_enrolment_device_facts SET device_facts=device_facts - 'unexpected' WHERE enrolment_id=$1`, phone)
	wantGap(0)

	// A report from an earlier authentication generation is not current.
	exec(`UPDATE mdm_devices SET authentication_generation=$2
 WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, phone, uuid.New())
	wantPhone(ManagementAppNotReported)
	wantGap(1)

	// A device with no Optional offer has a state but nothing to show it for.
	if read := installs(idle); len(read.Installs) != 0 || read.ManagementApp == nil || *read.ManagementApp != ManagementAppNotReported {
		t.Fatalf("iPhone without offers: %+v", read)
	}
	// macOS keeps its own read: no management app state on the device installs.
	if read := installs(mac); read.ManagementApp != nil || read.Assignments == nil {
		t.Fatalf("the Mac read changed: %+v", read)
	}
}
