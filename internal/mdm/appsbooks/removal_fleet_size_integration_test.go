package appsbooks

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// One managed app removal reaches a whole group, both when a person removes the
// app and when an edit of the assignment takes it off. Neither is held to the
// size of a console page.
func TestManagedAppRemovalReachesAFleetSizedGroup(t *testing.T) {
	t.Parallel()
	const devices = 120
	f := newCatalogueStoreFixture(t)
	const assigned, direct, adam, pricing = "app.example.assigned", "app.example.direct", "333333", "STDQ"
	group := f.seedGroup(t, "fleet-removal-group")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(t.Context(), sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	if err := recordBundle(t.Context(), f.h.ApplicationPool(), ContentMetadata{AdamID: adam, BundleID: assigned}); err != nil {
		t.Fatal(err)
	}
	// Every iPhone has acknowledged the install that the assignment made.
	exec(`CREATE TABLE fixture_phone AS SELECT 'EXAMPLE'||i AS serial,'fleet-removal-'||i AS channel,gen_random_uuid() AS id,gen_random_uuid() AS generation,gen_random_uuid() AS command,gen_random_uuid() AS queue FROM generate_series(1,$1::int) AS i`, devices)
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation,serial_number) SELECT channel,'iOS','18.4','ios','iPhone',generation,serial FROM fixture_phone`)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) SELECT id,channel,channel,'device',true,1,'fixture.topic','fixture-magic','aa',true FROM fixture_phone`)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) SELECT id,8191 FROM fixture_phone`)
	exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) SELECT command,gen_random_uuid()::text,'InstallApplication','fixture',clock_timestamp()+interval '1 day' FROM fixture_phone`)
	exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) SELECT queue,id,command,1,'acknowledged' FROM fixture_phone`)
	exec(`INSERT INTO mdm_apps_books_installs(id,unit_id,adam_id,pricing_param,enrolment_id,serial_number,queue_id,queued_at,queued_authentication_generation) SELECT gen_random_uuid(),$1,$2,$3,id,serial,queue,clock_timestamp(),generation FROM fixture_phone`, f.uid, adam, pricing)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) SELECT $1,1,id FROM fixture_phone`, group)
	exec(`INSERT INTO mdm_apps_books_group_assignments(id,unit_id,adam_id,pricing_param,group_id,assigned_by_user_id,assigned_at,remove_on_unassign) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp(),true)`, uuid.New(), f.uid, adam, pricing, group, f.session.UserID)
	exec(`ANALYZE`)
	checks := func(bundle string) (count int) {
		t.Helper()
		if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_managed_app_removal_checks WHERE bundle_identifier=$1`, bundle).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	request := RemovalRequest{BundleIdentifier: direct, TargetKind: "group", TargetID: group}
	start := time.Now()
	preview, err := f.service.PreviewRemoval(t.Context(), f.session, request)
	if err != nil {
		t.Fatalf("preview a removal from %d devices: %v", devices, err)
	}
	receipt, err := f.service.RequestRemoval(t.Context(), f.session, request, preview.Confirmation)
	if err != nil {
		t.Fatalf("remove an app from %d devices: %v", devices, err)
	}
	t.Logf("removal from %d devices: %s", devices, time.Since(start))
	outcomes, err := f.service.ReadRemoval(t.Context(), f.session, receipt.RequestID)
	if err != nil || len(preview.EnrolmentIDs) != devices || receipt.ChecksQueued != devices || len(outcomes) != devices || checks(direct) != devices {
		t.Fatalf("removal previewed %d, queued %d, read %d, %v", len(preview.EnrolmentIDs), receipt.ChecksQueued, len(outcomes), err)
	}

	start = time.Now()
	if err := f.service.ReplaceAssignment(t.Context(), f.session, f.unit.ID, adam, pricing, nil); err != nil {
		t.Fatalf("withdraw an assignment from %d devices: %v", devices, err)
	}
	t.Logf("withdrawal from %d devices: %s", devices, time.Since(start))
	if got := checks(assigned); got != devices {
		t.Fatalf("the withdrawal queued %d removals, want %d", got, devices)
	}
}
