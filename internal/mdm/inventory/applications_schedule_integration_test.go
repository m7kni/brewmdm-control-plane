package inventory

import (
	"context"
	"io/fs"
	"os"
	"slices"
	"sort"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
	"github.com/micromdm/plist"
)

func startCurrentSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	fragments := fstest.MapFS{}
	names, err := fs.Glob(os.DirFS("../../../db/schema"), "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(os.DirFS("../../../db/schema"), name)
		if err != nil {
			t.Fatal(err)
		}
		fragments[name] = &fstest.MapFile{Data: raw}
	}
	source, err := appschema.Build(fragments)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

// BMC-0439 AC2 and #4543 AC1: supervised and device-enrolled iPhones, iPads and
// Macs are asked for every installed app once per cadence. User Enrollment, a
// user channel, a retired channel, a device without the issued
// AllowQueryApplications right and a disabled enrolment are never scheduled,
// and a due device is asked once, not twice.
func TestInstalledApplicationsSweepSchedulesSupervisedAndDeviceEnrolled(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	type device struct {
		name, platform, family, os, kind string
		supervised, enabled              bool
		rights                           int64
	}
	devices := []device{
		{"supervised-iphone", "ios", "iPhone", "iOS", "device", true, true, 8191},
		{"device-ipad", "ios", "iPad", "iOS", "device", false, true, 8191},
		{"user-enrolled-iphone", "ios", "iPhone", "iOS", "user-enrollment-device", false, true, 8191},
		{"supervised-mac", "macos", "Mac", "macOS", "device", true, true, 8191},
		{"device-mac", "macos", "Mac", "macOS", "device", false, true, 8191},
		{"user-enrolled-mac", "macos", "Mac", "macOS", "user-enrollment-device", false, true, 8191},
		{"mac-without-app-right", "macos", "Mac", "macOS", "device", true, true, 16},
		{"retired-mac", "macos", "Mac", "macOS", "device", true, true, 8191},
		{"user-channel-mac", "macos", "Mac", "macOS", "user", true, true, 8191},
		{"iphone-without-app-right", "ios", "iPhone", "iOS", "device", true, true, 16},
		{"disabled-iphone", "ios", "iPhone", "iOS", "device", true, false, 8191},
	}
	ids := map[string]uuid.UUID{}
	for _, d := range devices {
		id := uuid.New()
		ids[d.name] = id
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,$2,$3,$4,'26.0')`, d.name, d.platform, d.family, d.os); err != nil {
			t.Fatal(err)
		}
		normalised := d.name
		var userChannel *string
		if d.kind == "user" {
			channel := d.name + "-user"
			userChannel, normalised = &channel, d.name+":"+channel
			if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, channel, d.name); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$3,$4,$5,$6,CASE WHEN $6 THEN 1 ELSE 0 END,CASE WHEN $6 THEN 'topic' END,CASE WHEN $6 THEN 'magic' END,CASE WHEN $6 THEN 'aa' END,$7)`, id, normalised, d.name, userChannel, d.kind, d.enabled, d.supervised); err != nil {
			t.Fatal(err)
		}
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, d.rights); err != nil {
			t.Fatal(err)
		}
	}
	owner := uuid.New()
	if _, err := rolefixture.Create(ctx, h.MigrationPool(), rolefixture.RoleSpec{UserID: owner, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `WITH receipt AS (INSERT INTO mdm_enrolment_retirement_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,target_enrolment_id,device_channel_id,retired_at,enrolment_count,identity_count,lineage_count,parked_command_count)
 SELECT gen_random_uuid(),sha256(id::text::bytea),$2,sha256(id::text::bytea),id,device_channel_id,clock_timestamp(),1,1,1,0 FROM mdm_enrolments WHERE id=$1 RETURNING id,device_channel_id)
 INSERT INTO mdm_retired_device_channels(device_channel_id,retirement_id,retired_at) SELECT device_channel_id,id,clock_timestamp() FROM receipt`, ids["retired-mac"], owner); err != nil {
		t.Fatal(err)
	}
	scheduled := func() []string {
		t.Helper()
		rows, err := h.ApplicationPool().Query(ctx, `SELECT e.normalised_id FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN mdm_enrolments e ON e.id=q.enrolment_id WHERE c.request_type='InstalledApplicationList' ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var names []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Fatal(err)
			}
			names = append(names, name)
		}
		return names
	}
	now := time.Now().UTC()
	count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"device-ipad", "device-mac", "supervised-iphone", "supervised-mac"}
	got := scheduled()
	sort.Strings(got)
	if count != len(want) || !slices.Equal(got, want) {
		t.Fatalf("scheduled %d %v, want %v", count, got, want)
	}
	// FileVault has its own path: the scheduled SecurityInfo stays off Macs.
	if count, err := SweepIOSSecurityInfo(ctx, h.ApplicationPool(), now); err != nil || count != 2 {
		t.Fatalf("SecurityInfo sweep queued %d, want the iPhone and iPad only: %v", count, err)
	}
	// The queued command asks for every app.
	var raw []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, ids["supervised-iphone"]).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Command map[string]any
	}
	if err := plist.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	if wire.Command["RequestType"] != "InstalledApplicationList" || wire.Command["ManagedAppsOnly"] != false {
		t.Fatalf("queued command = %#v", wire.Command)
	}
	// An open request is never doubled, and neither is one inside the cadence.
	if count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now.Add(time.Minute)); err != nil || count != 0 {
		t.Fatalf("second sweep queued %d: %v", count, err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=ANY($1::uuid[])`, []uuid.UUID{ids["supervised-iphone"], ids["device-ipad"], ids["supervised-mac"], ids["device-mac"]}); err != nil {
		t.Fatal(err)
	}
	if count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now.Add(time.Hour)); err != nil || count != 0 {
		t.Fatalf("sweep inside the cadence queued %d: %v", count, err)
	}
	// After the cadence all are asked again.
	if count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now.Add(limits.cadence()+time.Minute)); err != nil || count != len(want) {
		t.Fatalf("sweep after the cadence queued %d: %v", count, err)
	}
}

// A device in Lost Mode answers every other command with 12078, so the
// schedule leaves it alone: either its last DeviceInformation reports Lost
// Mode, or a command was parked for Lost Mode after its last acknowledgement.
// A later acknowledgement (Lost Mode disabled) makes it due again.
func TestInstalledApplicationsSweepSkipsLostModeDevices(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(name string) uuid.UUID {
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES($1,'ios','iPhone','iOS','26.0')`, name)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, name)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id)
		return id
	}
	command := func(enrolment uuid.UUID, requestType, state, reason, status string) {
		commandID, queueID := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at) VALUES($1,$2,$3,'command',clock_timestamp()+interval '1 hour')`, commandID, uuid.NewString(), requestType)
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,parked_at,park_reason) VALUES($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),$4,CASE WHEN $4='parked' THEN clock_timestamp() END,NULLIF($5,''))`, queueID, enrolment, commandID, state, reason)
		if status != "" {
			exec(`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload) VALUES($1,$2,$3,$4,'result')`, queueID, enrolment, commandID, status)
		}
		if requestType == "DeviceInformation" {
			exec(`INSERT INTO mdm_inventory_facts(enrolment_id,command_id,request_type,path,value,observed_at) VALUES($1,$2,'DeviceInformation','DeviceInformation/QueryResponses/IsMDMLostModeEnabled','true'::jsonb,clock_timestamp())`, enrolment, commandID)
		}
	}
	reported := seed("lost-mode-reported")
	command(reported, "DeviceInformation", "acknowledged", "", "Acknowledged")
	parked := seed("lost-mode-parked")
	command(parked, "ProfileList", "acknowledged", "", "Acknowledged")
	command(parked, "ProfileList", "parked", "lost-mode", "")
	ordinary := seed("ordinary-iphone")
	now := time.Now().UTC()
	if count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now); err != nil || count != 1 {
		t.Fatalf("sweep queued %d: %v", count, err)
	}
	if count, err := SweepIOSSecurityInfo(ctx, h.ApplicationPool(), now); err != nil || count != 1 {
		t.Errorf("SecurityInfo sweep queued %d, want 1: %v", count, err)
	}
	for id, want := range map[uuid.UUID]bool{reported: false, parked: false, ordinary: true} {
		queued, err := EnqueueScheduledInstalledApplications(ctx, h.ApplicationPool(), id, now)
		if err != nil || queued {
			t.Fatalf("locked recheck queued %v for %s: %v", queued, id, err)
		}
		var count int
		for _, requestType := range []string{"InstalledApplicationList", "SecurityInfo"} {
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type=$2`, id, requestType).Scan(&count); err != nil || (count == 1) != want {
				t.Errorf("enrolment %s has %d %s requests, want queued=%v (%v)", id, count, requestType, want, err)
			}
		}
	}
	// Lost Mode disabled: an acknowledgement after the park makes it due.
	command(parked, "DisableLostMode", "acknowledged", "", "Acknowledged")
	if queued, err := EnqueueScheduledInstalledApplications(ctx, h.ApplicationPool(), parked, now); err != nil || !queued {
		t.Fatalf("device out of Lost Mode not asked: %v %v", queued, err)
	}
	// The reported device leaves Lost Mode: the acknowledged DisableLostMode is
	// newer than the stale IsMDMLostModeEnabled report, so the sweep asks it.
	command(reported, "DisableLostMode", "acknowledged", "", "Acknowledged")
	if count, err := SweepInstalledApplications(ctx, h.ApplicationPool(), now); err != nil || count != 1 {
		t.Fatalf("sweep after Lost Mode ended queued %d: %v", count, err)
	}
	if count, err := SweepIOSSecurityInfo(ctx, h.ApplicationPool(), now); err != nil || count != 2 {
		t.Errorf("SecurityInfo sweep after Lost Mode ended queued %d, want 2: %v", count, err)
	}
	var asked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1 AND c.request_type='InstalledApplicationList'`, reported).Scan(&asked); err != nil || asked != 1 {
		t.Fatalf("recovered device requests = %d (%v)", asked, err)
	}
}

// #1699 AC2 and AC3: the SecurityInfo and InstalledApplicationList schedules
// are separate. Shortening only one makes only that query due, at both the
// candidate selection and the locked recheck.
func TestScheduledIOSInventoryIntervalsAreIndependent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startCurrentSchema(t)
	pool := h.ApplicationPool()
	id := uuid.New()
	for _, sql := range []string{
		`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES('independent-iphone','ios','iPhone','iOS','26.0')`,
	} {
		if _, err := pool.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,'independent-iphone','independent-iphone','device',true,1,'topic','magic','aa',true)`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, id); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if count, err := SweepInstalledApplicationsEvery(ctx, pool, now, 0); err != nil || count != 1 {
		t.Fatalf("first applications sweep queued %d: %v", count, err)
	}
	if count, err := SweepIOSSecurityInfoEvery(ctx, pool, now, 0); err != nil || count != 1 {
		t.Fatalf("first security sweep queued %d: %v", count, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Hour)
	// Only the security interval is shortened: only SecurityInfo is due.
	if count, err := SweepInstalledApplicationsEvery(ctx, pool, later, 24*time.Hour); err != nil || count != 0 {
		t.Fatalf("applications on the daily interval queued %d: %v", count, err)
	}
	if count, err := SweepIOSSecurityInfoEvery(ctx, pool, later, time.Hour); err != nil || count != 1 {
		t.Fatalf("security on the hourly interval queued %d: %v", count, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='acknowledged' WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	// The reverse: only the application interval is shortened.
	if count, err := SweepIOSSecurityInfoEvery(ctx, pool, later.Add(time.Minute), 24*time.Hour); err != nil || count != 0 {
		t.Fatalf("security on the daily interval queued %d: %v", count, err)
	}
	if count, err := SweepInstalledApplicationsEvery(ctx, pool, later.Add(time.Minute), time.Hour); err != nil || count != 1 {
		t.Fatalf("applications on the hourly interval queued %d: %v", count, err)
	}
	var apps, security int
	if err := pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE c.request_type='InstalledApplicationList'), count(*) FILTER (WHERE c.request_type='SecurityInfo') FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE q.enrolment_id=$1`, id).Scan(&apps, &security); err != nil || apps != 2 || security != 2 {
		t.Fatalf("queued %d application and %d security requests: %v", apps, security, err)
	}
	// The locked recheck applies the same interval: a device not due at the
	// caller's interval is not queued.
	if queued, err := enqueueScheduledInventory(ctx, pool, id, later.Add(2*time.Minute), scheduledSecurityInfo, 24*time.Hour); err != nil || queued {
		t.Fatalf("locked recheck on the daily interval queued %v: %v", queued, err)
	}
}
