package main

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestMDMMaintenanceInventorySchedulesReadSavedIntervals(t *testing.T) {
	ctx := t.Context()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(channel string, enabled bool, rights int64) uuid.UUID {
		t.Helper()
		id := uuid.New()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation)
 VALUES ($1,'ios','iPhone','26.1',gen_random_uuid())`, channel)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
 VALUES ($1,$2,$2,'device',$3,true,CASE WHEN $3 THEN 'topic' END,CASE WHEN $3 THEN 'magic' END,CASE WHEN $3 THEN 'aa' END,CASE WHEN $3 THEN 1 ELSE 0 END)`, id, channel, enabled)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rights)
		return id
	}
	info := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	inspect := mdmschema.AppleAccessRightBits["AllowInspection"]
	network := mdmschema.AppleAccessRightBits["AllowQueryNetworkInformation"]
	both := seed("schedule-both", true, info|inspect|network)
	informationOnly := seed("schedule-information", true, info)
	profilesOnly := seed("schedule-profiles", true, inspect)
	openProfile := seed("schedule-profile-open", true, inspect)
	disabled := seed("schedule-disabled", false, info|inspect)
	lost := seed("schedule-lost", true, info|inspect)
	for position, kind := range []string{"DeviceInformation", "ProfileList"} {
		command := uuid.New()
		exec(`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,created_at,expires_at)
 VALUES($1,$2,$3,'synthetic',clock_timestamp()-interval '2 hours',clock_timestamp()+interval '1 day')`, command, uuid.NewString(), kind)
		exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,$4,'failed')`, uuid.New(), both, command, position+1)
		if kind == "DeviceInformation" {
			exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state,parked_at,park_reason)
 VALUES($1,$2,$3,1,'parked',clock_timestamp(),'lost-mode')`, uuid.New(), lost, command)
		} else {
			exec(`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state) VALUES($1,$2,$3,1,'queued')`, uuid.New(), openProfile, command)
		}
	}

	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	runner.activationLockDisabled = true
	sweep := func() {
		t.Helper()
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	queued := func(enrolment uuid.UUID) []string {
		t.Helper()
		rows, err := pool.Query(ctx, `SELECT c.request_type FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' ORDER BY c.request_type`, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		got, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	wantQueue := func(label string, id uuid.UUID, want ...string) bool {
		t.Helper()
		if got := queued(id); !slices.Equal(got, want) {
			t.Errorf("%s queued requests = %v, want %v", label, got, want)
			return false
		}
		return true
	}

	saveRuntimeSetting(ctx, t, pool, "mdm.inventory.deviceInformationCadenceSeconds", "3600")
	saveRuntimeSetting(ctx, t, pool, "mdm.inventory.profileListCadenceSeconds", "86400")
	sweep()
	// The same sweep queues due certificate inventory for AllowInspection.
	if wantQueue("shortened information cadence", both, "CertificateList", "DeviceInformation") {
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='DeviceInformation'`, both).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Command struct{ Queries []string }
		}
		if err := plist.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"DeviceName", "BuildVersion", "DeviceCapacity", "AvailableDeviceCapacity", "ServiceSubscriptions"} {
			if !slices.Contains(wire.Command.Queries, key) {
				t.Errorf("scheduled DeviceInformation omitted allowed key %s", key)
			}
		}
	}
	wantQueue("only information right", informationOnly, "DeviceInformation")
	wantQueue("only inspection right", profilesOnly, "CertificateList", "ProfileList")
	wantQueue("disabled enrolment", disabled)
	wantQueue("Lost Mode park", lost)

	// Re-read the saved cadence without rebuilding the runner. An open query
	// still coalesces even when it predates the newly saved interval.
	saveRuntimeSetting(ctx, t, pool, "mdm.inventory.profileListCadenceSeconds", "3600")
	sweep()
	sweep()
	if wantQueue("independent cadence and repeat sweep", both, "CertificateList", "DeviceInformation", "ProfileList") {
		var raw []byte
		if err := pool.QueryRow(ctx, `SELECT c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id
 WHERE q.enrolment_id=$1 AND q.state='queued' AND c.request_type='ProfileList'`, both).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var wire struct {
			Command struct{ RequestType string }
		}
		if err := plist.Unmarshal(raw, &wire); err != nil || wire.Command.RequestType != "ProfileList" {
			t.Errorf("scheduled profile query type = %q; decode error = %v", wire.Command.RequestType, err)
		}
	}
	wantQueue("old open profile query coalesces", openProfile, "CertificateList", "ProfileList")
	wantQueue("Lost Mode park after cadence change", lost)
}
