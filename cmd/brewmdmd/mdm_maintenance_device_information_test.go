package main

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmschema "github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"github.com/micromdm/plist"
)

func TestMDMMaintenanceRefreshesStorageOnEligibleDeviceEnrolments(t *testing.T) {
	ctx := t.Context()
	pool := startLedgerSchemaHarness(t).ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	seed := func(platform, family, version string, rights int64) uuid.UUID {
		t.Helper()
		id := uuid.New()
		channel := "storage-maintenance-" + id.String()
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version) VALUES($1,$2,$3,$4)`, channel, platform, family, version)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
 VALUES($1,$2,$2,'device',true,false,'com.example.test','magic','aa',1)`, id, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rights)
		return id
	}
	right := mdmschema.AppleAccessRightBits["AllowQueryDeviceInformation"]
	phone := seed("ios", "iPhone", "26.1", right)
	mac := seed("macos", "Mac", "15.6", right)
	seed("macos", "Mac", "11.7", right) // Capacity on this version is not in GB.
	seed("ios", "iPhone", "26.1", 0)    // No issued information right.
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := service.(*periodicMDMMaintenanceRunner)
	for range 2 {
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := pool.Query(ctx, `SELECT q.enrolment_id,c.raw_payload FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id WHERE c.request_type='DeviceInformation'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	seen := make(map[uuid.UUID]bool)
	for rows.Next() {
		var id uuid.UUID
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			t.Fatal(err)
		}
		if seen[id] || (id != phone && id != mac) {
			t.Fatalf("duplicate or ineligible refresh for %s", id)
		}
		seen[id] = true
		var wire struct {
			Command struct{ Queries []string }
		}
		if err := plist.Unmarshal(raw, &wire); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"AvailableDeviceCapacity", "DeviceCapacity", "DeviceName"} {
			if !slices.Contains(wire.Command.Queries, name) {
				t.Errorf("refresh omitted %s: %v", name, wire.Command.Queries)
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if !seen[phone] || !seen[mac] {
		t.Fatalf("maintenance queued refreshes for %d enrolments; want the eligible Mac and iPhone", len(seen))
	}
}
