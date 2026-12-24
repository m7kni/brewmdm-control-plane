package deviceread

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// largeInstalledApplications is a stored envelope of 2000 apps, over 600 KiB:
// more than the raw list's channel budget can spend alongside the rest.
// Synthetic, not a recording.
func largeInstalledApplications(t *testing.T) string {
	t.Helper()
	items := []map[string]any{}
	for index := range 2000 {
		items = append(items, map[string]any{"Identifier": fmt.Sprintf("com.example.application%04d", index), "Name": strings.Repeat("n", 260), "ShortVersion": "1.0", "Version": "100", "DynamicSize": 4096, "IsValidated": true})
	}
	encoded, err := json.Marshal(inventory.InstalledApplications{SchemaVersion: 1, State: "reported", ObservedCount: len(items), Items: items})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

// /api/v1/devices/{id}/mdm reads raw inventory facts against one 1 MiB
// per-channel budget. The installed-application envelope belongs to the
// enrolment detail, never to that raw list, so a large app list next to
// realistic DDM and DeviceInformation data cannot make the device read refuse.
func TestDeviceReadLeavesTheInstalledApplicationEnvelopeOutOfItsBudget(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	channel, enrolment := "budget-iphone", uuid.New()
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'iOS','27.0','ios','iPhone',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'owner')`, enrolment)
	// Realistic DDM status: a managed-app list of about 320 KiB.
	report := uuid.New()
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation) VALUES ($1,$2,'{"Errors":[],"StatusItems":{}}'::jsonb,decode(repeat('33',32),'hex'),(SELECT device.authentication_generation FROM mdm_devices device WHERE device.device_channel_id=$3))`, report, enrolment, channel)
	managed := make([]map[string]any, 0, 900)
	for index := 0; index < 900; index++ {
		managed = append(managed, map[string]any{"identifier": fmt.Sprintf("com.example.managed%04d", index), "name": strings.Repeat("m", 300), "state": "managed"})
	}
	managedJSON, err := json.Marshal(managed)
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_declaration_status_facts (enrolment_id,status_item,path,value,observed_at,report_id) VALUES ($1,'app.managed.list','app.managed.list',$2::jsonb,clock_timestamp(),$3)`, enrolment, string(managedJSON), report)
	// Acknowledged DeviceInformation and InstalledApplicationList replies.
	command := func(requestType, path, value string) {
		commandID, queueID := uuid.New(), uuid.New()
		exec(`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,$3,'command',clock_timestamp()+interval '1 hour')`, commandID, uuid.NewString(), requestType)
		exec(`INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,(SELECT COALESCE(max(queue_position),0)+1 FROM mdm_enrolment_queue WHERE enrolment_id=$2),'acknowledged')`, queueID, enrolment, commandID)
		exec(`INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,'Acknowledged','result')`, queueID, enrolment, commandID)
		exec(`INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,$3,$4,$5::jsonb,clock_timestamp())`, enrolment, commandID, requestType, path, value)
	}
	command("DeviceInformation", "DeviceInformation/QueryResponses/OSVersion", `"27.0"`)
	command("InstalledApplicationList", inventory.InstalledApplicationsPath, largeInstalledApplications(t))

	var result MDMDeclarative
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, channel, 10_000)
		return err
	}); err != nil {
		t.Fatalf("device read refused with a large app list: %v", err)
	}
	if len(result.Channels) != 1 {
		t.Fatalf("channels = %d", len(result.Channels))
	}
	paths := map[string]bool{}
	for _, fact := range result.Channels[0].InventoryFacts {
		paths[fact.Path] = true
	}
	if paths[inventory.InstalledApplicationsPath] || !paths["DeviceInformation/QueryResponses/OSVersion"] {
		t.Fatalf("raw inventory paths = %v", paths)
	}
	encoded, err := json.Marshal(result)
	if err != nil || len(encoded) > 1<<20 {
		t.Fatalf("device read is %d bytes: %v", len(encoded), err)
	}
}
