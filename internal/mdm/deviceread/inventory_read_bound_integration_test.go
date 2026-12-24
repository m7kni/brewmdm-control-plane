package deviceread

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

// #4545 AC3: the device read of a Mac with several thousand apps returns every
// stored fact rather than refusing the read.
func TestDeviceReadReturnsALongMacApplicationList(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	channel, enrolment := "long-list-mac", uuid.New()
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'owner')`, enrolment)
	commandID := uuid.New()
	exec(`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'InstalledApplicationList','command',clock_timestamp()+interval '1 hour')`, commandID, uuid.NewString())
	const apps, fields = 3000, 6
	exec(`INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at)
SELECT $1,$2,'InstalledApplicationList','InstalledApplicationList/InstalledApplicationList/'||app||'/Field'||field,to_jsonb('com.example.application'||app),clock_timestamp()
FROM generate_series(1,$3::int) app, generate_series(1,$4::int) field`, enrolment, commandID, apps, fields)

	var result MDMDeclarative
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, channel, 10_000)
		return err
	}); err != nil {
		t.Fatalf("device read of %d apps refused: %v", apps, err)
	}
	if len(result.Channels) != 1 || len(result.Channels[0].InventoryFacts) != apps*fields {
		t.Fatalf("device read channels %d, want every one of %d facts", len(result.Channels), apps*fields)
	}
}

// A stored status document larger than 1 MiB is one that ingestion accepts, so
// the device read must return it rather than refuse the device.
func TestDeviceReadReturnsALongStatusDocument(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startDeviceReadHarness(t)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	channel, enrolment, report := "long-status-mac", uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices (device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','26.0','macos','Mac',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments (id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES ($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolment, channel)
	exec(`INSERT INTO mdm_enrolment_declarative_state (enrolment_id,enabled_by) VALUES ($1,'owner')`, enrolment)
	exec(`INSERT INTO mdm_declaration_status_reports (id,enrolment_id,report,report_digest,authentication_generation)
SELECT $1,$2,'{}'::jsonb,sha256('fixture'::bytea),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, report, enrolment, channel)

	elements := make([]map[string]string, 3300)
	for i := range elements {
		elements[i] = map[string]string{"identifier": strconv.Itoa(i)}
	}
	list, err := json.Marshal(elements)
	if err != nil {
		t.Fatal(err)
	}
	names := []string{"account.list.caldav", "account.list.carddav", "account.list.google"}
	var items []statusfacts.ItemValue
	for _, name := range names {
		items = append(items, statusfacts.ItemValue{Name: name, Value: list})
	}
	document, err := statusfacts.Apply(statusfacts.DeviceFacts{}, items, true, report, time.Now(), names)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(document)
	if err != nil || len(encoded) <= 1<<20 {
		t.Fatalf("fixture document is %d bytes, want over 1 MiB: %v", len(encoded), err)
	}
	exec(`INSERT INTO mdm_enrolment_device_facts(enrolment_id,projection_version,device_facts,last_applied_report_id,updated_at,authentication_generation)
SELECT $1,$2,$3,$4,clock_timestamp(),authentication_generation FROM mdm_devices WHERE device_channel_id=$5`, enrolment, document.SchemaVersion, encoded, report, channel)

	var result MDMDeclarative
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		result, err = readMDMDeclarative(ctx, tx, channel, 10_000)
		return err
	}); err != nil {
		t.Fatalf("device read of a %d byte status document refused: %v", len(encoded), err)
	}
	if len(result.Channels) != 1 {
		t.Fatalf("device read channels %d, want 1", len(result.Channels))
	}
}
