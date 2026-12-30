package report

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// SeedIOSAppDevice also supplies the scoped reader tests in report_test.
func SeedIOSAppDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, channel, family, state, status, envelope string) uuid.UUID {
	t.Helper()
	enrolment, command, queue := uuid.New(), uuid.New(), uuid.New()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'iOS','27.0','ios',$2,gen_random_uuid())`, []any{channel, family}},
		{`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,'topic','magic','aa',1)`, []any{enrolment, channel}},
		{`INSERT INTO mdm_commands (id,command_uuid,request_type,raw_payload,expires_at) VALUES ($1,$2,'InstalledApplicationList','command',clock_timestamp()+interval '1 hour')`, []any{command, uuid.NewString()}},
		{`INSERT INTO mdm_enrolment_queue (id,enrolment_id,command_id,queue_position,state) VALUES ($1,$2,$3,1,$4)`, []any{queue, enrolment, command, state}},
		{`INSERT INTO mdm_command_results (queue_id,enrolment_id,command_id,status,raw_payload) VALUES ($1,$2,$3,$4,'result')`, []any{queue, enrolment, command, status}},
		{`INSERT INTO mdm_inventory_facts (enrolment_id,command_id,request_type,path,value,observed_at) VALUES ($1,$2,'InstalledApplicationList',$3,$4::jsonb,'2026-01-20T09:00:00Z')`, []any{enrolment, command, inventory.InstalledApplicationsPath, envelope}},
	} {
		if _, err := harness.MigrationPool().Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return enrolment
}

// rowHas is hasRow with the pairs kept whole for every row it tries.
func rowHas(rows []Row, kind string, pairs ...any) bool {
	for _, row := range rows {
		matched := row["kind"] == kind
		for rest := pairs; matched && len(rest) >= 2; rest = rest[2:] {
			key, _ := rest[0].(string)
			matched = row[key] == rest[1]
		}
		if matched {
			return true
		}
	}
	return false
}

// The title patch report counts only MDM-managed apps on acknowledged,
// reported lists, and keeps an app with no update verdict out of up to date.
func TestTitlePatchListsManagedIPhoneAndIPadApps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	harness := startReportSchema(t)
	seedReportState(ctx, t, harness)
	phone := SeedIOSAppDevice(ctx, t, harness, "ios-report-phone", "iPhone", "acknowledged", "Acknowledged",
		`{"schemaVersion":1,"state":"reported","observedCount":3,"items":[
{"Identifier":"com.example.managed","Name":"Managed","ShortVersion":"1.0","Source":"Declarative Device Management","HasUpdateAvailable":true},
{"Identifier":"com.example.own","Name":"Own","ShortVersion":"9.0","HasUpdateAvailable":true},
{"Identifier":"com.example.other","Name":"Other","Version":"7","Source":"Declarative Device Management"}]}`)
	pad := SeedIOSAppDevice(ctx, t, harness, "ios-report-pad", "iPad", "acknowledged", "Acknowledged",
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"com.example.managed","Name":"Managed","ShortVersion":"1.1","Source":"Declarative Device Management","HasUpdateAvailable":false}]}`)
	SeedIOSAppDevice(ctx, t, harness, "ios-report-queued", "iPhone", "queued", "Acknowledged",
		`{"schemaVersion":1,"state":"reported","observedCount":1,"items":[{"Identifier":"com.example.managed","Name":"Managed","ShortVersion":"0.1","Source":"Declarative Device Management"}]}`)
	SeedIOSAppDevice(ctx, t, harness, "ios-report-invalid", "iPhone", "acknowledged", "Acknowledged",
		`{"schemaVersion":1,"state":"invalid","observedCount":4,"items":null}`)
	generator, err := NewPostgreSQLGenerator(harness.ApplicationPool(), 100)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, time.January, 20, 12, 0, 0, 0, time.UTC)
	document, err := generator.Generate(ctx, Inputs{Type: TitlePatch, Window: Window{Start: at.Add(-time.Hour), End: at.Add(time.Hour)}, GeneratedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	if !rowHas(document.Rows, "ios-app", "bundleId", "com.example.managed", "devicesInstalled", int64(2), "upToDateDevices", int64(1),
		"outdatedDevices", int64(1), "updateUnknownDevices", int64(0), "installedVersions", "1.0; 1.1") ||
		!rowHas(document.Rows, "ios-app", "bundleId", "com.example.other", "devicesInstalled", int64(1), "updateUnknownDevices", int64(1), "installedVersions", "7") {
		t.Fatalf("managed app rows = %#v", document.Rows)
	}
	for _, want := range []struct {
		enrolment uuid.UUID
		version   string
		state     string
	}{{phone, "1.0", "outdated"}, {pad, "1.1", "up-to-date"}} {
		if !rowHas(document.Rows, "ios-app-device", "bundleId", "com.example.managed", "enrolmentId", want.enrolment.String(), "installedVersion", want.version, "updateState", want.state) {
			t.Fatalf("missing device row %v in %#v", want, document.Rows)
		}
	}
	var count int
	for _, row := range document.Rows {
		if row["kind"] == "ios-app" || row["kind"] == "ios-app-device" {
			count++
			if row["bundleId"] == "com.example.own" {
				t.Fatalf("an app without a management source is not a managed app: %v", row)
			}
		}
	}
	if count != 2+3 {
		t.Fatalf("ios rows = %d in %#v", count, document.Rows)
	}
}
