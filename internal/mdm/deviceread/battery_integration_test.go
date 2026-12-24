package deviceread

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func TestAppleReleaseBatteryDeviceRead(t *testing.T) {
	t.Parallel()
	const device = "battery-status-read"
	ctx := t.Context()
	pool := startDeviceReadHarness(t).ApplicationPool()
	enrolment, report := uuid.New(), uuid.New()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES($1,'iOS','27.3','ios','iPhone',gen_random_uuid())`, device)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','topic','magic','aa',true,1,true)`, enrolment, device)
	exec(`INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) SELECT $1,$2,'{"StatusItems":{},"Errors":[]}',decode(repeat('11',32),'hex'),authentication_generation FROM mdm_devices WHERE device_channel_id=$3`, report, enrolment, device)
	exec(`INSERT INTO mdm_device_os_observations(device_channel_id,os_version,observed_at,authentication_generation,source_kind,source_id) SELECT device_channel_id,os_version,clock_timestamp(),authentication_generation,'ddm_status',$2 FROM mdm_devices WHERE device_channel_id=$1`, device, report)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,path,status_item,value,observed_at,report_id) VALUES
($1,'device.operating-system.build-version','device.operating-system.build-version','"fixture-build"',clock_timestamp(),$2),
($1,'device.power.battery-ship-mode','device.power.battery-ship-mode','"not-applicable"',clock_timestamp(),$2),
($1,'passcode.is-present','passcode.is-present','true',clock_timestamp(),$2)`, enrolment, report)
	read := func(wantBattery string) {
		t.Helper()
		var result MDMDeclarative
		if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			result, err = readMDMDeclarative(ctx, tx, device, 10)
			return err
		}); err != nil || len(result.Channels) != 1 {
			t.Fatalf("read result: %d channels, %v", len(result.Channels), err)
		}
		values := map[string]string{}
		for _, fact := range result.Channels[0].StatusFacts {
			values[fact.Path] = string(fact.Value)
		}
		if values["device.power.battery-ship-mode"] != wantBattery || values["passcode.is-present"] != "true" {
			t.Fatalf("unexpected battery or passcode status: %v", values)
		}
	}
	read(`"not-applicable"`)
	exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.operating-system.build-version'`, enrolment)
	read(`"not-applicable"`)
	exec(`UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id=$1`, device)
	read("")
	exec(`UPDATE mdm_devices SET os_version='27.3.1' WHERE device_channel_id=$1`, device)
	read(`"not-applicable"`)
	exec(`DELETE FROM mdm_declaration_status_facts WHERE enrolment_id=$1 AND path='device.power.battery-ship-mode'`, enrolment)
	exec(`INSERT INTO mdm_declaration_status_facts(enrolment_id,path,status_item,value,observed_at,report_id)
VALUES($1,'device.power.battery-ship-mode','device.power.battery-ship-mode','"unexpected"',clock_timestamp(),$2)`, enrolment, report)
	read("")
}
