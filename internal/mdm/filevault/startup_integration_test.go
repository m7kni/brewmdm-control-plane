package filevault

import (
	"context"
	"strings"
	"testing"
	"time"

	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A clean scan must not make later imports or writes invisible on restart.
func TestCheckLegacyRawSecretsAfterCleanScan(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	h := testdb.StartWithSchema(t, source)
	_, err = h.MigrationPool().Exec(ctx, `
INSERT INTO mdm_devices(device_channel_id) VALUES ('startup-device');
INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type)
VALUES ('00000000-0000-0000-0000-000000000001','startup-device','startup-device','device');
INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
VALUES ('00000000-0000-0000-0000-000000000002','startup-command','SecurityInfo',convert_to('clean','UTF8'),clock_timestamp()+interval '1 hour');
INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
VALUES ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002',1,'acknowledged');
INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload)
VALUES ('00000000-0000-0000-0000-000000000003','00000000-0000-0000-0000-000000000001','00000000-0000-0000-0000-000000000002','Acknowledged',convert_to('clean','UTF8'));
INSERT INTO mdm_command_result_history(id,queue_id,status,raw_payload)
VALUES ('00000000-0000-0000-0000-000000000004','00000000-0000-0000-0000-000000000003','Acknowledged',convert_to('clean','UTF8'));`)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckLegacyRawSecrets(ctx, h.ApplicationPool(), true); err != nil {
		t.Fatalf("initial clean scan: %v", err)
	}
	for _, table := range []string{"mdm_commands", "mdm_command_results", "mdm_command_result_history"} {
		// These table names are fixed test identifiers, not caller input.
		if _, err := h.MigrationPool().Exec(ctx, "UPDATE "+table+" SET raw_payload=convert_to('FDE_PersonalRecoveryKeyCMS','UTF8')"); err != nil {
			t.Fatal(err)
		}
		if err := CheckLegacyRawSecrets(ctx, h.ApplicationPool(), true); err == nil || !strings.Contains(err.Error(), "FileVault secret markers") {
			t.Fatalf("%s: later contamination escaped startup check: %v", table, err)
		}
		if _, err := h.MigrationPool().Exec(ctx, "UPDATE "+table+" SET raw_payload=convert_to('clean','UTF8')"); err != nil {
			t.Fatal(err)
		}
		if err := CheckLegacyRawSecrets(ctx, h.ApplicationPool(), true); err != nil {
			t.Fatalf("%s: repaired data still blocked startup: %v", table, err)
		}
	}
}

// BenchmarkCheckLegacyRawSecretsCleanFleet measures repeated startup scans on
// 1,000 synthetic devices with eight historical command/result epochs each.
func BenchmarkCheckLegacyRawSecretsCleanFleet(b *testing.B) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	source, err := dbschema.Source()
	if err != nil {
		b.Fatal(err)
	}
	h := testdb.StartWithSchema(b, source)
	for _, sql := range []string{
		`INSERT INTO mdm_devices(device_channel_id) SELECT 'startup-fleet-'||n FROM generate_series(1,1000) n`,
		`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type)
SELECT md5('enrolment-'||n)::uuid,'startup-fleet-'||n,'startup-fleet-'||n,'device' FROM generate_series(1,1000) n`,
		`INSERT INTO mdm_commands(id,command_uuid,request_type,raw_payload,expires_at)
SELECT md5('command-'||n||'-'||e)::uuid, 'startup-'||n||'-'||e, 'SecurityInfo', convert_to(repeat('x',4096),'UTF8'), clock_timestamp()+interval '1 hour'
FROM generate_series(1,1000) n CROSS JOIN generate_series(1,8) e`,
		`INSERT INTO mdm_enrolment_queue(id,enrolment_id,command_id,queue_position,state)
SELECT md5('queue-'||n||'-'||e)::uuid,md5('enrolment-'||n)::uuid,md5('command-'||n||'-'||e)::uuid,e,'acknowledged'
FROM generate_series(1,1000) n CROSS JOIN generate_series(1,8) e`,
		`INSERT INTO mdm_command_results(queue_id,enrolment_id,command_id,status,raw_payload)
SELECT md5('queue-'||n||'-'||e)::uuid,md5('enrolment-'||n)::uuid,md5('command-'||n||'-'||e)::uuid,'Acknowledged',convert_to(repeat('x',4096),'UTF8')
FROM generate_series(1,1000) n CROSS JOIN generate_series(1,8) e`,
		`INSERT INTO mdm_command_result_history(id,queue_id,status,raw_payload)
SELECT md5('history-'||n||'-'||e)::uuid,md5('queue-'||n||'-'||e)::uuid,'Acknowledged',convert_to(repeat('x',4096),'UTF8')
FROM generate_series(1,1000) n CROSS JOIN generate_series(1,8) e`,
		`ANALYZE mdm_commands,mdm_command_results,mdm_command_result_history`,
	} {
		if _, err := h.MigrationPool().Exec(ctx, sql); err != nil {
			b.Fatal(err)
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := CheckLegacyRawSecrets(ctx, h.ApplicationPool(), true); err != nil {
			b.Fatal(err)
		}
	}
}
