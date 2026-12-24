package main

import (
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestMDMMaintenanceQueuesAppConfigurationForGroupJoinAndNewAuthentication(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	user, group, enrolment, generation := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	const channel = "fixture-app-configuration-ipad"
	const bundle = "com.example.app-config"
	exec(`INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user)
	if err := pgx.BeginFunc(ctx, h.MigrationPool(), func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
VALUES($1,'Fixture group',1,$2,clock_timestamp(),clock_timestamp())`, group, user); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
VALUES($1,1,'Fixture group',decode(repeat('01',32),'hex'),$2,clock_timestamp())`, group, user)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// The scheduler only needs sealed revision metadata. The served action
	// test separately proves real sealing and the delivered XML dictionary.
	exec(`INSERT INTO mdm_app_config_revisions(bundle_identifier,revision,created_by_user_id,nonce,ciphertext,tag)
VALUES($1,1,$2,decode(repeat('02',12),'hex'),'fixture-sealed',decode(repeat('03',16),'hex'))`, bundle, user)
	exec(`INSERT INTO mdm_app_config_assignments(id,bundle_identifier,group_id,assigned_by_user_id) VALUES($1,$2,$3,$4)`, uuid.New(), bundle, group, user)
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,os_version,authentication_generation) VALUES($1,'ios','iPad','16.7.1',$2)`, channel, generation)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally)
VALUES($1,$2,$2,'device',true,false,'com.example.test','magic','aa',1)`, enrolment, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, enrolment, 2048|4096) // Apple Settings and App Management.
	runtime, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := runtime.(*periodicMDMMaintenanceRunner)
	check := func(want int, wantGeneration uuid.UUID) {
		t.Helper()
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
		var count int
		var wake bool
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_app_config_commands app
JOIN mdm_enrolment_queue q ON q.id=app.queue_id JOIN mdm_commands c ON c.id=q.command_id
WHERE app.enrolment_id=$1 AND app.authentication_generation=$2 AND app.bundle_identifier=$3 AND app.revision=1
AND c.request_type='Settings' AND q.state='queued' AND q.attempts=0),
EXISTS(SELECT 1 FROM mdm_push_dispatch WHERE enrolment_id=$1)`, enrolment, wantGeneration, bundle).Scan(&count, &wake); err != nil {
			t.Fatal(err)
		}
		if count != want || wake != (want > 0) {
			t.Fatalf("maintenance queued %d app configuration commands, wake=%t; want %d commands, wake=%t", count, wake, want, want > 0)
		}
	}
	check(0, generation)
	exec(`INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, enrolment)
	check(1, generation)
	check(1, generation) // Repeated ticks do not duplicate the pending intent.

	// Stand in for the new generation and queue purge published by Authenticate.
	exec(`DELETE FROM mdm_enrolment_queue WHERE enrolment_id=$1`, enrolment)
	exec(`DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, enrolment)
	newGeneration := uuid.New()
	exec(`UPDATE mdm_devices SET authentication_generation=$2 WHERE device_channel_id=$1`, channel, newGeneration)
	check(1, newGeneration)
}
