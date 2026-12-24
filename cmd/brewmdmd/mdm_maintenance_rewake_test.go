package main

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/commandorigin"
)

func TestMDMMaintenancePromotesDuePushRewake(t *testing.T) {
	h := startFragmentSchemaHarness(t)
	pool := h.ApplicationPool()
	ctx := t.Context()
	id := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id) VALUES ('maintenance-rewake-device')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,topic,push_magic,token_hex,token_update_tally)
VALUES ($1,'maintenance-rewake-device','maintenance-rewake-device','device',true,'com.apple.mgmt.test','test-magic','aa',1)`, id); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(pool)
	if err := queue.Enqueue(ctx, commandorigin.Automatic("fixture"), mdmcommand.QueueCommand{EnrolmentID: id, UUID: "maintenance-rewake-command", RequestType: "DeviceInformation", Raw: []byte("synthetic-command"), ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// Stand in for a push that the dispatcher accepted more than an hour ago.
	// The dispatcher-to-sweep handoff itself is exercised by the push suite.
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET created_at=clock_timestamp()-interval '3 hours' WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM mdm_push_dispatch WHERE enrolment_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_push_rewakes(enrolment_id,accepted_at,due_at,delay_hours)
SELECT $1,n-interval '2 hours',n-interval '1 hour',1 FROM (SELECT clock_timestamp() AS n) clock`, id); err != nil {
		t.Fatal(err)
	}
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var rewake bool
	if err := pool.QueryRow(ctx, `SELECT rewake FROM mdm_push_dispatch WHERE enrolment_id=$1`, id).Scan(&rewake); err != nil || !rewake {
		t.Fatalf("maintenance did not promote the due re-wake: re-wake=%v error=%v", rewake, err)
	}
}
