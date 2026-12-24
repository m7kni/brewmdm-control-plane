package main

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// Activation Lock escrow ships on with MDM (#1566): the maintenance sweep a
// default MDM configuration composes fetches the bypass code of a supervised
// device, and no configuration value turns it off.
func TestMDMMaintenanceActivationLockSweepShipsOn(t *testing.T) {
	ctx := context.Background()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version) VALUES ('maintenance-activation-lock','ios','iPhone','iOS','26.1')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,'maintenance-activation-lock','maintenance-activation-lock','device',true,true,'com.example.test','magic','aa',1)`, uuid.New()); err != nil {
		t.Fatal(err)
	}
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if service.(*periodicMDMMaintenanceRunner).activationLockDisabled {
		t.Fatal("composition disabled the Activation Lock sweep")
	}
	if err = service.(*periodicMDMMaintenanceRunner).sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var fetches int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_commands WHERE request_type='ActivationLockBypassCode'`).Scan(&fetches); err != nil {
		t.Fatal(err)
	}
	if fetches != 1 {
		t.Fatalf("default maintenance fetched %d bypass codes, want 1", fetches)
	}
}
