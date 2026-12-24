package main

import (
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Called by the public custody/TLS lifecycle fixture after importing the token.
// This exercises actual maintenance registration and sweep, not a substitute
// scheduler callback. Only the unrelated TLS-chain probe is removed.
func assertADEScheduledMaintenanceRuntime(t *testing.T, process config.Config, h *testdb.Harness) {
	t.Helper()
	ctx := t.Context()
	envelope, factory, err := mdmImportCrypto(ctx, process, h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	preparation, err := ade.NewCredentialPreparation(h.ApplicationPool(), factory, factory.InstanceID())
	if err != nil {
		t.Fatal(err)
	}
	publisher, err := notification.NewPublisher(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	// The scheduled ADE sync ships on with MDM (#1566). Without ADE custody
	// there is nothing to schedule, and composition still starts.
	without, err := newMDMMaintenanceRuntime(process, h.ApplicationPool(), audit.NewPostgresAppender(), nil, publisher, nil)
	if err != nil {
		t.Fatal(err)
	}
	if without.(*periodicMDMMaintenanceRunner).adeSync != nil {
		t.Fatal("ADE scheduler registered without ADE custody")
	}
	for range 2 {
		runtime, err := newMDMMaintenanceRuntimeWithOptionalPackages(process, h.ApplicationPool(), audit.NewPostgresAppender(), preparation, publisher, nil, nil, nil, envelope)
		if err != nil {
			t.Fatal(err)
		}
		runner := runtime.(*periodicMDMMaintenanceRunner)
		if runner.adeSync == nil {
			t.Fatal("ADE scheduler not registered")
		}
		runner.tlsExpiry = nil
		if err := runner.sweep(ctx); err != nil {
			t.Fatal(err)
		}
	}
	var succeeded bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT r.succeeded FROM mdm_ade_sync_schedule s JOIN mdm_ade_scheduled_syncs r ON r.id=s.run_id JOIN mdm_instance_credentials c ON c.server_uuid=s.server_id WHERE c.credential_kind='ade-token'`).Scan(&succeeded); err != nil || !succeeded {
		t.Fatalf("configured-server scheduled outcome missing: %v", err)
	}
	var programme, outcome string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT m.seeding_period,s.outcome
FROM mdm_beta_catalogue_refresh_state s JOIN mdm_beta_publication_material m USING(server_id,credential_revision)
WHERE m.withdrawn_at IS NULL`).Scan(&programme, &outcome); err != nil || programme != "Mac Pilot" || outcome != "available" {
		t.Fatal("the scheduled lookup did not publish the scoped catalogue metadata")
	}
}
