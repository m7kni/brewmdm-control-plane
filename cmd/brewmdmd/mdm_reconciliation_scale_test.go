package main

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

func TestPeriodicDeviceReconciliationCoversLargeFleet(t *testing.T) {
	ctx := t.Context()
	h := startLedgerSchemaHarness(t)
	pool := h.ApplicationPool()
	process := config.Config{PublicOrigin: firstOwnerOrigin, MDM: &config.MDMConfig{}}
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	_, runner, err := newMDMDeviceRuntime(process, pool, auth.NewStore(pool), limits)
	if err != nil {
		t.Fatal(err)
	}
	reconciler := runner.(periodicMDMDeviceRunner).service
	evidence, err := json.Marshal(deviceread.CorrelationEvidence{Basis: "current-correlation-evaluation", Tuple: "unavailable"})
	if err != nil {
		t.Fatal(err)
	}
	// An incomplete identity must stay uncorrelated through the refresh,
	// including on the last channel in the snapshot.
	const fleet = 15_000
	db := h.MigrationPool()
	if _, err := db.Exec(ctx, `WITH devices AS (
		INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation)
		SELECT 'reconcile-' || n, 'macOS', '27.0', 'macos', 'Mac', gen_random_uuid()
		FROM generate_series(1, $1::int) n RETURNING device_channel_id
	) INSERT INTO mdm_agent_device_correlations (id, device_channel_id, status, confidence, evidence, evidence_digest, evaluated_at)
	SELECT gen_random_uuid(), device_channel_id, 'uncorrelated', 'none', $2::text::jsonb, sha256(convert_to($2, 'UTF8')), 'epoch'
	FROM devices`, fleet, string(evidence)); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := reconciler.Reconcile(ctx); err != nil {
		t.Fatalf("reconcile %d Macs: %v", fleet, err)
	}
	t.Logf("reconciled %d Macs in %v", fleet, time.Since(start))
	var refreshed int
	if err := db.QueryRow(ctx, `SELECT count(*) FROM mdm_agent_device_correlations
		WHERE status='uncorrelated' AND agent_device_id IS NULL AND confidence='none' AND evaluated_at > 'epoch'
		AND evidence=$1::text::jsonb AND evidence_digest=sha256(convert_to($1, 'UTF8'))`, string(evidence)).Scan(&refreshed); err != nil || refreshed != fleet {
		t.Fatalf("renewed %d of %d unchanged correlations: %v", refreshed, fleet, err)
	}

	// A partial fleet could make an ambiguous identity appear unique.
	// Overflow must still fail before any channel gets a fresh verdict.
	if _, err := db.Exec(ctx, `INSERT INTO mdm_devices (device_channel_id, operating_system, os_version, platform, model_family, authentication_generation)
		SELECT 'reconcile-' || n, 'macOS', '27.0', 'macos', 'Mac', gen_random_uuid()
		FROM generate_series($1::int, 20001) n`, fleet+1); err != nil {
		t.Fatal(err)
	}
	var before, after time.Time
	if err := db.QueryRow(ctx, `SELECT max(evaluated_at) FROM mdm_agent_device_correlations`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := reconciler.Reconcile(ctx); !errors.Is(err, deviceread.ErrUnavailable) {
		t.Fatalf("overflow should refuse an incomplete snapshot, got %v", err)
	}
	if err := db.QueryRow(ctx, `SELECT max(evaluated_at) FROM mdm_agent_device_correlations`).Scan(&after); err != nil || !after.Equal(before) {
		t.Fatalf("overflow changed evaluation time from %v to %v: %v", before, after, err)
	}
}
