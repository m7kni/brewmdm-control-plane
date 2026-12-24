package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

func TestCohortRetentionWithoutMDMDrainsLedgerInOnePass(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startFragmentSchemaHarness(t)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_source_movements (source_name, operation) SELECT 'managed_endpoints', 'UPDATE' FROM generate_series(1,2500)`); err != nil {
		t.Fatal(err)
	}
	_, runner, err := newMDMCohortRuntime(config.Config{}, h.ApplicationPool(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.(periodicMDMDeviceRunner).service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	var remaining int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("remaining movements: %d, want 0", remaining)
	}
}

func TestCohortRetentionWithoutMDMHonorsBudgetAndCancellation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startFragmentSchemaHarness(t)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_cohort_source_movements (source_name, operation) VALUES ('managed_endpoints', 'UPDATE')`); err != nil {
		t.Fatal(err)
	}
	_, runtime, err := newMDMCohortRuntime(config.Config{}, h.ApplicationPool(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	runner := runtime.(periodicMDMDeviceRunner).service.(cohortRetentionReconciler)
	runner.budget = time.Nanosecond
	if err := runner.Reconcile(ctx); err != nil {
		t.Fatalf("budget exhaustion: %v", err)
	}
	var remaining int
	if err := h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&remaining); err != nil || remaining != 1 {
		t.Fatalf("remaining movements: %d, err: %v", remaining, err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if err := runner.Reconcile(cancelled); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled caller: %v", err)
	}
}

func TestCohortDisabledRuntimePrunesSupportStoresWithoutDeviceAuthority(t *testing.T) {
	ctx := t.Context()
	h := startFragmentSchemaHarness(t)
	var err error
	// A real agent-fleet policy write produces the ledger row; no MDM device exists.
	if _, err = h.MigrationPool().Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET revision=revision+1`); err != nil {
		t.Fatal(err)
	}
	var initial int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&initial); err != nil || initial == 0 {
		t.Fatalf("missing real source movement: %d %v", initial, err)
	}
	// Remove all device/source authority: only the instance-wide support stores
	// and existing maintenance EXECUTE grant remain usable by this runtime.
	var revoke string
	if err = h.MigrationPool().QueryRow(ctx, `SELECT string_agg(format('REVOKE ALL ON TABLE public.%I FROM brewmdm_app',tablename),';') FROM pg_tables WHERE schemaname='public' AND tablename NOT IN ('mdm_cohort_previews','mdm_cohort_publications','mdm_cohort_source_movements')`).Scan(&revoke); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, revoke); err != nil {
		t.Fatal(err)
	}
	// Bound the runtime witness, not Docker startup/schema setup. The enclosing
	// go test process watchdog still bounds those fixture operations.
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	routes, runner, err := newMDMCohortRuntime(config.Config{}, h.ApplicationPool(), nil, nil)
	if err != nil || routes != nil {
		t.Fatalf("disabled routes=%v err=%v", routes, err)
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- runner.Run(runCtx) }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var count int
		if err = h.MigrationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_source_movements`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("runner ended without pruning: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	stop()
	select {
	case err = <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	var effects int
	if err = h.MigrationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_commands)+(SELECT count(*) FROM mdm_enrolments)+(SELECT count(*) FROM mdm_cohort_outbox)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("disabled device/materialisation work=%d err=%v", effects, err)
	}
}
