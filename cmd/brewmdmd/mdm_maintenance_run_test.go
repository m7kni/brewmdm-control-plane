package main

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/push"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

// closedMaintenancePool fails every statement the way a lost database does. It
// never connects: pgxpool opens connections on first use.
func closedMaintenancePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://brewmdm@127.0.0.1:1/brewmdm")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	return pool
}

func TestMDMMaintenanceRunSurvivesSweepFailure(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	pool := closedMaintenancePool(t)
	recorder, err := push.NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	runner := &periodicMDMMaintenanceRunner{queue: mdmcommand.NewPostgresQueue(pool), recorder: recorder, cadence: 10 * time.Millisecond, logger: obs.Logger(ctx)}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("failed sweep reached the supervisor: %v", err)
	}
	if n := obstest.RequireWorkerTick(t, capture, "mdm-maintenance", "failed", "unavailable", ""); n < 2 {
		t.Fatalf("failed maintenance ticks = %d, want the persistent fault counted on each retry", n)
	}
	warnings := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() == "MDM maintenance sweep failed; retrying next tick" {
			if record.SeverityText() != "WARN" || record.AttributesLen() != 0 {
				t.Fatalf("warning severity %s with %d attributes, want WARN with none", record.SeverityText(), record.AttributesLen())
			}
			warnings++
		}
	}
	if warnings < 2 {
		t.Fatalf("maintenance warnings = %d, want one on each failed retry", warnings)
	}
}

func TestMDMMaintenanceMissingDependenciesStopTheRunner(t *testing.T) {
	var missingContext context.Context
	pool := closedMaintenancePool(t)
	recorder, err := push.NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(pool)
	logger := obs.Logger(context.Background())
	var missingRunner *periodicMDMMaintenanceRunner
	for name, run := range map[string]func() error{
		"context": func() error {
			return (&periodicMDMMaintenanceRunner{queue: queue, recorder: recorder, cadence: time.Second, logger: logger}).Run(missingContext)
		},
		"runner": func() error { return missingRunner.Run(context.Background()) },
		"queue": func() error {
			return (&periodicMDMMaintenanceRunner{recorder: recorder, cadence: time.Second, logger: logger}).Run(context.Background())
		},
		"recorder": func() error {
			return (&periodicMDMMaintenanceRunner{queue: queue, cadence: time.Second, logger: logger}).Run(context.Background())
		},
		"cadence": func() error {
			return (&periodicMDMMaintenanceRunner{queue: queue, recorder: recorder, logger: logger}).Run(context.Background())
		},
		"logger": func() error {
			return (&periodicMDMMaintenanceRunner{queue: queue, recorder: recorder, cadence: time.Second}).Run(context.Background())
		},
	} {
		if err := run(); err == nil {
			t.Fatalf("missing %s did not stop the runner", name)
		}
	}
}
