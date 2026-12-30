package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

const maintenanceParkStatement = "-- name: ParkExpiredMDMCommands :many"

func TestMDMMaintenancePassOrdering(t *testing.T) {
	for _, stage := range []struct{ name, trigger, statement string }{
		{"parking", "INSERT ON mdm_command_queue_alarms", maintenanceParkStatement},
		{"bootstrap", "INSERT ON mdm_bootstrap_token_alarms", "INSERT INTO mdm_bootstrap_token_alarms"},
		{"verification", "UPDATE ON mdm_enterprise_application_deliveries", "SET verification_state='not-installed', verified_at="},
		{"locations", "DELETE ON mdm_device_locations", "DELETE FROM mdm_device_locations location"},
	} {
		t.Run(stage.name, func(t *testing.T) {
			h := startLedgerSchemaHarness(t)
			ctx := t.Context()
			// The statement trigger fires even on an empty database. There is
			// no need to seed enrolments, escrow material or certificates.
			if _, err := h.MigrationPool().Exec(ctx, `CREATE FUNCTION inject_maintenance_fault() RETURNS trigger LANGUAGE plpgsql AS $$
	BEGIN RAISE EXCEPTION 'synthetic maintenance fault'; END $$;
	CREATE TRIGGER inject_maintenance_fault BEFORE `+stage.trigger+` FOR EACH STATEMENT EXECUTE FUNCTION inject_maintenance_fault()`); err != nil {
				t.Fatal(err)
			}

			var observations []string
			runner := observeMaintenanceStatements(t, h.ApplicationPool(), func(sql string) {
				switch {
				case strings.Contains(sql, stage.statement):
					observations = append(observations, "fault")
				case strings.Contains(sql, "FROM mdm_filevault_status s WHERE"):
					observations = append(observations, "retention")
				case strings.Contains(sql, "-- name: LockMDMPushCertificateForAlarm :one"):
					observations = append(observations, "certificate")
				}
			})
			err := runner.sweep(ctx)
			var fault *pgconn.PgError
			if !errors.As(err, &fault) || fault.Message != "synthetic maintenance fault" || mdm.IsTargetDeferred(err) {
				t.Fatalf("sweep error = %v, want the injected worker failure", err)
			}
			if want := []string{"fault", "retention", "certificate"}; !slices.Equal(observations, want) {
				t.Fatalf("maintenance observations = %v, want %v", observations, want)
			}
		})
	}
}

func TestMDMMaintenancePassCancellation(t *testing.T) {
	t.Run("parking", func(t *testing.T) {
		h := startLedgerSchemaHarness(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		runner := observeMaintenanceStatements(t, h.ApplicationPool(), func(sql string) {
			if strings.Contains(sql, maintenanceParkStatement) {
				cancel()
			}
		})
		reachedLocations := false
		runner.locationRetention = func(context.Context) time.Duration {
			reachedLocations = true
			return time.Hour
		}
		if err := runner.sweep(ctx); !errors.Is(err, context.Canceled) || reachedLocations {
			t.Fatalf("cancelled sweep error = %v, reached location stage = %t", err, reachedLocations)
		}
	})
	t.Run("rollout", func(t *testing.T) {
		runner := isolationRunner(t, startLedgerSchemaHarness(t))
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		runner.agentRollout = func(context.Context) error {
			cancel()
			return nil
		}
		reachedNotices := false
		runner.migrationWaveNotices = func(context.Context) error {
			reachedNotices = true
			return nil
		}
		if err := runner.sweep(ctx); !errors.Is(err, context.Canceled) || reachedNotices {
			t.Fatalf("cancelled sweep error = %v, reached notice stage = %t", err, reachedNotices)
		}
	})
}

type maintenanceStatementObserver func(string)

func (observe maintenanceStatementObserver) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	observe(data.SQL)
	return ctx
}

func (maintenanceStatementObserver) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {
}

func observeMaintenanceStatements(t *testing.T, source *pgxpool.Pool, observe maintenanceStatementObserver) *periodicMDMMaintenanceRunner {
	t.Helper()
	cfg := source.Config()
	cfg.ConnConfig.Tracer = observe
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := newMDMMaintenanceRuntime(config.Config{MDM: &config.MDMConfig{}}, pool, audit.NewPostgresAppender(), nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	return service.(*periodicMDMMaintenanceRunner)
}
