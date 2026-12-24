package push

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

// closedDispatcher fails every claim the way a lost database does. Its pool
// never connects: pgxpool opens connections on first use.
func closedDispatcher(t *testing.T) *PostgresDispatcher {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://brewmdm@127.0.0.1:1/brewmdm")
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	recorder, err := NewPostgresOutcomeRecorder(pool, audit.NewPostgresAppender())
	if err != nil {
		t.Fatal(err)
	}
	dispatcher, err := NewPostgresDispatcher(pool, recorder, dispatchTestCredentials{})
	if err != nil {
		t.Fatal(err)
	}
	return dispatcher
}

func TestPostgresDispatcherRunSurvivesStorageError(t *testing.T) {
	capture := obstest.NewCapture(t)
	ctx, cancel := context.WithTimeout(obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo)), 1500*time.Millisecond)
	defer cancel()
	dispatcher := closedDispatcher(t)
	dispatcher.cadence = 10 * time.Millisecond
	if err := dispatcher.Run(ctx); err != nil {
		t.Fatalf("storage error reached the supervisor: %v", err)
	}
	failed := obstest.RequireWorkerTick(t, capture, "mdm-push-dispatch", "failed", "storage-unavailable", "")
	// 150 ticks allow attempts at ticks 0, 1, 3, 7, 15, 31, 61, 91, 121 and 151.
	if failed < 2 || failed > 10 {
		t.Fatalf("failed dispatch ticks = %d over 150 ticks, want a retried and bounded run of at most 10", failed)
	}
	warnings := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() == "MDM dispatch failed; retrying next tick" {
			if record.SeverityText() != "WARN" || record.AttributesLen() != 0 {
				t.Fatalf("warning severity %s with %d attributes, want WARN with none", record.SeverityText(), record.AttributesLen())
			}
			warnings++
		}
	}
	if warnings != failed {
		t.Fatalf("dispatch warnings = %d, failed ticks = %d", warnings, failed)
	}
}

func TestPostgresDispatcherRunMissingDependenciesStopTheWorker(t *testing.T) {
	var missingContext context.Context
	var missingDispatcher *PostgresDispatcher
	if err := missingDispatcher.Run(context.Background()); err == nil {
		t.Fatal("nil dispatcher did not stop the worker")
	}
	if err := (&PostgresDispatcher{}).Run(context.Background()); err == nil {
		t.Fatal("empty dispatcher did not stop the worker")
	}
	if err := closedDispatcher(t).Run(missingContext); err == nil {
		t.Fatal("nil context did not stop the worker")
	}
}
