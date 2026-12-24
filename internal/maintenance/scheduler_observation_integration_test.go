package maintenance

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// maintenanceTickSeed stands in for task error text, which can carry SQL,
// row values or provider detail. It must never reach a signal.
const maintenanceTickSeed = "SERIAL-C02MAINTSEED SELECT token FROM sessions"

func TestSchedulerTaskFailureIsVisibleAtInfoBesideTheDurableRow(t *testing.T) {
	harness := startMaintenanceSchema(t)
	capture := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	pool := harness.ApplicationPool()
	task := &receiptTask{pool: pool, domain: DomainRetention, failures: 1, failure: errors.New(maintenanceTickSeed)}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	var recorded *recordedTaskFailure
	if ran, err := scheduler.RunOnce(ctx); !ran || !errors.As(err, &recorded) {
		t.Fatalf("failing RunOnce ran=%t err=%v", ran, err)
	}
	var failureClass string
	if err := pool.QueryRow(ctx, `SELECT last_failure_class FROM maintenance_domain_runs WHERE domain = 'retention'`).Scan(&failureClass); err != nil || failureClass != string(failureTask) {
		t.Fatalf("durable failure class = %q, %v", failureClass, err)
	}
	if n := obstest.RequireWorkerTick(t, capture, "maintenance-scheduler", "failed", "task-failed", "retention"); n != 1 {
		t.Fatalf("maintenance failed ticks = %d, want 1", n)
	}
	runIDs := task.ids()
	if len(runIDs) != 1 {
		t.Fatalf("task runs = %d", len(runIDs))
	}
	obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte(maintenanceTickSeed), []byte("SERIAL-C02MAINTSEED"), []byte(runIDs[0]))
}

func TestSchedulerStoreFailuresAreVisibleAtInfo(t *testing.T) {
	harness := startMaintenanceSchema(t)
	capture := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	pool := harness.ApplicationPool()
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{&receiptTask{pool: pool, domain: DomainRetention}})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	pool.Close()
	if err := scheduler.run(ctx, func(context.Context, time.Duration) bool { return true }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("run error = %v, want maintenance unavailable", err)
	}
	// The bounded retry makes one initial attempt and three retries.
	if n := obstest.RequireWorkerTick(t, capture, "maintenance-scheduler", "failed", "storage-unavailable", "retention"); n != maximumConsecutiveFailures+1 {
		t.Fatalf("maintenance store failure ticks = %d, want %d", n, maximumConsecutiveFailures+1)
	}
}

func TestSchedulerUnclaimedPollStartsNoSpanAndWakeFailureIsVisible(t *testing.T) {
	harness := startMaintenanceSchema(t)
	capture := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	pool := harness.ApplicationPool()
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{&receiptTask{pool: pool, domain: DomainRetention}})
	if err != nil {
		t.Fatalf("NewScheduler: %v", err)
	}
	if ran, err := scheduler.RunOnce(ctx); !ran || err != nil {
		t.Fatalf("first RunOnce ran=%t err=%v", ran, err)
	}
	recorder := tracetest.NewSpanRecorder()
	capture.Provider.RegisterSpanProcessor(recorder)
	if ran, err := scheduler.RunOnce(ctx); ran || err != nil {
		t.Fatalf("not-due RunOnce ran=%t err=%v", ran, err)
	}
	if started := len(recorder.Started()); started != 0 {
		t.Fatalf("an unclaimed poll started %d spans, want none", started)
	}
	scheduler.wakeOverride = func(context.Context) (time.Time, time.Time, error) {
		return time.Time{}, time.Time{}, ErrUnavailable
	}
	if err := scheduler.run(ctx, func(context.Context, time.Duration) bool { return true }); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("run error = %v, want maintenance unavailable", err)
	}
	if n := obstest.RequireWorkerTick(t, capture, "maintenance-scheduler", "failed", "storage-unavailable", ""); n != maximumConsecutiveFailures+1 {
		t.Fatalf("wake failure ticks = %d, want %d", n, maximumConsecutiveFailures+1)
	}
	if len(recorder.Started()) != len(recorder.Ended()) {
		t.Fatal("a maintenance tick span was left open")
	}
}
