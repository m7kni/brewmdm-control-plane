package maintenance

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestSchedulerRecoversWhenPostgresAcceptsConnectionsAgain(t *testing.T) {
	t.Parallel()
	h := startMaintenanceSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	cfg := h.ApplicationPool().Config()
	var online atomic.Bool
	cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		if !online.Load() {
			return &pgconn.PgError{Code: "57P03"}
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	task := &receiptTask{pool: pool, domain: DomainRetention}
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainRetention, Cadence: time.Hour, BatchSize: 1}}, []Task{task})
	if err != nil {
		t.Fatal(err)
	}
	scheduler.wakeOverride = func(context.Context) (time.Time, time.Time, error) {
		cancel()
		return time.Time{}, time.Time{}, nil
	}
	var waits []time.Duration
	err = scheduler.run(ctx, func(_ context.Context, delay time.Duration) bool {
		waits = append(waits, delay)
		if len(waits) == 5 {
			online.Store(true)
		}
		return len(waits) <= 5
	})
	if err != nil {
		t.Fatalf("scheduler stopped during database restart: %v", err)
	}
	if !slices.Equal(waits, []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 4 * time.Second, 4 * time.Second}) || task.count() != 1 {
		t.Fatalf("delays %v, recovered task calls %d, want capped backoff and one call", waits, task.count())
	}
}
