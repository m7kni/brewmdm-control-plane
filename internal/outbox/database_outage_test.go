package outbox_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
)

func TestDrainerWaitsForPostgresToReturn(t *testing.T) {
	t.Parallel()
	h := startOutboxSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	enqueueAuditEvent(ctx, t, h.ApplicationPool())
	cfg := h.ApplicationPool().Config()
	var attempts atomic.Int32
	cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error {
		if attempts.Add(1) <= 3 {
			return &pgconn.PgError{Code: "53300"}
		}
		return nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	dispatcher := newBlockingDispatcher()
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond}, dispatcher, &recordingTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	done := drainer.Start(ctx)
	select {
	case err := <-done:
		t.Fatalf("drainer stopped while PostgreSQL refused connections: %v", err)
	case <-dispatcher.started:
	}
	cancel()
	if err := <-done; err != nil || dispatcher.callCount() != 1 {
		t.Fatalf("shutdown error %v, dispatches %d, want one", err, dispatcher.callCount())
	}
}

func TestPrepareRetriesAConnectionLossButReturnsAHardFault(t *testing.T) {
	t.Parallel()
	h := startOutboxSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	hard := errors.New("invalid schedule")
	calls := 0
	drainer, err := outbox.NewDrainer(h.ApplicationPool(), outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Millisecond,
		Prepare: func(context.Context) (bool, error) {
			calls++
			if calls == 1 {
				return false, &pgconn.PgError{Code: "57P01"}
			}
			return false, hard
		}}, &recordingDispatcher{}, &recordingTelemetry{})
	if err != nil {
		t.Fatal(err)
	}
	if err := drainer.Run(ctx); !errors.Is(err, hard) || calls != 2 {
		t.Fatalf("prepare stopped after %d calls with %v, want the hard fault after recovery", calls, err)
	}
}
