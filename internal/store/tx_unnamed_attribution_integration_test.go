package store_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"
)

// unnamedTransactionCaller opens a transaction without naming its operation,
// as most store callers do. The failure must still name this function.
func unnamedTransactionCaller(ctx context.Context, pool *pgxpool.Pool) error {
	return store.WithTx(ctx, pool, pgx.TxOptions{}, func(pgx.Tx) error { return nil })
}

func TestUnnamedStoreTransactionFailureNamesCallerAndTrace(t *testing.T) {
	harness := testdb.StartEmpty(t)
	fault := errors.New("synthetic-sql-marker synthetic-value-marker synthetic-driver-marker")
	for _, tc := range []struct {
		name    string
		request bool
	}{{"request", true}, {"background", false}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := harness.ApplicationPool().Config()
			cfg.MinConns, cfg.MinIdleConns = 0, 0
			cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return fault }
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatalf("construct fault pool: %v", err)
			}
			defer pool.Close()

			capture := obstest.NewCapture(t)
			ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
			var requestSpan trace.Span
			if tc.request {
				ctx, requestSpan = capture.Provider.Tracer("test").Start(ctx, "synthetic request")
			}
			err = unnamedTransactionCaller(ctx, pool)
			if requestSpan != nil {
				requestSpan.End()
			}
			if !errors.Is(err, fault) {
				t.Fatalf("failure = %v, want the acquire fault", err)
			}
			if len(capture.Logs) != 1 {
				t.Fatalf("exported logs = %d, want one transaction failure", len(capture.Logs))
			}
			record := capture.Logs[0]
			fields := map[string]string{}
			record.WalkAttributes(func(kv attribute.KeyValue) bool {
				fields[string(kv.Key)] = kv.Value.AsString()
				return true
			})
			if fn := fields["code.function.name"]; !strings.HasSuffix(fn, "store_test.unnamedTransactionCaller") {
				t.Errorf("log code.function.name = %q, want the calling function", fn)
			}
			if _, named := fields["store.transaction.operation"]; named {
				t.Error("an unnamed transaction must not claim an operation name")
			}
			if tc.request {
				if !record.TraceID().IsValid() || record.TraceID() != requestSpan.SpanContext().TraceID() || record.SpanID() != requestSpan.SpanContext().SpanID() {
					t.Error("failure log lost the request trace and span")
				}
				var onSpan string
				for _, span := range capture.Traces.GetSpans() {
					attrs := attribute.NewSet(span.Attributes...)
					if v, ok := attrs.Value("code.function.name"); ok {
						onSpan = v.AsString()
					}
				}
				if !strings.HasSuffix(onSpan, "store_test.unnamedTransactionCaller") {
					t.Errorf("span code.function.name = %q, want the calling function", onSpan)
				}
			}
			exported := capture.ExportedFields(t)
			for _, forbidden := range []string{"synthetic-sql-marker", "synthetic-value-marker", "synthetic-driver-marker"} {
				if bytes.Contains(exported, []byte(forbidden)) {
					t.Errorf("telemetry leaked %q", forbidden)
				}
			}
		})
	}
}
