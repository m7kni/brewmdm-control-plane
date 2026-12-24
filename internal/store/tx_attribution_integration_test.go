package store_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/conformance"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestStoreTransactionFailureOperationAndTraceAttribution(t *testing.T) {
	harness := testdb.StartEmpty(t)
	fault := errors.New("synthetic-sql-marker synthetic-value-marker synthetic-driver-marker synthetic-identifier-marker")
	for _, tc := range []struct {
		name, domain, operation string
		request                 bool
		run                     func(*testing.T, context.Context, *pgxpool.Pool) error
		wantErr                 error
	}{
		{"request", "application", "conformance.list", true, func(_ *testing.T, ctx context.Context, pool *pgxpool.Pool) error {
			_, err := conformance.NewService(pool, 1).List(ctx, auth.Session{})
			return err
		}, conformance.ErrUnavailable},
		{"background", "outbox", "outbox.claim", false, func(t *testing.T, ctx context.Context, pool *pgxpool.Pool) error {
			drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Second}, unusedDispatch{t}, unusedDeliveryTelemetry{t})
			if err != nil {
				t.Fatalf("construct drainer: %v", err)
			}
			processed, err := drainer.ProcessOne(ctx)
			if processed {
				t.Fatal("drainer reported work despite acquire failure")
			}
			return err
		}, fault},
	} {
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
			const requestID = "synthetic-server-request"
			var requestSpan trace.Span
			if tc.request {
				ctx, requestSpan = capture.Provider.Tracer("test").Start(obs.WithRequestID(ctx, requestID), "synthetic request")
			}
			err = tc.run(t, ctx, pool)
			if requestSpan != nil {
				requestSpan.End()
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("failure = %v, want %v", err, tc.wantErr)
			}

			if len(capture.Logs) != 1 {
				t.Fatalf("exported logs = %d, want one transaction failure", len(capture.Logs))
			}
			record := capture.Logs[0]
			if record.Body().AsString() != "brewmdm.store.transaction.failed" {
				t.Fatalf("wrong log body: %s", record.Body().AsString())
			}
			fields := map[string]string{}
			record.WalkAttributes(func(kv attribute.KeyValue) bool {
				fields[string(kv.Key)] = kv.Value.AsString()
				return true
			})
			want := map[string]string{
				"store.transaction.domain": tc.domain, "store.transaction.phase": "acquire",
				"store.transaction.operation": tc.operation, "error.type": "unavailable", "error.stage": "transaction",
			}
			for key, value := range want {
				if fields[key] != value {
					t.Errorf("log %s = %q, want %q", key, fields[key], value)
				}
			}
			if id, present := fields["http.request.id"]; present != tc.request || (tc.request && id != requestID) {
				t.Errorf("log request ID = %q (present %t), request path = %t", id, present, tc.request)
			}
			spans := capture.Traces.GetSpans()
			if len(spans) != 1 {
				t.Errorf("exported spans = %d, want one correlated failure span", len(spans))
			} else {
				span := spans[0]
				if span.Status.Code != codes.Error || !record.TraceID().IsValid() || record.TraceID() != span.SpanContext.TraceID() || record.SpanID() != span.SpanContext.SpanID() {
					t.Error("failure log does not correlate to the exported error span")
				}
				if requestSpan != nil && record.TraceID() != requestSpan.SpanContext().TraceID() {
					t.Error("failure log lost the request trace")
				}
				attrs := attribute.NewSet(span.Attributes...)
				for key, value := range want {
					got, _ := attrs.Value(attribute.Key(key))
					if got.AsString() != value {
						t.Errorf("span %s = %q, want %q", key, got.AsString(), value)
					}
				}
			}
			exported := capture.ExportedFields(t)
			for _, forbidden := range []string{"synthetic-sql-marker", "synthetic-value-marker", "synthetic-driver-marker", "synthetic-identifier-marker"} {
				if bytes.Contains(exported, []byte(forbidden)) {
					t.Errorf("telemetry leaked %q", forbidden)
				}
			}
		})
	}
}

type unusedDispatch struct{ t *testing.T }

func (d unusedDispatch) Dispatch(context.Context, outbox.Delivery) error {
	d.t.Fatal("unexpected dispatch")
	return nil
}

type unusedDeliveryTelemetry struct{ t *testing.T }

func (d unusedDeliveryTelemetry) RecordOutboxDelivery(context.Context, outbox.DeliveryTelemetry) {
	d.t.Fatal("unexpected delivery telemetry")
}
