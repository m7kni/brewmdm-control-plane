package maintenance

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestMaintenanceTransactionFailureAttribution(t *testing.T) {
	harness := startMaintenanceSchema(t)
	for _, tc := range []struct {
		name, operation, requestID string
		spanKind                   trace.SpanKind
		run                        func(context.Context, *testing.T, *pgxpool.Pool)
	}{
		{"request", "maintenance.health.read", "synthetic-maintenance-request", trace.SpanKindServer, runFailingMaintenanceHealthRequest},
		{"background", "maintenance.scheduler.claim", "", trace.SpanKindUnspecified, runFailingMaintenanceSchedule},
		{"background-with-span", "maintenance.scheduler.claim", "", trace.SpanKindInternal, runFailingMaintenanceSchedule},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cfg := harness.ApplicationPool().Config()
			// Let PostgreSQL open the transaction and read its clock, but hide
			// the application tables from the first data statement. Only this
			// pool sees the fault; the fixture database is unchanged.
			cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog"
			pool, err := pgxpool.NewWithConfig(ctx, cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()

			capture := obstest.NewCapture(t)
			ctx = obs.WithLogger(obs.WithRequestID(ctx, tc.requestID), obs.NewLogger(slog.LevelInfo))
			var span trace.Span
			if tc.spanKind != trace.SpanKindUnspecified {
				ctx, span = capture.Provider.Tracer("test").Start(ctx, tc.name, trace.WithSpanKind(tc.spanKind))
				defer span.End()
			}
			tc.run(ctx, t, pool)
			active := trace.SpanContextFromContext(ctx)
			if span != nil {
				span.End()
			}
			assertMaintenanceFailureEvent(t, capture, active, tc.operation, tc.requestID)
			session := healthHTTPTestSession()
			obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte("FROM sessions"), []byte("maintenance_domain_cursors"),
				[]byte(session.ID), []byte(session.UserID), []byte("42P01"))
		})
	}
}

func runFailingMaintenanceHealthRequest(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	// The synthetic session authorizer admits the request at the HTTP edge;
	// the real health service still checks authority in its DB transaction.
	sessions := healthSessionAuthorizerFunc(func(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
		return healthHTTPTestSession(), nil
	})
	service := NewHealthServiceWithLogger(pool, slog.New(slog.DiscardHandler))
	handler := newHealthHTTPHandlerForTest(t, sessions, healthReaderFunc(service.Read))
	sessionToken, csrfToken := healthHTTPTestCredentials()
	response := httptest.NewRecorder()
	handler.GetHealth(response, healthHTTPTestRequest(http.MethodGet, sessionToken, csrfToken).WithContext(ctx))
	if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("health response = %d, Cache-Control = %q", response.Code, response.Header().Get("Cache-Control"))
	}
}

func runFailingMaintenanceSchedule(ctx context.Context, t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	scheduler, err := NewScheduler(pool, time.Minute, []Schedule{{Domain: DomainTransient, Cadence: time.Hour, BatchSize: 1}}, []Task{TransientRetentionTask{}})
	if err != nil {
		t.Fatal(err)
	}
	if ran, err := scheduler.RunOnce(ctx); ran || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("RunOnce = %t, %v; want false, unavailable", ran, err)
	}
}

func assertMaintenanceFailureEvent(t *testing.T, capture *obstest.Capture, active trace.SpanContext, operation, requestID string) {
	t.Helper()
	want := map[string]string{
		"event.kind": "store.transaction.failed", "error.type": "unavailable", "error.stage": "transaction",
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": operation, "store.transaction.error.type": "unavailable",
	}
	if requestID != "" {
		want["http.request.id"] = requestID
	}
	count := 0
	var traceID trace.TraceID
	var spanID trace.SpanID
	for _, record := range capture.Logs {
		if record.Body().AsString() != "brewmdm.store.transaction.failed" {
			continue
		}
		count++
		traceID, spanID = record.TraceID(), record.SpanID()
		if !traceID.IsValid() || !spanID.IsValid() {
			t.Error("failure log did not carry a trace and span")
		}
		if active.IsValid() && (traceID != active.TraceID() || spanID != active.SpanID()) {
			t.Error("failure log did not retain the active trace and span")
		}
		fields := map[string]string{}
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			fields[string(kv.Key)] = kv.Value.AsString()
			return true
		})
		for key, value := range want {
			if fields[key] != value {
				t.Errorf("failure log %s = %q, want %q", key, fields[key], value)
			}
		}
		if len(fields) != len(want) {
			t.Errorf("failure log field count = %d, want %d", len(fields), len(want))
		}
	}
	if count != 1 {
		t.Fatalf("failure logs = %d, want 1", count)
	}
	for _, span := range capture.Traces.GetSpans() {
		if span.SpanContext.TraceID() != traceID || span.SpanContext.SpanID() != spanID {
			continue
		}
		attrs := attribute.NewSet(span.Attributes...)
		value, _ := attrs.Value("store.transaction.operation")
		if span.Status.Code != codes.Error || value.AsString() != operation {
			t.Errorf("correlated span status = %v, operation = %q; want Error, %q", span.Status.Code, value.AsString(), operation)
		}
		return
	}
	t.Error("correlated failure span was not exported")
}
