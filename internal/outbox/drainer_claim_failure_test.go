package outbox_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"github.com/m7kni/brewmdm-control-plane/internal/outbox"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestOutboxRunCorrelatesClaimTransactionFailure(t *testing.T) {
	const faultText = "synthetic-sql-marker synthetic-argument-marker synthetic-driver-marker synthetic-body-marker synthetic-actor-marker"
	fault := errors.New(faultText)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Use the real claim transaction with a pool that refuses connection creation.
	// A second guard prohibits a socket even if the refusal hook is bypassed.
	// pgx looks up home defaults and reads PostgreSQL environment settings before
	// the connection hooks can run. Keep both inputs local to this fixture.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("APPDATA", home)     // pgx's Windows PostgreSQL defaults
	t.Setenv("USERPROFILE", home) // Windows home fallback
	for _, key := range []string{
		"PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD", "PGPASSFILE", "PGAPPNAME", "PGCONNECT_TIMEOUT",
		"PGSSLMODE", "PGSSLKEY", "PGSSLCERT", "PGSSLSNI", "PGSSLROOTCERT", "PGSSLPASSWORD", "PGSSLNEGOTIATION",
		"PGTARGETSESSIONATTRS", "PGSERVICE", "PGSERVICEFILE", "PGTZ", "PGOPTIONS", "PGMINPROTOCOLVERSION",
		"PGMAXPROTOCOLVERSION", "PGCHANNELBINDING", "PGREQUIREAUTH",
	} {
		t.Setenv(key, "")
	}
	t.Setenv("PGSSLCERTMODE", "disable") // pgx rejects an explicitly empty mode.
	cfg, err := pgxpool.ParseConfig("postgres://unused@127.0.0.1:1/unused?sslmode=disable")
	if err != nil {
		t.Fatal("could not parse synthetic pool configuration")
	}
	cfg.MinConns, cfg.MinIdleConns = 0, 0
	cfg.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return fault }
	cfg.ConnConfig.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		t.Error("synthetic claim reached the dial boundary")
		return nil, errors.New("fixture does not dial")
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal("could not construct synthetic pool")
	}
	t.Cleanup(pool.Close)

	capture := obstest.NewCapture(t)
	ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	unused := noClaimDelivery{t}
	drainer, err := outbox.NewDrainer(pool, outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Second}, unused, unused)
	if err != nil {
		t.Fatal("could not construct drainer")
	}
	if err := drainer.Run(ctx); !errors.Is(err, fault) {
		t.Fatal("Run did not return the injected acquire failure")
	}
	if pool.Stat().AcquiredConns() != 0 || pool.Stat().TotalConns() != 0 {
		t.Error("the fault pool opened or retained a connection")
	}
	assertOutboxTransactionFailureExport(t, capture, "outbox.claim", "acquire", strings.Fields(faultText)...)
}

func TestOutboxRunCorrelatesPostgreSQLClaimFailure(t *testing.T) {
	harness := startOutboxSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	const fault = "synthetic-outbox-claim-fault"
	if _, err := harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION fail_outbox_claim_export() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'synthetic-outbox-claim-fault' USING DETAIL = NEW.id::text || ' ' || NEW.payload::text;
END;
$$;
CREATE TRIGGER fail_outbox_claim_export BEFORE UPDATE OF lease_generation ON outbox_events
FOR EACH ROW EXECUTE FUNCTION fail_outbox_claim_export()`); err != nil {
		t.Fatal("create synthetic claim failure trigger")
	}
	var eventID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM outbox_events`).Scan(&eventID); err != nil {
		t.Fatal("read synthetic event identity")
	}
	capture := obstest.NewCapture(t)
	ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	unused := noClaimDelivery{t}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Second}, unused, unused)
	if err != nil {
		t.Fatal("construct drainer")
	}
	var pgErr *pgconn.PgError
	const payloadValue = "123e4567-e89b-42d3-a456-426614174000"
	if err := drainer.Run(ctx); !errors.As(err, &pgErr) || pgErr.Message != fault ||
		!strings.Contains(pgErr.Detail, eventID) || !strings.Contains(pgErr.Detail, payloadValue) {
		t.Fatal("Run did not return the intended PostgreSQL error with synthetic private detail")
	}
	assertOutboxTransactionFailureExport(t, capture, "outbox.claim", "operation", fault, eventID, payloadValue, "outbox_events", "lease_generation", "P0001")
}

func TestOutboxRunCorrelatesPostgreSQLMarkDeliveredFailure(t *testing.T) {
	harness := startOutboxSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	enqueueAuditEvent(ctx, t, harness.ApplicationPool())
	const fault = "synthetic-outbox-delivered-fault"
	if _, err := harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION fail_outbox_delivered_export() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'synthetic-outbox-delivered-fault' USING DETAIL = NEW.id::text || ' ' || NEW.payload::text;
END;
$$;
CREATE TRIGGER fail_outbox_delivered_export BEFORE UPDATE OF delivered_at ON outbox_events
FOR EACH ROW EXECUTE FUNCTION fail_outbox_delivered_export()`); err != nil {
		t.Fatal("create synthetic mark-delivered failure trigger")
	}
	var eventID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT id::text FROM outbox_events`).Scan(&eventID); err != nil {
		t.Fatal("read synthetic event identity")
	}
	capture := obstest.NewCapture(t)
	ctx = obs.WithLogger(ctx, obs.NewLogger(slog.LevelInfo))
	dispatcher, telemetry := &recordingDispatcher{}, &recordingTelemetry{}
	drainer, err := outbox.NewDrainer(harness.ApplicationPool(), outbox.DrainerSettings{Lease: time.Minute, PollInterval: time.Second}, dispatcher, telemetry)
	if err != nil {
		t.Fatal("could not construct drainer")
	}
	var pgErr *pgconn.PgError
	const payloadValue = "123e4567-e89b-42d3-a456-426614174000"
	if err := drainer.Run(ctx); !errors.As(err, &pgErr) || pgErr.Message != fault ||
		!strings.Contains(pgErr.Detail, eventID) || !strings.Contains(pgErr.Detail, payloadValue) {
		t.Fatal("Run did not return the intended PostgreSQL error with synthetic private detail")
	}
	if len(dispatcher.deliveries) != 1 || dispatcher.deliveries[0].ID != eventID {
		t.Fatal("expected one successful dispatch before the mark-delivered failure")
	}
	assertOutboxTransactionFailureExport(t, capture, "outbox.mark-delivered", "operation", fault, eventID, payloadValue, "outbox_events", "delivered_at", "P0001")
}

func assertOutboxTransactionFailureExport(t *testing.T, capture *obstest.Capture, operation, phase string, forbidden ...string) {
	t.Helper()
	spans := capture.Traces.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("exported spans = %d, want worker and transaction failure", len(spans))
	}
	var worker, failure tracetest.SpanStub
	for _, span := range spans {
		switch span.Name {
		case "brewmdm.worker.outbox":
			worker = span
		case "brewmdm.store.transaction.failed":
			failure = span
		}
	}
	if !worker.SpanContext.IsValid() || !failure.SpanContext.IsValid() {
		t.Fatal("worker and transaction failure must both have valid exported spans")
	}
	if worker.Parent.IsValid() || failure.Parent.SpanID() != worker.SpanContext.SpanID() ||
		failure.Parent.TraceID() != worker.SpanContext.TraceID() || failure.SpanContext.TraceID() != worker.SpanContext.TraceID() {
		t.Error("transaction failure span must be a child of the owned worker tick")
	}
	if failure.SpanKind != trace.SpanKindInternal || failure.Status.Code != codes.Error || len(failure.Events) != 0 {
		t.Error("transaction failure must be an internal error span without exception events")
	}
	want := map[attribute.Key]string{
		"store.transaction.domain": "outbox", "store.transaction.phase": phase, "store.transaction.operation": operation,
		"store.transaction.error.type": "unavailable", "error.type": "unavailable", "error.stage": "transaction",
	}
	attrs := attribute.NewSet(failure.Attributes...)
	if attrs.Len() != len(want) {
		t.Error("transaction failure span carries unexpected attributes")
	}
	for key, expected := range want {
		if got, _ := attrs.Value(key); got.AsString() != expected {
			t.Errorf("transaction failure span lacks %s=%s", key, expected)
		}
	}
	failureLogs := 0
	for _, record := range capture.Logs {
		switch record.Body().AsString() {
		case "brewmdm.store.transaction.failed":
			failureLogs++
			if record.TraceID() != failure.SpanContext.TraceID() || record.SpanID() != failure.SpanContext.SpanID() {
				t.Error("transaction log does not carry the native IDs of the failure span")
			}
			fields := make(map[attribute.Key]string)
			record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[kv.Key] = kv.Value.AsString(); return true })
			if len(fields) != len(want)+1 || fields["event.kind"] != "store.transaction.failed" {
				t.Error("transaction log carries unexpected fields")
			}
			for key, expected := range want {
				if fields[key] != expected {
					t.Errorf("transaction log lacks %s=%s", key, expected)
				}
			}
		case "brewmdm.worker.tick":
			if record.TraceID() != worker.SpanContext.TraceID() || record.SpanID() != worker.SpanContext.SpanID() {
				t.Error("worker warning does not carry the native IDs of the worker span")
			}
		default:
			t.Error("unexpected worker log")
		}
	}
	if failureLogs != 1 || len(capture.Logs) != 2 {
		t.Error("expected one transaction failure log and one worker warning")
	}
	if ticks := obstest.RequireWorkerTick(t, capture, "outbox", "failed", "unavailable", ""); ticks != 1 {
		t.Fatal("expected one failed tick")
	}
	for _, scope := range capture.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			switch m.Name {
			case "brewmdm.worker.ticks":
				points := m.Data.(metricdata.Sum[int64]).DataPoints
				if len(points) != 1 || points[0].Attributes.Len() != 3 {
					t.Error("expected only the failed tick counter with existing dimensions")
				}
			case "brewmdm.worker.tick.duration":
				points := m.Data.(metricdata.Histogram[float64]).DataPoints
				if len(points) != 1 || points[0].Count != 1 || points[0].Attributes.Len() != 2 {
					t.Error("expected exactly one tick duration sample with existing dimensions")
				}
			default:
				t.Error("unexpected worker metric")
			}
		}
	}
	exported := capture.ExportedFields(t)
	for _, marker := range append(forbidden, "http.request.id") {
		if bytes.Contains(exported, []byte(marker)) {
			t.Error("unexpected private or request field reached worker telemetry")
		}
	}
}

type noClaimDelivery struct{ t *testing.T }

func (d noClaimDelivery) Dispatch(context.Context, outbox.Delivery) error {
	d.t.Error("unexpected dispatch after claim failure")
	return errors.New("fixture does not dispatch")
}

func (d noClaimDelivery) RecordOutboxDelivery(context.Context, outbox.DeliveryTelemetry) {
	d.t.Error("unexpected delivery telemetry after claim failure")
}
