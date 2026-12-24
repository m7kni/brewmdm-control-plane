package endpoint_test

import (
	"errors"
	"log/slog"
	"maps"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/trace"
)

func TestPreauthorizedEnrollmentMintTransactionFailureAttribution(t *testing.T) {
	fixture := newPreauthorizedEnrollmentFixture(t)
	pool := fixture.harness.ApplicationPool()
	ctx := t.Context()
	// Fail the real audit insert after mint writes the authorisation. The
	// fixture owns this database; no production schema change is needed.
	const marker = "synthetic-mint-audit-fault"
	if _, err := fixture.harness.MigrationPool().Exec(ctx, `
CREATE FUNCTION fail_mint_attribution_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'synthetic-mint-audit-fault' USING DETAIL = NEW.actor_user_id::text;
END;
$$;
CREATE TRIGGER fail_mint_attribution_audit BEFORE INSERT ON audit_events
FOR EACH ROW WHEN (NEW.event_type = 'device.enrollment.preauthorization.minted')
EXECUTE FUNCTION fail_mint_attribution_audit()`); err != nil {
		t.Fatal("install synthetic mint audit failure")
	}
	service, err := endpoint.NewPreauthorizedEnrollmentService(pool, audit.NewPostgresAppender(), 7, fixture.lookupKey)
	if err != nil {
		t.Fatal(err)
	}
	capture := obstest.NewCapture(t)
	const requestID = "synthetic-mint-request"
	requestCtx := obs.WithLogger(obs.WithRequestID(ctx, requestID), obs.NewLogger(slog.LevelInfo))
	requestCtx, requestSpan := capture.Provider.Tracer("test").Start(requestCtx, "synthetic request", trace.WithSpanKind(trace.SpanKindServer))
	result, err := service.Mint(requestCtx, fixture.session, preauthorizedMintRequest(fixture.groupID, 1))
	requestSpan.End()
	var pgErr *pgconn.PgError
	if !errors.Is(err, endpoint.ErrPreauthorizedEnrollmentUnavailable) || !errors.As(err, &pgErr) || pgErr.Message != marker || pgErr.Detail != fixture.session.UserID {
		t.Fatal("mint did not return the intended synthetic PostgreSQL failure")
	}
	var rows int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM preauthorized_enrollment_authorizations`).Scan(&rows); err != nil {
		t.Fatal("read authorisations after failed mint")
	}
	if rows != 0 || len(result.Authorizations) != 0 {
		t.Fatal("failed mint persisted or returned an authorisation")
	}

	const operation = "endpoint.enrollment.preauthorization.mint"
	want := map[string]string{
		"event.kind": "store.transaction.failed", "http.request.id": requestID,
		"error.type": "unavailable", "error.stage": "transaction",
		"store.transaction.domain": "application", "store.transaction.phase": "operation",
		"store.transaction.operation": operation, "store.transaction.error.type": "unavailable",
	}
	count := 0
	active := requestSpan.SpanContext()
	for _, record := range capture.Logs {
		if record.Body().AsString() != "brewmdm.store.transaction.failed" {
			continue
		}
		count++
		fields := map[string]string{}
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			fields[string(kv.Key)] = kv.Value.AsString()
			return true
		})
		if !maps.Equal(fields, want) {
			t.Error("transaction failure fields do not match the closed set, including the mint operation")
		}
		if record.TraceID() != active.TraceID() || record.SpanID() != active.SpanID() || !active.IsValid() {
			t.Error("transaction failure log did not retain the active request trace and span")
		}
	}
	if count != 1 {
		t.Errorf("transaction failure logs = %d, want one", count)
	}
	for _, span := range capture.Traces.GetSpans() {
		if span.SpanContext.TraceID() == active.TraceID() && span.SpanContext.SpanID() == active.SpanID() {
			attrs := attribute.NewSet(span.Attributes...)
			name, _ := attrs.Value("store.transaction.operation")
			if span.Status.Code != codes.Error || name.AsString() != operation || len(span.Events) != 0 {
				t.Error("request span must record the transaction operation and Error status without exception events")
			}
			obstest.AssertNoLeaks(t, capture.ExportedFields(t), []byte(marker), []byte(fixture.session.UserID), []byte(fixture.session.ID),
				[]byte(fixture.groupID.String()), []byte("audit_events"), []byte("P0001"))
			return
		}
	}
	t.Error("active request span was not exported")
}
