package obs_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store/quotadb"
	"github.com/m7kni/brewmdm-control-plane/internal/store/systemdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestMain(m *testing.M) { testdb.Main(m) }

func TestTransactionFailureMarksActiveSpanWithoutLogger(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = provider.Shutdown(context.Background()) }()
	ctx, span := provider.Tracer("database-test").Start(context.Background(), "transaction")
	obs.RecordTransactionFailure(ctx, obs.TransactionDomainOutbox, obs.TransactionCommit)
	span.End()
	got := recorder.Ended()[0]
	if got.Status().Code != codes.Error || got.Status().Description != "unavailable" {
		t.Fatalf("transaction span status = %v, want closed unavailable failure", got.Status())
	}
	attrs := map[string]string{}
	for _, a := range got.Attributes() {
		attrs[string(a.Key)] = a.Value.AsString()
	}
	if attrs["store.transaction.phase"] != "commit" || attrs["store.transaction.domain"] != "outbox" || attrs["error.type"] != "unavailable" {
		t.Fatalf("missing closed transaction attributes: %v", attrs)
	}
	ctx, invalid := provider.Tracer("database-test").Start(context.Background(), "invalid")
	if obs.RecordTransactionFailure(ctx, obs.TransactionDomain("untrusted"), obs.TransactionCommit) {
		t.Fatal("invalid domain accepted")
	}
	invalid.End()
	if recorder.Ended()[1].Status().Code != codes.Unset {
		t.Fatal("invalid vocabulary marked span")
	}
}

// A real sqlc call and pgx argument/error payloads exercise the same installed
// tracer as production. The opt-in leaking wrapper is a negative-control
// mutation: running this test with it MUST fail the privacy assertion.
func TestDatabaseQueriesParentPrivacyAndPoolLifecycle(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	defer func() { _ = mp.Shutdown(context.Background()) }()
	cfg := h.ApplicationPool().Config()
	cfg.MaxConns = 1
	var pool *pgxpool.Pool
	var closePool func()
	var err error
	if os.Getenv("BREWMDM_DB_PRIVACY_NEGATIVE_CONTROL") == "1" {
		tracer, tracerErr := obs.NewDatabaseTracer(obs.DatabaseApplication, tp)
		if tracerErr != nil {
			t.Fatal("create negative-control tracer")
		}
		cfg.ConnConfig.Tracer = leakingDatabaseTracer{DatabaseTracer: tracer}
		pool, err = pgxpool.NewWithConfig(ctx, cfg)
		if err == nil {
			closePool = pool.Close
		}
	} else {
		pool, closePool, err = obs.OpenDatabasePool(ctx, cfg, obs.DatabaseApplication, tp, mp)
	}
	if err != nil {
		t.Fatal("create test pool")
	}
	defer closePool()
	var logs bytes.Buffer
	ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
	ctx, parent := tp.Tracer("database-test").Start(ctx, "request")
	if _, err := systemdb.New(pool).DatabaseNow(ctx); err != nil {
		t.Fatal("sqlc DatabaseNow failed")
	}
	const secret = "synthetic-private-db-value-7c85"
	if err := quotadb.New(pool).LockAdmissionQuota(ctx, secret); err != nil {
		t.Fatal("sqlc argument fixture failed")
	}
	var echoed string
	if err := pool.QueryRow(ctx, "SELECT $1::text", secret).Scan(&echoed); err != nil || echoed != secret {
		t.Fatal("argument fixture failed")
	}
	var number int
	err = pool.QueryRow(ctx, "SELECT $1::integer", secret).Scan(&number)
	if err == nil || !strings.Contains(err.Error(), secret) {
		t.Fatal("fixture must produce an argument-bearing PostgreSQL error")
	}
	if err := pool.QueryRow(ctx, "-- name: forged_"+secret+" :one\nSELECT 1").Scan(&number); err != nil {
		t.Fatal("forged-comment fixture failed")
	}
	rows, err := pool.Query(ctx, "SELECT 1 AS unregistered_statement")
	if err != nil {
		t.Fatal("rows fixture failed")
	}
	if len(recorder.Ended()) != 5 {
		rows.Close()
		t.Fatal("Query span ended before rows were closed")
	}
	rows.Close()
	// COPY is an explicitly unsupported optional interface: pinned pgx omits
	// its End callback on this early error. Do not create an unfinished span or
	// misattribute it as a sqlc query. Ordinary Query spans remain one per call.
	_, err = pool.CopyFrom(ctx, pgx.Identifier{secret}, []string{secret}, pgx.CopyFromRows([][]any{{secret}}))
	if err == nil || !strings.Contains(err.Error(), secret) {
		t.Fatal("COPY fixture must fail with identifier-bearing PostgreSQL error")
	}
	parent.End()
	children := recorder.Ended()
	if len(children) != 7 || len(recorder.Started()) != 7 {
		t.Fatalf("started/ended spans=%d/%d, want six query spans plus parent and no unfinished optional COPY span", len(recorder.Started()), len(children))
	}
	for i, child := range children[:6] {
		if child.Parent().SpanID() != parent.SpanContext().SpanID() {
			t.Fatalf("query %d lost request parent", i)
		}
		attrs := map[string]string{}
		for _, a := range child.Attributes() {
			attrs[string(a.Key)] = a.Value.AsString()
		}
		wantName, wantOperation := "unknown", "unknown"
		if i == 0 {
			wantName, wantOperation = "DatabaseNow", "SELECT"
		}
		if i == 1 {
			wantName, wantOperation = "LockAdmissionQuota", "SELECT"
		}
		if attrs["db.query.summary"] != wantName || attrs["db.operation.name"] != wantOperation || attrs["db.pool.role"] != "application" {
			t.Fatalf("query %d metadata = %v", i, attrs)
		}
		if i == 3 && (child.Status().Code != codes.Error || child.Status().Description != "unavailable") {
			t.Fatal("database error missing closed failure status")
		}
	}
	assertDatabaseSignalPrivacy(t, recorder, logs.String())
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal("acquire test connection")
	}
	metrics := collectDatabaseMetrics(t, reader)
	if metrics["brewmdm_db_pool_acquired"] != 1 || metrics["brewmdm_db_pool_idle"] != 0 || metrics["brewmdm_db_pool_max"] != 1 {
		t.Fatalf("acquired snapshot=%v", metrics)
	}
	// Force a successful acquisition to wait on an empty single-connection pool.
	released := time.AfterFunc(20*time.Millisecond, conn.Release)
	next, err := pool.Acquire(ctx)
	if err != nil {
		released.Stop()
		t.Fatal("waiting acquire failed")
	}
	next.Release()
	metrics = collectDatabaseMetrics(t, reader)
	if metrics["brewmdm_db_pool_idle"] != 1 || metrics["brewmdm_db_pool_acquire_wait_cumulative_seconds"] <= 0 {
		t.Fatalf("idle/wait snapshot=%v", metrics)
	}
	metricJSON, err := json.Marshal(metrics)
	if err != nil {
		t.Fatal("serialize metric evidence")
	}
	assertDatabaseSignalPrivacy(t, recorder, logs.String()+string(metricJSON))
	// Hold a connection so Close blocks. Metrics must already be unregistered
	// while the underlying pool is still waiting for that connection's release.
	held, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal("acquire close witness")
	}
	done := make(chan struct{})
	go func() { closePool(); close(done) }()
	ticker := time.NewTicker(time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(2 * time.Second)
	defer deadline.Stop()
	for len(collectDatabaseMetrics(t, reader)) != 0 {
		select {
		case <-ticker.C:
		case <-deadline.C:
			held.Release()
			<-done
			t.Fatal("pool metrics remained registered during blocking Close")
		}
	}
	select {
	case <-done:
		held.Release()
		t.Fatal("pool closed without waiting for acquired connection")
	default:
	}
	held.Release()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("pool close did not complete")
	}
}

func collectDatabaseMetrics(t *testing.T, reader *sdkmetric.ManualReader) map[string]float64 {
	t.Helper()
	var data metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &data); err != nil {
		t.Fatal("collect pool metrics")
	}
	result := map[string]float64{}
	for _, scope := range data.ScopeMetrics {
		for _, m := range scope.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Gauge[int64]:
				for _, point := range d.DataPoints {
					assertDatabaseMetricLabels(t, point.Attributes.ToSlice())
					result[m.Name] = float64(point.Value)
				}
			case metricdata.Gauge[float64]:
				for _, point := range d.DataPoints {
					assertDatabaseMetricLabels(t, point.Attributes.ToSlice())
					result[m.Name] = point.Value
				}
			}
		}
	}
	return result
}
func assertDatabaseMetricLabels(t *testing.T, attrs []attribute.KeyValue) {
	t.Helper()
	if len(attrs) != 1 || string(attrs[0].Key) != "db.pool.role" || attrs[0].Value.AsString() != "application" {
		t.Fatalf("unexpected pool metric dimensions: %v", attrs)
	}
}

// Deliberately unsafe test-only adapter. Its environment-controlled use proves
// that the normal integration assertion actually detects forbidden payloads.
type leakingDatabaseTracer struct{ *obs.DatabaseTracer }

func (t leakingDatabaseTracer) TraceQueryStart(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	ctx = t.DatabaseTracer.TraceQueryStart(ctx, conn, data)
	trace.SpanFromContext(ctx).SetAttributes(attribute.String("db.query.text", data.SQL), attribute.StringSlice("leaked.arguments", []string{fmt.Sprint(data.Args)}))
	return ctx
}
func (t leakingDatabaseTracer) TraceQueryEnd(ctx context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err != nil {
		trace.SpanFromContext(ctx).SetAttributes(attribute.String("exception.message", data.Err.Error()))
	}
	t.DatabaseTracer.TraceQueryEnd(ctx, conn, data)
}

func assertDatabaseSignalPrivacy(t *testing.T, recorder *tracetest.SpanRecorder, other string) {
	t.Helper()
	serialized, err := json.Marshal(tracetest.SpanStubsFromReadOnlySpans(recorder.Ended()))
	if err != nil {
		t.Fatal("serialize span evidence")
	}
	signals := string(serialized) + other
	for _, forbidden := range []string{"synthetic-private-db-value-7c85", "SELECT $1", "clock_timestamp()", "forged_", "db.statement", "db.query.text", "exception.message", "CommandTag"} {
		if strings.Contains(signals, forbidden) {
			t.Fatalf("privacy violation: signals contain forbidden fixture/field %q", forbidden)
		}
	}
}

func newDatabaseSpanFixture(t *testing.T) (*tracetest.SpanRecorder, *sdktrace.TracerProvider, *obs.DatabaseTracer) {
	t.Helper()
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	t.Cleanup(func() { _ = provider.Shutdown(context.Background()) })
	tracer, err := obs.NewDatabaseTracer(obs.DatabaseApplication, provider)
	if err != nil {
		t.Fatal("create database tracer")
	}
	return recorder, provider, tracer
}

func TestDatabaseTracerRecordsNothingWithoutRecordingParent(t *testing.T) {
	recorder, _, tracer := newDatabaseSpanFixture(t)
	for _, sql := range []string{"SELECT 1", "-- name: DatabaseNow :one\nSELECT clock_timestamp()", "BEGIN", "COMMIT"} {
		ctx := context.Background()
		got := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: sql})
		tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{})
		tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{Err: fmt.Errorf("synthetic")})
		if got != ctx {
			t.Fatalf("%q: context changed without a recording parent", sql)
		}
	}
	// A parent that is not recording (an unsampled trace) is the same case.
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{1}, TraceFlags: trace.FlagsSampled,
	}))
	got := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: "SELECT 1"})
	tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{})
	if got != ctx {
		t.Fatal("non-recording parent produced a span")
	}
	if len(recorder.Started()) != 0 || len(recorder.Ended()) != 0 {
		t.Fatalf("started/ended spans=%d/%d, want none", len(recorder.Started()), len(recorder.Ended()))
	}
}

func TestDatabaseTracerSkipsTransactionControlUnderRecordingParent(t *testing.T) {
	recorder, provider, tracer := newDatabaseSpanFixture(t)
	for _, sql := range []string{
		"begin", "BEGIN", "  Begin isolation level serializable", "commit", "COMMIT", "rollback", "ROLLBACK",
		"savepoint pgx_1", "release savepoint pgx_1", "RELEASE pgx_1", "start transaction", "START  TRANSACTION read only", "end",
	} {
		ctx, parent := provider.Tracer("database-test").Start(context.Background(), "request")
		got := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: sql})
		tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{})
		if got != ctx {
			t.Fatalf("%q: transaction control started a span", sql)
		}
		if parent.(sdktrace.ReadOnlySpan).EndTime().After(time.Time{}) {
			t.Fatalf("%q: tracer ended the caller's span", sql)
		}
		parent.End()
	}
	// Word boundary: statements that merely start with the same letters are queries.
	for _, sql := range []string{"SELECT 1", "beginning_view_refresh()", "endpoint_lookup", "committed_rows", "WITH x AS (SELECT 1) SELECT * FROM x"} {
		ctx, parent := provider.Tracer("database-test").Start(context.Background(), "request")
		got := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: sql})
		if got == ctx {
			t.Fatalf("%q: ordinary statement was skipped", sql)
		}
		tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{})
		parent.End()
	}
	var queries int
	for _, span := range recorder.Ended() {
		if span.SpanKind() == trace.SpanKindClient {
			queries++
		}
	}
	if queries != 5 {
		t.Fatalf("client query spans=%d, want 5", queries)
	}
}

func TestDatabaseTracerNeverEndsCallerSpan(t *testing.T) {
	recorder, provider, tracer := newDatabaseSpanFixture(t)
	ctx, parent := provider.Tracer("database-test").Start(context.Background(), "request")
	// End without a matching start, as for a skipped statement.
	tracer.TraceQueryEnd(ctx, nil, pgx.TraceQueryEndData{Err: fmt.Errorf("synthetic")})
	if len(recorder.Ended()) != 0 {
		t.Fatal("TraceQueryEnd ended a span it did not start")
	}
	if parent.(sdktrace.ReadOnlySpan).Status().Code != codes.Unset {
		t.Fatal("TraceQueryEnd marked a span it did not start")
	}
	parent.End()
	if len(recorder.Ended()) != 1 {
		t.Fatalf("ended spans=%d, want the parent once", len(recorder.Ended()))
	}
}

func TestDatabaseTracerFailingQueryKeepsErrorType(t *testing.T) {
	recorder, provider, tracer := newDatabaseSpanFixture(t)
	ctx, parent := provider.Tracer("database-test").Start(context.Background(), "request")
	got := tracer.TraceQueryStart(ctx, nil, pgx.TraceQueryStartData{SQL: "SELECT 1"})
	tracer.TraceQueryEnd(got, nil, pgx.TraceQueryEndData{Err: fmt.Errorf("synthetic")})
	parent.End()
	ended := recorder.Ended()
	if len(ended) != 2 {
		t.Fatalf("ended spans=%d, want child and parent", len(ended))
	}
	child := ended[0]
	attrs := map[string]string{}
	for _, a := range child.Attributes() {
		attrs[string(a.Key)] = a.Value.AsString()
	}
	if attrs["error.type"] != "unavailable" || child.Status().Code != codes.Error || child.Status().Description != "unavailable" {
		t.Fatalf("failing query attributes=%v status=%v", attrs, child.Status())
	}
	if ended[1].Status().Code != codes.Unset {
		t.Fatal("query failure marked the parent")
	}
}

// Idle pollers run their statements with no recording span; a transaction under
// a recorded request records exactly one child and never ends the request span.
func TestDatabaseTracerEmitsNoSpanWithoutRecordingParent(t *testing.T) {
	h := testdb.Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	defer func() { _ = tp.Shutdown(context.Background()) }()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(sdkmetric.NewManualReader()))
	defer func() { _ = mp.Shutdown(context.Background()) }()
	pool, closePool, err := obs.OpenDatabasePool(ctx, h.ApplicationPool().Config(), obs.DatabaseApplication, tp, mp)
	if err != nil {
		t.Fatal("create test pool")
	}
	defer closePool()
	runTransaction := func(ctx context.Context, finish func(pgx.Tx) error) {
		t.Helper()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal("begin")
		}
		var one int
		if err := tx.QueryRow(ctx, "SELECT 1 AS unregistered_statement").Scan(&one); err != nil {
			t.Fatal("query in transaction")
		}
		if err := finish(tx); err != nil {
			t.Fatal("finish transaction")
		}
	}
	commit := func(tx pgx.Tx) error { return tx.Commit(ctx) }
	rollback := func(tx pgx.Tx) error { return tx.Rollback(ctx) }
	runTransaction(ctx, commit)
	runTransaction(ctx, rollback)
	var one int
	if err := pool.QueryRow(ctx, "SELECT 1 AS unregistered_statement").Scan(&one); err != nil {
		t.Fatal("query without a parent")
	}
	if len(recorder.Started()) != 0 {
		t.Fatalf("spans started with no recording parent: %d", len(recorder.Started()))
	}
	parentCtx, parent := tp.Tracer("database-test").Start(ctx, "request")
	runTransaction(parentCtx, func(tx pgx.Tx) error { return tx.Commit(parentCtx) })
	runTransaction(parentCtx, func(tx pgx.Tx) error { return tx.Rollback(parentCtx) })
	if len(recorder.Ended()) != 2 {
		t.Fatalf("ended spans=%d before the parent ended, want the two query children", len(recorder.Ended()))
	}
	var failed int
	if err := pool.QueryRow(parentCtx, "SELECT $1::integer", "not-a-number").Scan(&failed); err == nil {
		t.Fatal("failing query fixture succeeded")
	}
	if len(recorder.Ended()) != 3 {
		t.Fatalf("ended spans=%d, want two transaction queries and the failing query", len(recorder.Ended()))
	}
	parent.End()
	ended := recorder.Ended()
	if len(ended) != 4 {
		t.Fatalf("ended spans=%d, want three query children and the parent once", len(ended))
	}
	for _, child := range ended[:3] {
		if child.Name() != "unknown" || child.Parent().SpanID() != parent.SpanContext().SpanID() {
			t.Fatalf("child %q parent %v, want an unknown-named query under the request", child.Name(), child.Parent().SpanID())
		}
	}
	attrs := map[string]string{}
	for _, a := range ended[2].Attributes() {
		attrs[string(a.Key)] = a.Value.AsString()
	}
	if attrs["error.type"] != "unavailable" || ended[2].Status().Code != codes.Error {
		t.Fatalf("failing query attributes=%v status=%v", attrs, ended[2].Status())
	}
	if ended[3].SpanContext().SpanID() != parent.SpanContext().SpanID() || ended[3].Status().Code != codes.Unset {
		t.Fatal("request span was ended early or marked by the database tracer")
	}
}

func TestDatabaseBatchPreservesQueryNamesAndPrivacy(t *testing.T) {
	recorder, provider, tracer := newDatabaseSpanFixture(t)
	b, ok := any(tracer).(pgx.BatchTracer)
	if !ok {
		t.Fatal("batched reads have no database tracer")
	}
	ctx, parent := provider.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	var batch pgx.Batch
	batch.Queue("SELECT count(*), max(as_of) FROM homebrew_inventory_package_rollups WHERE outdated_devices > 0")
	batch.Queue("SELECT $1", "synthetic-private-db-value-7c85")
	ctx = b.TraceBatchStart(ctx, nil, pgx.TraceBatchStartData{Batch: &batch})
	for _, query := range batch.QueuedQueries {
		b.TraceBatchQuery(ctx, nil, pgx.TraceBatchQueryData{SQL: query.SQL, Args: query.Arguments})
	}
	b.TraceBatchEnd(ctx, nil, pgx.TraceBatchEndData{Err: fmt.Errorf("synthetic-private-db-value-7c85")})
	spans := recorder.Ended()
	if len(spans) != 1 || spans[0].Status().Code != codes.Error || len(spans[0].Events()) != 2 || spans[0].Events()[0].Name != "ownerread.Service.Dashboard" || spans[0].Events()[1].Name != "unknown" {
		t.Fatal("want one failed batch span and both bounded query names")
	}
	assertDatabaseSignalPrivacy(t, recorder, "")
}
