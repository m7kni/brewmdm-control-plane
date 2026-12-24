package obs_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type recorderLogExporter struct{ records []sdklog.Record }

func (e *recorderLogExporter) Export(_ context.Context, records []sdklog.Record) error {
	for _, record := range records {
		e.records = append(e.records, record.Clone())
	}
	return nil
}
func (*recorderLogExporter) Shutdown(context.Context) error   { return nil }
func (*recorderLogExporter) ForceFlush(context.Context) error { return nil }

type recorderExports struct {
	traces *tracetest.InMemoryExporter
	reader *sdkmetric.ManualReader
	logs   *recorderLogExporter
}

// Use real SDK processors, exporters and instruments; only the process edge is
// in memory. Globals are restored before parallel tests can resume.
func captureRecorderExports(t *testing.T, options ...sdktrace.TracerProviderOption) (context.Context, *recorderExports) {
	t.Helper()
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	exports := &recorderExports{traces: tracetest.NewInMemoryExporter(), reader: sdkmetric.NewManualReader(), logs: new(recorderLogExporter)}
	tp := sdktrace.NewTracerProvider(append(options, sdktrace.WithSyncer(exports.traces))...)
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exports.reader))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(exports.logs)))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)
	t.Cleanup(func() {
		_ = lp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	ctx := obs.WithRequestID(obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelDebug)), "server-minted-request")
	return ctx, exports
}

func (e *recorderExports) refusalPoints(t *testing.T) []metricdata.DataPoint[int64] {
	t.Helper()
	var metrics metricdata.ResourceMetrics
	if err := e.reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	var points []metricdata.DataPoint[int64]
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "brewmdm.refusals" {
				continue
			}
			sum, ok := metric.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic {
				t.Fatalf("refusal metric is not a monotonic integer sum: %#v", metric.Data)
			}
			points = append(points, sum.DataPoints...)
		}
	}
	return points
}

func requireRefusalPoint(t *testing.T, points []metricdata.DataPoint[int64], surface, step, cause string) {
	t.Helper()
	if len(points) != 1 {
		t.Fatalf("refusal points = %d, want one", len(points))
	}
	point := points[0]
	if point.Value != 1 || point.Attributes.Len() != 3 {
		t.Fatalf("metric value/labels = %v/%v", point.Value, point.Attributes)
	}
	for key, want := range map[attribute.Key]string{"surface": surface, "step": step, "cause": cause} {
		got, _ := point.Attributes.Value(key)
		if got.AsString() != want {
			t.Errorf("label %s = %v", key, got)
		}
	}
}

func logFields(record sdklog.Record) map[string]string {
	fields := map[string]string{}
	record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.String(); return true })
	return fields
}

func requireRefusalChild(t *testing.T, spans tracetest.SpanStubs, parent trace.Span, cause string) tracetest.SpanStub {
	t.Helper()
	if len(spans) != 2 {
		t.Fatalf("exported %d spans; want operation and real refusal child", len(spans))
	}
	span := spans[0]
	if span.Parent.SpanID() != parent.SpanContext().SpanID() || span.Status.Code != codes.Error || span.Status.Description != "" {
		t.Fatalf("refusal parent/status = %v/%v", span.Parent, span.Status)
	}
	attrs := attribute.NewSet(span.Attributes...)
	if got, _ := attrs.Value("error.type"); got.AsString() != cause {
		t.Fatalf("error.type = %v", got)
	}
	return span
}

// Cross the actual session gate: replacing its emission with a no-op must fail
// even when all vocabulary and recorder-only tests still pass.
func TestRecorderRealSessionRefusalExportsTogether(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	seeds := privacySeeds()
	_, err := (*auth.Store)(nil).AuthorizeSession(ctx, bytes.Join(seeds, nil), []byte("private-csrf"), authz.GeneralSession)
	if !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("public error = %v", err)
	}
	parent.End()
	span := requireRefusalChild(t, exports.traces.GetSpans(), parent, "session-store-unavailable")
	requireRefusalPoint(t, exports.refusalPoints(t), "session", "authentication", "session-store-unavailable")
	records := exports.logs.records
	if len(records) != 1 {
		t.Fatalf("logs = %d, want one existing authentication warn", len(records))
	}
	record := records[0]
	if record.Body().AsString() != "brewmdm.authentication.failed" || record.Severity() != otellog.SeverityWarn || record.TraceID() != parent.SpanContext().TraceID() || record.SpanID() != span.SpanContext.SpanID() {
		t.Fatal("authentication log body, level or child correlation changed")
	}
	fields := logFields(record)
	if len(fields) != 4 || fields["event.kind"] != "authentication.failed" || fields["error.subsystem"] != "session" || fields["error.type"] != "session-store-unavailable" || fields["http.request.id"] != "server-minted-request" {
		t.Fatalf("legacy log shape = %v", fields)
	}
	assertPrivateRecorderExports(t, exports, seeds)
}

func TestRecorderStepRefusalAndBoundedDetail(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	step, end := obs.StartStep(ctx, obs.SurfaceOIDC, obs.StepAuthentication)
	if !obs.RecordRefusal(step, obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseTokenExchangeFailed), Status: 401, Code: obs.RefusalCode(obs.OAuthErrorInvalidClient)}) {
		t.Fatal("valid refusal not emitted")
	}
	end()
	parent.End()
	span := requireRefusalChild(t, exports.traces.GetSpans(), parent, "token-exchange-failed")
	attrs := attribute.NewSet(span.Attributes...)
	for key, want := range map[attribute.Key]string{"brewmdm.surface": "oidc", "brewmdm.step": "authentication", "brewmdm.oauth.error_code": "invalid_client"} {
		got, _ := attrs.Value(key)
		if got.AsString() != want {
			t.Errorf("span %s = %v", key, got)
		}
	}
	if status, _ := attrs.Value("http.response.status_code"); status.AsInt64() != 401 {
		t.Fatalf("status = %v", status)
	}
	requireRefusalPoint(t, exports.refusalPoints(t), "oidc", "authentication", "token-exchange-failed")
	if len(exports.logs.records) != 1 {
		t.Fatal("expected exactly one warn")
	}
	record := exports.logs.records[0]
	if record.Severity() != otellog.SeverityWarn || record.TraceID() != parent.SpanContext().TraceID() || record.SpanID() != span.SpanContext.SpanID() || logFields(record)["http.request.id"] != "server-minted-request" {
		t.Fatal("refusal log lacks warn/request/trace/step correlation")
	}
	assertPrivateRecorderExports(t, exports, privacySeeds())
}

// A retained context must not reuse an ended span: SDK setters silently drop
// updates after End even though its SpanContext is still valid and identical.
func TestRecorderCompletedStepCreatesFreshRefusalChild(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	step, end := obs.StartStep(ctx, obs.SurfaceOIDC, obs.StepAuthentication)
	original := trace.SpanContextFromContext(step)
	end()
	if !obs.RecordRefusal(step, obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound)}) {
		t.Fatal("completed-context refusal suppressed")
	}
	parent.End()
	spans := exports.traces.GetSpans()
	if len(spans) != 3 {
		t.Fatalf("exported %d spans, want completed step, fresh refusal child and operation", len(spans))
	}
	if spans[0].Status.Code != codes.Unset || spans[1].Parent.SpanID() != original.SpanID() || spans[1].Status.Code != codes.Error {
		t.Fatal("completed step was reused or new refusal has wrong parent/status")
	}
	requireCorrelatedRefusalExports(t, exports, "attempt-not-found", 1)
}

func TestRecorderInterveningSpanKeepsRefusalAttribution(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	step, end := obs.StartStep(ctx, obs.SurfaceOIDC, obs.StepAuthentication)
	intervening, current := otel.Tracer("test").Start(step, "intervening operation")
	if !obs.RecordRefusal(intervening, obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound)}) {
		t.Fatal("intervening-context refusal suppressed")
	}
	current.End()
	end()
	parent.End()
	spans := exports.traces.GetSpans()
	if len(spans) != 4 || spans[0].Parent.SpanID() != current.SpanContext().SpanID() || spans[0].Status.Code != codes.Error || spans[2].Status.Code != codes.Unset {
		t.Fatal("refusal did not belong to a fresh child of the intervening span")
	}
	requireCorrelatedRefusalExports(t, exports, "attempt-not-found", 1)
}

func TestRecorderNonRecordingStepIsNotCompleted(t *testing.T) {
	ctx, exports := captureRecorderExports(t, sdktrace.WithSampler(sdktrace.NeverSample()))
	ctx, parent := otel.Tracer("test").Start(ctx, "unsampled operation")
	step, end := obs.StartStep(ctx, obs.SurfaceOIDC, obs.StepAuthentication)
	original := trace.SpanContextFromContext(step)
	if !original.IsValid() || trace.SpanFromContext(step).IsRecording() {
		t.Fatal("fixture must be valid but unsampled")
	}
	refusal := obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound)}
	if !obs.RecordRefusal(step, refusal) {
		t.Fatal("unsampled active refusal suppressed")
	}
	end()
	if !obs.RecordRefusal(step, refusal) {
		t.Fatal("unsampled completed-context refusal suppressed")
	}
	parent.End()
	if len(exports.traces.GetSpans()) != 0 || len(exports.logs.records) != 2 {
		t.Fatal("unsampled fixture emitted traces or lost logs")
	}
	if exports.logs.records[0].SpanID() != original.SpanID() || exports.logs.records[1].SpanID() == original.SpanID() || !exports.logs.records[1].SpanID().IsValid() {
		t.Fatal("nonrecording was confused with completion, or a completed unsampled step was reused")
	}
	points := exports.refusalPoints(t)
	if len(points) != 1 || points[0].Value != 2 || points[0].Attributes.Len() != 3 {
		t.Fatal("unsampled refusals lost metrics")
	}
}

func TestRecorderEndAndRefusalRaceKeepsThreeSignals(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	const attempts = 64
	for range attempts {
		step, end := obs.StartStep(ctx, obs.SurfaceOIDC, obs.StepAuthentication)
		start := make(chan struct{})
		var done sync.WaitGroup
		done.Add(2)
		go func() { defer done.Done(); <-start; end() }()
		go func() {
			defer done.Done()
			<-start
			if !obs.RecordRefusal(step, obs.Refusal{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound)}) {
				t.Error("racing refusal suppressed")
			}
		}()
		close(start)
		done.Wait()
		end() // End is idempotent, including when both goroutines finished already.
	}
	parent.End()
	requireCorrelatedRefusalExports(t, exports, "attempt-not-found", attempts)
}

// Every warn must refer to a real Error span with the same closed cause. This
// catches the silent lost trace update even when counter and log remain green.
func requireCorrelatedRefusalExports(t *testing.T, exports *recorderExports, cause string, count int) {
	t.Helper()
	spans := map[trace.SpanID]tracetest.SpanStub{}
	for _, span := range exports.traces.GetSpans() {
		spans[span.SpanContext.SpanID()] = span
	}
	if len(exports.logs.records) != count {
		t.Fatalf("refusal logs = %d, want %d", len(exports.logs.records), count)
	}
	for _, record := range exports.logs.records {
		span, exists := spans[record.SpanID()]
		attrs := attribute.NewSet(span.Attributes...)
		emittedCause, _ := attrs.Value("error.type")
		if !exists || span.Status.Code != codes.Error || emittedCause.AsString() != cause || record.TraceID() != span.SpanContext.TraceID() || record.Severity() != otellog.SeverityWarn || logFields(record)["http.request.id"] != "server-minted-request" {
			t.Fatal("refusal warn has no correlated exported Error span/cause")
		}
	}
	points := exports.refusalPoints(t)
	if len(points) != 1 || points[0].Value != int64(count) || points[0].Attributes.Len() != 3 {
		t.Fatal("refusal counter missing, duplicated or unbounded")
	}
}

func TestRecorderRejectsForgedVocabularyBeforeAnySignal(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	for _, raw := range privacySeeds() {
		seed := string(raw)
		for _, refusal := range []obs.Refusal{
			{Surface: obs.Surface(seed), Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound)},
			{Surface: obs.SurfaceOIDC, Step: obs.Step(seed), Cause: obs.Cause(obs.CauseAttemptNotFound)},
			{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(seed)},
			{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound), Code: obs.RefusalCode(seed)},
			{Surface: obs.SurfaceOIDC, Step: obs.StepReadPage, Cause: obs.Cause(obs.CauseAttemptNotFound)},
			{Surface: obs.SurfaceAuditTimeline, Step: obs.StepReadPage, Cause: obs.Cause(obs.CauseAttemptNotFound)},
			{Surface: obs.SurfaceOIDC, Step: obs.StepAuthentication, Cause: obs.Cause(obs.CauseAttemptNotFound), Status: 600},
		} {
			if obs.RecordRefusal(ctx, refusal) {
				t.Fatal("forged vocabulary emitted")
			}
		}
		_, end := obs.StartStep(ctx, obs.Surface(seed), obs.StepAuthentication)
		end()
		_, end = obs.StartStep(ctx, obs.SurfaceOIDC, obs.Step(seed))
		end()
		// The existing optional-detail contract drops arbitrary provider text,
		// status and route, but still positively emits the real refusal.
		if !obs.RecordAuthenticationFailure(ctx, obs.AuthenticationFailure{Subsystem: obs.AuthenticationSubsystemOIDC, Cause: obs.CauseAttemptNotFound, Route: obs.Route(seed), ProviderStatusCode: 600, ProviderErrorCode: obs.OAuthErrorCode(seed)}) {
			t.Fatal("legacy optional-detail normalization refused a valid cause")
		}
	}
	if len(exports.traces.GetSpans()) != len(privacySeeds()) || len(exports.logs.records) != len(privacySeeds()) {
		t.Fatal("forged fields emitted signals, or positive controls emitted nothing")
	}
	points := exports.refusalPoints(t)
	if len(points) != 1 || points[0].Value != int64(len(privacySeeds())) {
		t.Fatal("forged vocabulary incremented refusals")
	}
	assertPrivateRecorderExports(t, exports, privacySeeds())
}

func TestRecorderRealReadFailureExportsTogether(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	pool, err := pgxpool.New(ctx, "postgres://unused@127.0.0.1:1/unused?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	service, err := auditexport.NewService(pool)
	pool.Close() // A closed local process edge: no database or network call.
	if err != nil {
		t.Fatal(err)
	}
	ctx, parent := otel.Tracer("test").Start(ctx, "operation")
	for _, seed := range privacySeeds() {
		if _, err := service.Timeline(ctx, auditexport.TimelineQuery{Search: string(seed)}); !errors.Is(err, auditexport.ErrUnavailable) {
			t.Fatalf("public read outcome = %v", err)
		}
	}
	parent.End()
	spans := exports.traces.GetSpans()
	if len(spans) != len(privacySeeds())+1 || len(exports.logs.records) != len(privacySeeds()) {
		t.Fatal("real read path emitted missing/duplicate signals")
	}
	for _, span := range spans[:len(spans)-1] {
		attrs := attribute.NewSet(span.Attributes...)
		cause, _ := attrs.Value("error.type")
		if span.Parent.SpanID() != parent.SpanContext().SpanID() || span.Status.Code != codes.Error || cause.AsString() != "other" {
			t.Fatal("real read refusal child/status/cause missing")
		}
	}
	points := exports.refusalPoints(t)
	if len(points) != 1 || points[0].Value != int64(len(privacySeeds())) || points[0].Attributes.Len() != 3 {
		t.Fatal("real read refusal counter missing or unbounded")
	}
	for key, want := range map[attribute.Key]string{"surface": "audit-timeline", "step": "begin", "cause": "other"} {
		got, _ := points[0].Attributes.Value(key)
		if got.AsString() != want {
			t.Errorf("real read metric %s = %v", key, got)
		}
	}
	assertPrivateRecorderExports(t, exports, privacySeeds())
}

func TestRecorderReadAdapterPreservesCancellationAndLogShape(t *testing.T) {
	ctx, exports := captureRecorderExports(t)
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if !obs.RecordReadUnavailable(cancelled, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, obs.ReadCauseCancelled, "none") {
		t.Fatal("cancellation return changed")
	}
	if !obs.RecordReadUnavailable(ctx, obs.ReadSurfaceAuditTimeline, obs.ReadStagePage, obs.ReadCauseStatementTimeout, "57014") {
		t.Fatal("read return changed")
	}
	spans := exports.traces.GetSpans()
	if len(spans) != 2 || spans[0].Status.Code != codes.Unset || spans[1].Status.Code != codes.Error {
		t.Fatal("cancelled reads must not be Error; database timeout must be Error")
	}
	requireRefusalPoint(t, exports.refusalPoints(t), "audit-timeline", "page", "statement-timeout")
	if len(exports.logs.records) != 2 {
		t.Fatal("read adapter emitted duplicate or missing logs")
	}
	for index, record := range exports.logs.records {
		level, cause, state := otellog.SeverityWarn, "statement-timeout", "57014"
		if index == 0 {
			level, cause, state = otellog.SeverityDebug, "cancelled", "none"
		}
		fields := logFields(record)
		if record.Severity() != level || record.Body().AsString() != "brewmdm.read.unavailable" || len(fields) != 6 || fields["event.kind"] != "read.unavailable" || fields["read.surface"] != "audit-timeline" || fields["error.stage"] != "page" || fields["error.type"] != cause || fields["db.sqlstate"] != state || fields["http.request.id"] != "server-minted-request" {
			t.Fatalf("read log shape = %v", fields)
		}
	}
	assertPrivateRecorderExports(t, exports, privacySeeds())
}

// Synthetic serial, UDID, IMEI, certificate, token and MachineInfo bytes. Feed
// these through callers or forged typed fields, never through correlation IDs.
func privacySeeds() [][]byte {
	return [][]byte{
		[]byte("serial-C02SYNTHETIC42"), []byte("UDID-01234567-89AB-CDEF-CAFE-000000000042"), []byte("IMEI-356789012345678"),
		[]byte("-----BEGIN CERTIFICATE-----synthetic-private-cert-----END CERTIFICATE-----"),
		[]byte("token-synthetic-private-credential"), []byte("MachineInfo:\x00\xff\x17private-device-bytes"),
	}
}

// One shared assertion sees every exported field of all three signals, with
// positive controls in each caller test. SDK records have unexported fields,
// so explicitly walk their attributes rather than JSON-marshalling {}.
func assertPrivateRecorderExports(t *testing.T, e *recorderExports, seeds [][]byte) {
	t.Helper()
	var out bytes.Buffer
	for _, span := range e.traces.GetSpans() {
		fmt.Fprintf(&out, "%#v%s%s", span, span.Name, span.Status.Description)
		writeAttrs := func(attrs []attribute.KeyValue) {
			for _, kv := range attrs {
				fmt.Fprintf(&out, "%s=%s", kv.Key, kv.Value.String())
			}
		}
		writeAttrs(span.Attributes)
		writeAttrs(span.Resource.Attributes())
		for _, event := range span.Events {
			fmt.Fprint(&out, event.Name)
			writeAttrs(event.Attributes)
		}
		for _, link := range span.Links {
			writeAttrs(link.Attributes)
		}
	}
	for _, record := range e.logs.records {
		fmt.Fprintf(&out, "%s %s %s %s %v", record.Body().String(), record.TraceID(), record.SpanID(), record.SeverityText(), record.Resource())
		record.WalkAttributes(func(kv attribute.KeyValue) bool { fmt.Fprintf(&out, "%s=%s", kv.Key, kv.Value.String()); return true })
	}
	for _, point := range e.refusalPoints(t) {
		for _, kv := range point.Attributes.ToSlice() {
			fmt.Fprintf(&out, "%s=%s", kv.Key, kv.Value.String())
		}
	}
	obstest.AssertNoLeaks(t, out.Bytes(), seeds...)
}
