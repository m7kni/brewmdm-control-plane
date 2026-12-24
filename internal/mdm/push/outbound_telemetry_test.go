package push

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func TestOutboundAPNsAttemptSignals(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	oldTP, oldMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	defer func() {
		otel.SetTracerProvider(oldTP)
		otel.SetMeterProvider(oldMP)
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	var logs bytes.Buffer
	ctx, parent := tp.Tracer("test").Start(obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logs, nil))), "parent")
	defer parent.End()
	client := NewClient("com.apple.mgmt.instance", &recordingCredentialLoader{credentials: []Credential{{Certificate: fixtureCertificate(t, 1)}}}, &recordingFactory{})
	enrolment := Enrolment{ID: uuid.New(), Enabled: true, Topic: "com.apple.mgmt.instance", PushMagic: "sensitive-marker", TokenHex: "ab"}
	for _, enabled := range []bool{true, false} {
		enrolment.Enabled = enabled
		outcome, err := sendAttempt(ctx, enrolment, func(callCtx context.Context) (Outcome, error) { return client.Send(callCtx, enrolment) })
		if enabled && (outcome != OutcomeDelivered || err != nil) {
			t.Fatal("delivery changed")
		}
		if !enabled && (outcome != OutcomeUnknown || err != ErrEnrolmentDisabled) { //nolint:errorlint // Preserve exact pre-instrumentation guard error identity.
			t.Fatal("guard business error changed")
		}
	}
	spans := exporter.GetSpans()
	if len(spans) != 2 {
		t.Fatalf("want two attempt spans, got %d", len(spans))
	}
	for i, span := range spans {
		if span.SpanKind != trace.SpanKindClient || span.Parent.SpanID() != parent.SpanContext().SpanID() || len(span.Events) != 1 {
			t.Fatal("missing attempt child/event")
		}
		attrs := attribute.NewSet(span.Attributes...)
		outcome, _ := attrs.Value("mdm.push.outcome")
		if outcome.AsString() != []string{"delivered", "unknown"}[i] {
			t.Fatal("wrong outcome")
		}
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.ScopeMetrics) != 1 || data.ScopeMetrics[0].Metrics[0].Name != "mdm.push.attempts" {
		t.Fatal("missing outcome counter")
	}
	sum := data.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64])
	var total int64
	for _, point := range sum.DataPoints {
		total += point.Value
		if point.Attributes.HasValue("mdm.enrolment.id") {
			t.Fatal("UUID metric label")
		}
	}
	if total != 2 {
		t.Fatalf("counter=%d", total)
	}
	if strings.Contains(fmt.Sprint(spans, data, logs.String()), "sensitive-marker") {
		t.Fatal("push secret exported")
	}
}
