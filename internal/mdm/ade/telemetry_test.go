package ade

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/codes"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// An adversarial ADEError can be constructed outside the client. It must not
// smuggle provider text into any signal or turn ADE codes into OAuth codes.
func TestADEFailureAdapterNormalizesUntrustedFields(t *testing.T) {
	oldTrace, oldMeter := otel.GetTracerProvider(), otel.GetMeterProvider()
	spans := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(spans))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
	})
	var logged bytes.Buffer
	ctx := obs.WithLogger(t.Context(), slog.New(slog.NewJSONHandler(&logged, nil)))
	seed := []byte("private-provider-operation-code-123")
	if !RecordFailure(ctx, &ADEError{Operation: ADEOperation(seed), Code: ADEErrorCode(seed), HTTPStatus: 999}) {
		t.Fatal("closed adapter did not record")
	}
	if RecordFailure(ctx, errors.New(string(seed))) {
		t.Fatal("non-ADE error entered provider recorder")
	}
	if obs.RecordADEFailure(ctx, obs.StepADEAccount, obs.Cause(seed), 200) || obs.RecordRefusal(ctx, obs.Refusal{Surface: obs.SurfaceADE, Step: obs.StepADEAccount, Cause: obs.CauseADEUpstreamRejected, Code: "invalid_grant"}) {
		t.Fatal("untrusted ADE vocabulary or OAuth escape admitted")
	}
	got := spans.GetSpans()
	if len(got) != 1 || got[0].Name != "brewmdm.step.ade.credential-load" || got[0].Status.Code != codes.Error {
		t.Fatal("untrusted operation not normalized to closed failure step")
	}
	var exported bytes.Buffer
	exported.Write(logged.Bytes())
	foundCause := false
	for _, a := range got[0].Attributes {
		exported.WriteString(a.Value.AsString())
		if a.Key == "error.type" && a.Value.AsString() == "upstream-rejected" {
			foundCause = true
		}
		if a.Key == "http.response.status_code" || a.Key == "brewmdm.oauth.error_code" {
			t.Fatal("unbounded status or OAuth field leaked")
		}
	}
	if !foundCause {
		t.Fatal("untrusted provider code was not closed")
	}
	var metrics metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &metrics); err != nil {
		t.Fatal(err)
	}
	count := int64(0)
	for _, scope := range metrics.ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm.ade.failures" {
				continue
			}
			for _, p := range m.Data.(metricdata.Sum[int64]).DataPoints {
				count += p.Value
				for _, a := range p.Attributes.ToSlice() {
					exported.WriteString(a.Value.AsString())
				}
			}
		}
	}
	if count != 1 {
		t.Fatal("adapter did not record exactly one bounded ADE counter")
	}
	obstest.AssertNoLeaks(t, exported.Bytes(), seed)
}
