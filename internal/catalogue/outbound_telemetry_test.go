package catalogue

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type enrichmentTelemetryEdge func(*http.Request) (*http.Response, error)

func (f enrichmentTelemetryEdge) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOutboundHomebrewDefaultConsumer(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	oldTP, oldMP, oldTransport := otel.GetTracerProvider(), otel.GetMeterProvider(), http.DefaultTransport
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	defer func() {
		http.DefaultTransport = oldTransport
		otel.SetTracerProvider(oldTP)
		otel.SetMeterProvider(oldMP)
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	calls := 0
	http.DefaultTransport = enrichmentTelemetryEdge(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "formulae.brew.sh" || r.URL.Path != "/api/formula/gh.json" {
			t.Error("default destination changed")
		}
		if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" {
			t.Error("third-party propagation")
		}
		status := 200
		if calls == 2 {
			status = 503
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{"name":"gh","desc":"sensitive-marker","versions":{"stable":"2.0"}}`)), Header: http.Header{"Private": {"sensitive-marker"}}}, nil
	})
	for _, success := range []bool{true, false} {
		cache := newDefaultHomebrewEnrichmentCache()
		got := cache.enrich(ctx, []Entry{{Kind: "formula", Identity: "homebrew/core/gh", DisplayName: "original"}})
		if success && textValue(got[0].Description) != "sensitive-marker" {
			t.Fatal("enrichment changed")
		}
		if !success && (got[0].Description != nil || got[0].DisplayName != "original") {
			t.Fatal("failure fallback changed")
		}
	}
	spans := exporter.GetSpans()
	if calls != 2 || len(spans) != 2 {
		t.Fatal("missing per-request enrichment spans")
	}
	for _, span := range spans {
		if span.SpanKind != trace.SpanKindClient || span.Parent.SpanID() != parent.SpanContext().SpanID() {
			t.Fatal("not a child client span")
		}
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	var count uint64
	for _, scope := range data.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name == "http.client.request.duration" {
				for _, point := range metric.Data.(metricdata.Histogram[float64]).DataPoints {
					count += point.Count
				}
			}
		}
	}
	if count != 2 || strings.Contains(fmt.Sprint(spans, data), "sensitive-marker") {
		t.Fatal("missing duration or private telemetry")
	}
}
