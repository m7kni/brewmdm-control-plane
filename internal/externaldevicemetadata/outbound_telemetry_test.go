package externaldevicemetadata

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type graphTelemetryEdge func(*http.Request) (*http.Response, error)

func (f graphTelemetryEdge) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOutboundIntuneDefaultConsumer(t *testing.T) {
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
	http.DefaultTransport = graphTelemetryEdge(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" {
			t.Error("third-party propagation")
		}
		body := `{"value":[]}`
		status := 200
		switch r.URL.Host {
		case "login.microsoftonline.com":
			raw, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(raw), "sensitive-marker") {
				t.Error("client secret changed")
			}
			body = `{"access_token":"sensitive-marker","token_type":"Bearer"}`
			if calls == 3 {
				status = 401
			}
		case "graph.microsoft.com":
			if r.Header.Get("Authorization") != "Bearer sensitive-marker" || r.URL.RawQuery == "" {
				t.Error("token/query changed")
			}
		default:
			t.Error("destination validation bypassed")
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	cfg := IntuneGraphConfig{ProviderConfigurationID: uuid.New(), TenantID: uuid.New(), ClientID: uuid.New(), SecretReference: "fixture-reference", SecretVersion: 1} // #nosec G101 -- opaque synthetic custody locator, not credential material.
	resolver := &testSecretResolver{value: "sensitive-marker"}
	invalid := cfg
	invalid.GraphEndpoint = "https://other.example/v1.0"
	if _, err := NewMicrosoftIntuneGraphProvider(invalid, resolver); err == nil || calls != 0 {
		t.Fatal("endpoint validation changed")
	}
	provider, err := NewMicrosoftIntuneGraphProvider(cfg, resolver)
	if err != nil {
		t.Fatal(err)
	}
	if records, err := provider.Inventory(ctx, uuid.New(), uuid.New(), time.Now()); err != nil || len(records) != 0 {
		t.Fatal("inventory result changed")
	}
	if _, err := provider.Inventory(ctx, uuid.New(), uuid.New(), time.Now()); !errors.Is(err, ErrUnavailable) {
		t.Fatal("token failure result changed")
	}
	spans := exporter.GetSpans()
	if calls != 3 || len(spans) != 3 {
		t.Fatal("missing token/Graph client spans")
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
	if count != 3 || strings.Contains(fmt.Sprint(spans, data), "sensitive-marker") || strings.Contains(fmt.Sprint(spans, data), "$select") {
		t.Fatal("missing durations or private telemetry")
	}
}
