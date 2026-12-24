package oidc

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

func TestOutboundProviderTelemetryPreservesValidationAndPrivacy(t *testing.T) {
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
	connection := testConnectionForAdapter(t)
	calls := 0
	client, err := NewProviderHTTPClient(roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("traceparent") != "" || r.Header.Get("tracestate") != "" || r.Header.Get("baggage") != "" {
			t.Error("third party propagation")
		}
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != "sensitive-marker" || r.Header.Get("Authorization") != "sensitive-marker" {
			t.Error("business request changed")
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("sensitive-marker")), Header: http.Header{"Private": {"sensitive-marker"}}}, nil
	}), connection)
	if err != nil {
		t.Fatal(err)
	}
	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	// Endpoint rejection must still occur outside the network wrapper.
	invalid, _ := http.NewRequestWithContext(ctx, "POST", connection.TokenEndpoint+"?secret=sensitive-marker", nil)
	invalidResponse, invalidErr := client.Do(invalid)
	if invalidResponse != nil && invalidResponse.Body != nil {
		if closeErr := invalidResponse.Body.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	if invalidErr == nil || calls != 0 || len(exporter.GetSpans()) != 0 {
		t.Fatal("endpoint validation bypassed")
	}
	req, _ := http.NewRequestWithContext(ctx, "POST", connection.TokenEndpoint, strings.NewReader("sensitive-marker"))
	for _, key := range []string{"Authorization", "traceparent", "tracestate", "baggage"} {
		req.Header.Set(key, "sensitive-marker")
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(raw) != "sensitive-marker" {
		t.Fatal("business response changed")
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindClient || spans[0].Parent.SpanID() != parent.SpanContext().SpanID() {
		t.Fatal("missing child client span")
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.ScopeMetrics) != 1 || data.ScopeMetrics[0].Metrics[0].Name != "http.client.request.duration" {
		t.Fatal("missing duration")
	}
	if strings.Contains(fmt.Sprint(spans, data), "sensitive-marker") {
		t.Fatal("private data exported")
	}
	discoveryCalls := 0
	discovery := NewDiscoveryAcquirer(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		discoveryCalls++
		if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" {
			t.Error("discovery propagated context")
		}
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://other.example/sensitive-marker"}}, Body: io.NopCloser(strings.NewReader("sensitive-marker"))}, nil
	})})
	_, err = discovery.Acquire(ctx, ClientBinding{Issuer: connection.Issuer, ClientID: connection.ClientID, RedirectURI: connection.RedirectURI}, ClientSecretBinding{Reference: connection.ClientSecretReference, VersionLocator: connection.ClientSecretVersionLocator}, false)
	if err != ErrConfiguration || discoveryCalls != 1 { //nolint:errorlint // Assert the exact existing closed discovery error, not wrapping acceptance.
		t.Fatal("discovery redirect/error policy changed")
	}
	spans = exporter.GetSpans()
	if len(spans) != 2 || spans[1].Parent.SpanID() != parent.SpanContext().SpanID() {
		t.Fatal("discovery missing client child span")
	}
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprint(spans, data), "sensitive-marker") {
		t.Fatal("private discovery data exported")
	}
}
