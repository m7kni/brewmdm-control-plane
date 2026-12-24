package email

import (
	"context"
	"errors"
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

type emailTelemetryEdge func(*http.Request) (*http.Response, error)

func (f emailTelemetryEdge) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestOutboundCloudflareDefaultConsumer(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	oldTP, oldMP, oldClient := otel.GetTracerProvider(), otel.GetMeterProvider(), http.DefaultClient
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	defer func() {
		http.DefaultClient = oldClient
		otel.SetTracerProvider(oldTP)
		otel.SetMeterProvider(oldMP)
		_ = tp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
	}()
	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	calls := 0
	http.DefaultClient = &http.Client{Transport: emailTelemetryEdge(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.URL.Host != "api.cloudflare.com" || r.Method != "POST" {
			t.Error("email destination changed")
		}
		if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" {
			t.Error("third-party propagation")
		}
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), "sensitive-marker") || r.Header.Get("Authorization") != "Bearer sensitive-marker" {
			t.Error("email body/token changed")
		}
		status := 200
		body := `{"success":true,"errors":[],"messages":[],"result":{"delivered":["recipient@example.test"],"queued":[],"permanent_bounces":[]}}`
		if calls == 2 {
			status = 400
			body = `{"success":false,"errors":[{"code":1000,"message":"sensitive-marker"}]}`
		}
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	cfg := apiTestConfig()
	cfg.cloudflareAPIToken = newSecret("sensitive-marker")
	sender, err := NewSender(cfg)
	if err != nil {
		t.Fatal(err)
	}
	msg := validMessage()
	msg.Subject = "sensitive-marker"
	if receipt, err := sender.Send(ctx, msg); err != nil || len(receipt.Delivered) != 1 {
		t.Fatal("email receipt changed")
	}
	if _, err := sender.Send(ctx, msg); !errors.Is(err, ErrUnavailable) {
		t.Fatal("nonretryable business error changed")
	}
	spans := exporter.GetSpans()
	if calls != 2 || len(spans) != 2 {
		t.Fatal("missing SDK client spans or unexpected retry")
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
	if count != 2 || strings.Contains(fmt.Sprint(spans, data), "sensitive-marker") || strings.Contains(fmt.Sprint(spans, data), "recipient@example.test") {
		t.Fatal("missing durations or private telemetry")
	}
}
