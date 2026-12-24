package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type signingTelemetryEdge func(*http.Request) (*http.Response, error)

func (f signingTelemetryEdge) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type signingTelemetryBearer struct{}

func (signingTelemetryBearer) Bearer(context.Context) (string, error) {
	return "bmv1.11111111-1111-4111-8111-111111111111.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", nil
}

func TestOutboundSigningConsumerPropagation(t *testing.T) {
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
	ctx, parent := tp.Tracer("test").Start(t.Context(), "parent")
	defer parent.End()
	calls := 0
	httpClient := mdmSigningHTTPClient(signingTelemetryEdge(func(r *http.Request) (*http.Response, error) {
		calls++
		if r.Header.Get("traceparent") == "" || r.Header.Get("baggage") != "" || r.Header.Get("tracestate") != "" {
			t.Error("first party trace propagation incorrect")
		}
		raw, _ := io.ReadAll(r.Body)
		if string(raw) != "sensitive-marker" || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer bmv1.") {
			t.Error("CSR/auth changed")
		}
		return &http.Response{StatusCode: 307, Header: http.Header{"Location": {"https://third-party.example/sign"}}, Body: io.NopCloser(strings.NewReader("sensitive-marker"))}, nil
	}))
	client, err := onboarding.NewSigningClient("https://signing.brewmdm.app/sign", httpClient, signingTelemetryBearer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Sign(ctx, []byte("sensitive-marker")); err != onboarding.ErrInvalidSignedRequest || calls != 1 { //nolint:errorlint // Assert the exact closed business error, not wrapping acceptance.
		t.Fatal("redirect/error policy changed")
	}
	const privateHost = "private-signer.example.test"
	customClient, err := onboarding.NewSigningClient("https://"+privateHost+"/sign", mdmSigningHTTPClient(signingTelemetryEdge(func(r *http.Request) (*http.Response, error) {
		_ = r.Body.Close()
		if r.Header.Get("traceparent") != "" || r.Header.Get("baggage") != "" || r.Header.Get("tracestate") != "" {
			t.Error("private signer received trace context")
		}
		return nil, io.ErrUnexpectedEOF
	})), signingTelemetryBearer{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := customClient.Sign(ctx, []byte("sensitive-marker")); err != onboarding.ErrSigningUnavailable { //nolint:errorlint // Assert the exact closed business error, not wrapping acceptance.
		t.Fatal("unexpected private signer error")
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 || spans[0].SpanKind != trace.SpanKindClient || spans[0].Parent.SpanID() != parent.SpanContext().SpanID() {
		t.Fatal("missing signing child span")
	}
	var data metricdata.ResourceMetrics
	if err := reader.Collect(ctx, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.ScopeMetrics) != 1 {
		t.Fatal("missing duration")
	}
	for _, secret := range []string{"sensitive-marker", "bmv1.", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", privateHost} {
		if strings.Contains(fmt.Sprint(spans, data), secret) {
			t.Fatal("signing secret exported")
		}
	}
}
