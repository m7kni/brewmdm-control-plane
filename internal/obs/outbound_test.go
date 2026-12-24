package obs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/baggage"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

type outboundRoundTripFunc func(*http.Request) (*http.Response, error)

func (f outboundRoundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func checkOutboundShutdown(t *testing.T, shutdown func(context.Context) error) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			t.Error(err)
		}
	})
}

func TestOutboundPrivacyAndCompletion(t *testing.T) {
	for _, host := range []string{"signing.brewmdm.app", "apple.example", "signing.brewmdm.app.evil.example"} {
		t.Run(host, func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			checkOutboundShutdown(t, tp.Shutdown)
			reader := sdkmetric.NewManualReader()
			mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
			checkOutboundShutdown(t, mp.Shutdown)
			ctx, parent := tp.Tracer("test").Start(context.Background(), "parent")
			defer parent.End()
			member, _ := baggage.NewMember("private", "sensitive-marker")
			bag, _ := baggage.New(member)
			ctx = baggage.ContextWithBaggage(ctx, bag)
			transport, err := NewOutboundTransport(outboundRoundTripFunc(func(r *http.Request) (*http.Response, error) {
				if (r.Header.Get("traceparent") != "") != (host == "signing.brewmdm.app") {
					t.Error("incorrect propagation")
				}
				if r.Header.Get("baggage") != "" || r.Header.Get("tracestate") != "" {
					t.Error("private propagation")
				}
				if r.Header.Get("Authorization") != "sensitive-marker" {
					t.Error("authorization changed")
				}
				body, _ := io.ReadAll(r.Body)
				if string(body) != "sensitive-marker" {
					t.Error("body changed")
				}
				return &http.Response{StatusCode: 201, Header: http.Header{"Private": {"sensitive-marker"}}, Body: io.NopCloser(strings.NewReader("sensitive-marker"))}, nil
			}), tp, mp)
			if err != nil {
				t.Fatal(err)
			}
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://user:sensitive-marker@"+host+"/sensitive-marker?token=sensitive-marker", strings.NewReader("sensitive-marker"))
			req.Header.Set("Authorization", "sensitive-marker")
			for _, key := range []string{"traceparent", "tracestate", "baggage"} {
				req.Header.Set(key, "sensitive-marker")
			}
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if len(exporter.GetSpans()) != 0 {
				t.Fatal("ended before body completion")
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "sensitive-marker" {
				t.Fatal("response changed")
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			spans := exporter.GetSpans()
			if len(spans) != 1 {
				t.Fatalf("want one exported client span, got %d", len(spans))
			}
			span := spans[0]
			if span.SpanKind != trace.SpanKindClient || span.Parent.SpanID() != parent.SpanContext().SpanID() {
				t.Error("not a child client span")
			}
			attrs := attribute.NewSet(span.Attributes...)
			for key, want := range map[attribute.Key]string{"server.address": host, "http.request.method": "POST"} {
				got, _ := attrs.Value(key)
				if got.AsString() != want {
					t.Errorf("%s=%v", key, got)
				}
			}
			if strings.Contains(fmt.Sprint(span), "sensitive-marker") {
				t.Fatal("span leaked sensitive data")
			}
			var data metricdata.ResourceMetrics
			if err := reader.Collect(ctx, &data); err != nil {
				t.Fatal(err)
			}
			if len(data.ScopeMetrics) == 0 || strings.Contains(fmt.Sprint(data), "sensitive-marker") {
				t.Fatal("missing or sensitive metrics")
			}
			histogram := data.ScopeMetrics[0].Metrics[0].Data.(metricdata.Histogram[float64])
			if len(histogram.DataPoints) != 1 || histogram.DataPoints[0].Count != 1 {
				t.Fatal("missing duration observation")
			}
			if req.Header.Get("baggage") != "sensitive-marker" {
				t.Fatal("mutated caller request")
			}
		})
	}
}

func TestOutboundDurationUsesSecondScaleBuckets(t *testing.T) {
	tp := sdktrace.NewTracerProvider()
	checkOutboundShutdown(t, tp.Shutdown)
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	checkOutboundShutdown(t, mp.Shutdown)

	var delay time.Duration
	transport, err := NewOutboundTransport(outboundRoundTripFunc(func(*http.Request) (*http.Response, error) {
		time.Sleep(delay)
		return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
	}), tp, mp)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: transport}
	var buckets [][]uint64
	for _, d := range []time.Duration{60 * time.Millisecond, 600 * time.Millisecond} {
		delay = d
		resp, err := client.Get("https://example.invalid/")
		if err != nil {
			t.Fatal(err)
		}
		if err := resp.Body.Close(); err != nil {
			t.Fatal(err)
		}
		var data metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &data); err != nil {
			t.Fatal(err)
		}
		if len(data.ScopeMetrics) != 1 || len(data.ScopeMetrics[0].Metrics) != 1 {
			t.Fatalf("unexpected metrics: %+v", data.ScopeMetrics)
		}
		m := data.ScopeMetrics[0].Metrics[0]
		if m.Name != "http.client.request.duration" || m.Unit != "s" {
			t.Fatalf("unexpected instrument: %s (%s)", m.Name, m.Unit)
		}
		histogram, ok := m.Data.(metricdata.Histogram[float64])
		if !ok || len(histogram.DataPoints) != 1 {
			t.Fatalf("unexpected histogram: %+v", m.Data)
		}
		point := histogram.DataPoints[0]
		want := []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10, 30, 60}
		if !slices.Equal(point.Bounds, want) {
			t.Errorf("bounds = %v, want %v", point.Bounds, want)
		}
		buckets = append(buckets, append([]uint64(nil), point.BucketCounts...))
	}
	first, second := -1, -1
	for i, count := range buckets[0] {
		if count != 0 {
			first = i
		}
	}
	for i, count := range buckets[1] {
		if count > buckets[0][i] {
			second = i
		}
	}
	if first < 0 || second < 0 || first == second {
		t.Errorf("short and long observations not in distinct buckets: %v then %v", buckets[0], buckets[1])
	}
}

func TestOutboundCloseAndCancellation(t *testing.T) {
	for _, cancelFirst := range []bool{false, true} {
		t.Run(fmt.Sprint(cancelFirst), func(t *testing.T) {
			exporter := tracetest.NewInMemoryExporter()
			tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
			checkOutboundShutdown(t, tp.Shutdown)
			mp := sdkmetric.NewMeterProvider()
			checkOutboundShutdown(t, mp.Shutdown)
			transport, err := NewOutboundTransport(outboundRoundTripFunc(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("unread"))}, nil
			}), tp, mp)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://apple.example", nil)
			resp, err := transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			if cancelFirst {
				cancel()
				deadline := time.NewTimer(time.Second)
				defer deadline.Stop()
				tick := time.NewTicker(time.Millisecond)
				defer tick.Stop()
				for len(exporter.GetSpans()) == 0 {
					select {
					case <-deadline.C:
						t.Fatal("cancellation did not end span")
					case <-tick.C:
					}
				}
			} else {
				if err := resp.Body.Close(); err != nil {
					t.Fatal(err)
				}
			}
			spans := exporter.GetSpans()
			if len(spans) != 1 {
				t.Fatal("missing completed span")
			}
			attrs := attribute.NewSet(spans[0].Attributes...)
			cause, _ := attrs.Value("error.type")
			if cancelFirst && cause.AsString() != "cancelled" {
				t.Fatal("missing cancellation cause")
			}
			if err := resp.Body.Close(); err != nil {
				t.Fatal(err)
			}
			if len(exporter.GetSpans()) != 1 {
				t.Fatal("duplicate span")
			}
		})
	}
}

type outboundIdleTransport struct{ closes int }

func (t *outboundIdleTransport) RoundTrip(*http.Request) (*http.Response, error) {
	panic("idle close must not send a request")
}
func (t *outboundIdleTransport) CloseIdleConnections() { t.closes++ }

func TestOutboundIdleCloseForwarding(t *testing.T) {
	tp := sdktrace.NewTracerProvider()
	mp := sdkmetric.NewMeterProvider()
	checkOutboundShutdown(t, tp.Shutdown)
	checkOutboundShutdown(t, mp.Shutdown)
	for _, explicit := range []bool{true, false} {
		base := &outboundIdleTransport{}
		wrapped := OutboundTransport(base)
		if explicit {
			var err error
			wrapped, err = NewOutboundTransport(base, tp, mp)
			if err != nil {
				t.Fatal(err)
			}
		}
		client := &http.Client{Transport: wrapped}
		client.CloseIdleConnections()
		if base.closes != 1 {
			t.Fatalf("explicit=%v: idle close did not reach base", explicit)
		}
	}
}

func TestOutboundErrorIsClosed(t *testing.T) {
	exporter := tracetest.NewInMemoryExporter()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(exporter))
	checkOutboundShutdown(t, tp.Shutdown)
	mp := sdkmetric.NewMeterProvider()
	checkOutboundShutdown(t, mp.Shutdown)
	sentinel := errors.New("sensitive-marker")
	transport, err := NewOutboundTransport(outboundRoundTripFunc(func(*http.Request) (*http.Response, error) { return nil, sentinel }), tp, mp)
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "https://apple.example", nil)
	response, err := transport.RoundTrip(req)
	if response != nil && response.Body != nil {
		if closeErr := response.Body.Close(); closeErr != nil {
			t.Error(closeErr)
		}
	}
	if err != sentinel { //nolint:errorlint // The transport contract preserves exact error identity, not merely wrapping.

		t.Fatal("error identity changed")
	}
	spans := exporter.GetSpans()
	if len(spans) != 1 {
		t.Fatal("missing error span")
	}
	attrs := attribute.NewSet(spans[0].Attributes...)
	if attrs.HasValue("http.response.status_code") {
		t.Fatal("invented status for missing response")
	}
	cause, _ := attrs.Value("error.type")
	if cause.AsString() != "transport" || strings.Contains(fmt.Sprint(spans), "sensitive-marker") {
		t.Fatal("unclosed error")
	}
}
