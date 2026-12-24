package obstest

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// Capture owns real SDK providers and synchronous in-memory process-edge
// exporters. Tests using globals must not run in parallel.
type Capture struct {
	Traces   *tracetest.InMemoryExporter
	Reader   *sdkmetric.ManualReader
	Logs     []sdklog.Record
	Meters   *sdkmetric.MeterProvider
	Provider *sdktrace.TracerProvider
}

type captureLogs struct{ capture *Capture }

func (e captureLogs) Export(_ context.Context, records []sdklog.Record) error {
	for _, record := range records {
		e.capture.Logs = append(e.capture.Logs, record.Clone())
	}
	return nil
}
func (captureLogs) Shutdown(context.Context) error   { return nil }
func (captureLogs) ForceFlush(context.Context) error { return nil }

func NewCapture(t testing.TB) *Capture {
	t.Helper()
	oldTrace, oldMeter, oldLog := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	c := &Capture{Traces: tracetest.NewInMemoryExporter(), Reader: sdkmetric.NewManualReader()}
	c.Provider = sdktrace.NewTracerProvider(sdktrace.WithSyncer(c.Traces))
	c.Meters = sdkmetric.NewMeterProvider(sdkmetric.WithReader(c.Reader))
	logs := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(captureLogs{c})))
	otel.SetTracerProvider(c.Provider)
	otel.SetMeterProvider(c.Meters)
	otel.SetLoggerProvider(logs)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = logs.Shutdown(ctx)
		_ = c.Meters.Shutdown(ctx)
		_ = c.Provider.Shutdown(ctx)
		otel.SetTracerProvider(oldTrace)
		otel.SetMeterProvider(oldMeter)
		otel.SetLoggerProvider(oldLog)
	})
	return c
}

func (c *Capture) Metrics(t testing.TB) metricdata.ResourceMetrics {
	t.Helper()
	var metrics metricdata.ResourceMetrics
	if err := c.Reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	return metrics
}

// Refusal asserts actual exported signal semantics, including span/log
// correlation and the counter's exact bounded dimensions.
func (c *Capture) Refusal(t testing.TB, surface, cause string, status int) tracetest.SpanStub {
	t.Helper()
	var found []tracetest.SpanStub
	for _, span := range c.Traces.GetSpans() {
		attrs := attribute.NewSet(span.Attributes...)
		if value, _ := attrs.Value("error.type"); value.AsString() == cause {
			found = append(found, span)
		}
	}
	if len(found) != 1 {
		t.Fatalf("refusal spans = %d, want one for %s", len(found), cause)
	}
	span := found[0]
	if span.SpanKind != trace.SpanKindInternal || span.Status.Code != codes.Error || span.Status.Description != "" {
		t.Fatal("refusal must be an internal Error child without free text")
	}
	attrs := attribute.NewSet(span.Attributes...)
	if value, _ := attrs.Value("http.response.status_code"); value.AsInt64() != int64(status) {
		t.Fatal("refusal span status missing")
	}
	var logCount, pointCount int
	for _, record := range c.Logs {
		if record.Body().AsString() != "brewmdm.refusal" {
			continue
		}
		logCount++
		fields := map[string]string{}
		record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.String(); return true })
		if fields["error.type"] != cause || fields["brewmdm.surface"] != surface || fields["brewmdm.step"] != "request" || fields["http.response.status_code"] != fmt.Sprint(status) || record.TraceID() != span.SpanContext.TraceID() || record.SpanID() != span.SpanContext.SpanID() {
			t.Fatal("refusal log fields/correlation missing")
		}
	}
	for _, scope := range c.Metrics(t).ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "brewmdm.refusals" {
				continue
			}
			sum, ok := metric.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatal("refusal counter type")
			}
			for _, point := range sum.DataPoints {
				pointCount++
				want := map[attribute.Key]string{"surface": surface, "step": "request", "cause": cause}
				if point.Value != 1 || point.Attributes.Len() != len(want) {
					t.Fatal("refusal counter value or dimensions")
				}
				for key, expected := range want {
					if value, _ := point.Attributes.Value(key); value.AsString() != expected {
						t.Fatalf("refusal counter %s missing", key)
					}
				}
			}
		}
	}
	if logCount != 1 || pointCount != 1 {
		t.Fatalf("refusal logs/points = %d/%d", logCount, pointCount)
	}
	return span
}

// ExportedFields walks SDK values instead of marshaling opaque records.
func (c *Capture) ExportedFields(t testing.TB) []byte {
	t.Helper()
	var out bytes.Buffer
	attrs := func(values []attribute.KeyValue) {
		for _, kv := range values {
			fmt.Fprint(&out, kv.Key, "=", kv.Value.String(), "\n")
		}
	}
	for _, span := range c.Traces.GetSpans() {
		fmt.Fprintln(&out, span.Name, span.Status.Description, span.InstrumentationScope.Name, span.InstrumentationScope.Version)
		attrs(span.Attributes)
		if span.Resource != nil {
			attrs(span.Resource.Attributes())
		}
		for _, event := range span.Events {
			fmt.Fprintln(&out, event.Name)
			attrs(event.Attributes)
		}
		for _, link := range span.Links {
			attrs(link.Attributes)
		}
	}
	for _, record := range c.Logs {
		fmt.Fprintln(&out, record.Body().String(), record.InstrumentationScope().Name, record.InstrumentationScope().Version)
		record.WalkAttributes(func(kv attribute.KeyValue) bool { attrs([]attribute.KeyValue{kv}); return true })
		if record.Resource() != nil {
			attrs(record.Resource().Attributes())
		}
	}
	metrics := c.Metrics(t)
	if metrics.Resource != nil {
		attrs(metrics.Resource.Attributes())
	}
	for _, scope := range metrics.ScopeMetrics {
		for _, metric := range scope.Metrics {
			fmt.Fprintln(&out, scope.Scope.Name, scope.Scope.Version, metric.Name, metric.Description, metric.Unit)
			switch data := metric.Data.(type) {
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					attrs(point.Attributes.ToSlice())
					for _, exemplar := range point.Exemplars {
						attrs(exemplar.FilteredAttributes)
					}
				}
			case metricdata.Histogram[float64]:
				for _, point := range data.DataPoints {
					attrs(point.Attributes.ToSlice())
					for _, exemplar := range point.Exemplars {
						attrs(exemplar.FilteredAttributes)
					}
				}
			}
		}
	}
	return out.Bytes()
}
