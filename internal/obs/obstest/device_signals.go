package obstest

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// DeviceSignals captures actual SDK exports at the process edge. Tests using
// global providers must not run in parallel.
type DeviceSignals struct {
	Traces  *tracetest.InMemoryExporter
	Reader  *sdkmetric.ManualReader
	Records []sdklog.Record
}

func (e *DeviceSignals) Export(_ context.Context, records []sdklog.Record) error {
	for _, r := range records {
		e.Records = append(e.Records, r.Clone())
	}
	return nil
}
func (*DeviceSignals) Shutdown(context.Context) error   { return nil }
func (*DeviceSignals) ForceFlush(context.Context) error { return nil }

func CaptureDeviceSignals(ctx context.Context, t testing.TB) (context.Context, *DeviceSignals) {
	t.Helper()
	oldT, oldM, oldL := otel.GetTracerProvider(), otel.GetMeterProvider(), otel.GetLoggerProvider()
	e := &DeviceSignals{Traces: tracetest.NewInMemoryExporter(), Reader: sdkmetric.NewManualReader()}
	tp := sdktrace.NewTracerProvider(sdktrace.WithSyncer(e.Traces))
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(e.Reader))
	lp := sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(e)))
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	otel.SetLoggerProvider(lp)
	t.Cleanup(func() {
		_ = lp.Shutdown(context.Background())
		_ = mp.Shutdown(context.Background())
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(oldT)
		otel.SetMeterProvider(oldM)
		otel.SetLoggerProvider(oldL)
	})
	return obs.WithLogger(ctx, obs.NewLogger(slog.LevelDebug)), e
}

func (e *DeviceSignals) Metrics(t testing.TB) metricdata.ResourceMetrics {
	t.Helper()
	var metrics metricdata.ResourceMetrics
	if err := e.Reader.Collect(context.Background(), &metrics); err != nil {
		t.Fatal(err)
	}
	return metrics
}

// RequireCauses checks independent exports, correlation and the complete metric
// label set, rather than inferring three-signal success from a log alone.
func (e *DeviceSignals) RequireCauses(t testing.TB, surface string, causes ...string) {
	t.Helper()
	spans, logs, counts := map[string]int{}, map[string]int{}, map[string]int64{}
	spanIDs := map[string]bool{}
	for _, span := range e.Traces.GetSpans() {
		attrs := attribute.NewSet(span.Attributes...)
		s, _ := attrs.Value("brewmdm.surface")
		cause, _ := attrs.Value("error.type")
		if s.AsString() != surface || cause.AsString() == "" {
			continue
		}
		if span.Status.Code != codes.Error || span.Status.Description != "" {
			t.Fatal("refusal span missing closed error status")
		}
		spans[cause.AsString()]++
		spanIDs[span.SpanContext.SpanID().String()] = true
	}
	for _, r := range e.Records {
		fields := map[string]string{}
		r.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.AsString(); return true })
		if fields["brewmdm.surface"] != surface || fields["event.kind"] != "refusal" {
			continue
		}
		severity := otellog.SeverityWarn
		if strings.HasSuffix(fields["error.type"], "-signature-missing") {
			severity = otellog.SeverityInfo
		}
		if r.Severity() != severity || r.Body().AsString() != "brewmdm.refusal" || !r.TraceID().IsValid() || !spanIDs[r.SpanID().String()] {
			t.Fatalf("refusal log for %s has severity %v or lacks step correlation", fields["error.type"], r.Severity())
		}
		logs[fields["error.type"]]++
	}
	for _, scope := range e.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm.refusals" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic {
				t.Fatal("refusals must be a monotonic counter")
			}
			for _, point := range sum.DataPoints {
				s, _ := point.Attributes.Value("surface")
				if s.AsString() != surface {
					continue
				}
				if point.Attributes.Len() != 3 {
					t.Fatal("unexpected metric dimensions")
				}
				c, _ := point.Attributes.Value("cause")
				step, _ := point.Attributes.Value("step")
				wantStep := "connect"
				if surface == "mdm-checkin" {
					wantStep = "checkin"
				}
				if c.AsString() == "connect-obsolete-result" {
					wantStep = "obsolete-result"
				}
				if step.AsString() != wantStep {
					t.Fatal("unexpected refusal metric step")
				}
				counts[c.AsString()] += point.Value
			}
		}
	}
	want := map[string]int{}
	for _, c := range causes {
		want[c]++
	}
	if len(spans) != len(want) || len(logs) != len(want) || len(counts) != len(want) {
		t.Fatalf("cause sets spans=%v logs=%v counts=%v want=%v", spans, logs, counts, want)
	}
	for c, n := range want {
		if spans[c] != n || logs[c] != n || counts[c] != int64(n) {
			t.Fatalf("cause %s signals=%d/%d/%d want=%d", c, spans[c], logs[c], counts[c], n)
		}
	}
}

// RequireRefusals checks that exactly the named step/cause refusals were
// emitted on the surface, each once on the span, the warn log and the counter,
// with the counter carrying exactly the closed surface, step and cause labels.
// Each entry is "step/cause".
func (e *DeviceSignals) RequireRefusals(t testing.TB, surface string, refusals ...string) {
	t.Helper()
	spans, logs, counts := map[string]int{}, map[string]int{}, map[string]int64{}
	// The step/cause each span carries, keyed by trace and span id together, so a
	// log is checked against the one span it names and no other.
	spanRefusals := map[string]string{}
	for _, span := range e.Traces.GetSpans() {
		attrs := attribute.NewSet(span.Attributes...)
		s, _ := attrs.Value("brewmdm.surface")
		cause, _ := attrs.Value("error.type")
		step, _ := attrs.Value("brewmdm.step")
		if s.AsString() != surface || cause.AsString() == "" {
			continue
		}
		if span.Status.Code != codes.Error || span.Status.Description != "" {
			t.Fatal("refusal span missing closed error status")
		}
		spans[step.AsString()+"/"+cause.AsString()]++
		spanRefusals[span.SpanContext.TraceID().String()+"/"+span.SpanContext.SpanID().String()] = step.AsString() + "/" + cause.AsString()
	}
	for _, r := range e.Records {
		fields := map[string]string{}
		r.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.AsString(); return true })
		if fields["brewmdm.surface"] != surface || fields["event.kind"] != "refusal" {
			continue
		}
		if r.Severity() != otellog.SeverityWarn || r.Body().AsString() != "brewmdm.refusal" || !r.TraceID().IsValid() || !r.SpanID().IsValid() {
			t.Fatal("refusal log lacks warn/step correlation")
		}
		key := fields["brewmdm.step"] + "/" + fields["error.type"]
		if spanRefusals[r.TraceID().String()+"/"+r.SpanID().String()] != key {
			t.Fatalf("refusal log %s is not correlated to a span carrying the same step and cause by trace and span id", key)
		}
		logs[key]++
	}
	for _, scope := range e.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm.refusals" {
				continue
			}
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || !sum.IsMonotonic {
				t.Fatal("refusals must be a monotonic counter")
			}
			for _, point := range sum.DataPoints {
				s, _ := point.Attributes.Value("surface")
				if s.AsString() != surface {
					continue
				}
				if point.Attributes.Len() != 3 {
					t.Fatal("unexpected metric dimensions")
				}
				c, _ := point.Attributes.Value("cause")
				step, _ := point.Attributes.Value("step")
				counts[step.AsString()+"/"+c.AsString()] += point.Value
			}
		}
	}
	want := map[string]int{}
	for _, r := range refusals {
		want[r]++
	}
	if len(spans) != len(want) || len(logs) != len(want) || len(counts) != len(want) {
		t.Fatalf("refusal sets spans=%v logs=%v counts=%v want=%v", spans, logs, counts, want)
	}
	for r, n := range want {
		if spans[r] != n || logs[r] != n || counts[r] != int64(n) {
			t.Fatalf("refusal %s signals=%d/%d/%d want=%d", r, spans[r], logs[r], counts[r], n)
		}
	}
}

func (e *DeviceSignals) RequireSpanField(t testing.TB, key, want string) {
	t.Helper()
	for _, span := range e.Traces.GetSpans() {
		for _, attr := range span.Attributes {
			if string(attr.Key) == key && attr.Value.AsString() == want {
				return
			}
		}
	}
	t.Fatalf("missing closed span field %s=%s", key, want)
}

func (e *DeviceSignals) AssertPrivate(t testing.TB, seeds ...[]byte) {
	t.Helper()
	var exported bytes.Buffer
	for _, s := range e.Traces.GetSpans() {
		fmt.Fprintln(&exported, s.Name, s.Status.Description)
		for _, a := range s.Attributes {
			fmt.Fprintln(&exported, a.Key, a.Value.AsInterface())
		}
		for _, event := range s.Events {
			fmt.Fprintln(&exported, event.Name)
			for _, a := range event.Attributes {
				fmt.Fprintln(&exported, a.Key, a.Value.AsInterface())
			}
		}
	}
	for _, r := range e.Records {
		fmt.Fprintln(&exported, r.Body().AsString())
		r.WalkAttributes(func(kv attribute.KeyValue) bool { fmt.Fprintln(&exported, kv.Key, kv.Value.AsInterface()); return true })
	}
	for _, scope := range e.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			fmt.Fprintln(&exported, m.Name)
			if sum, ok := m.Data.(metricdata.Sum[int64]); ok {
				for _, p := range sum.DataPoints {
					for _, a := range p.Attributes.ToSlice() {
						fmt.Fprintln(&exported, a.Key, a.Value.AsInterface())
					}
				}
			}
		}
	}
	AssertNoLeaks(t, exported.Bytes(), seeds...)
}
