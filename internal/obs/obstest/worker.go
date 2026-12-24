package obstest

import (
	"testing"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace"
)

// RequireWorkerTick asserts that failed ticks of one worker domain reached all
// three signals at the exporter: a root Error span without free text, a
// correlated warn log and a counter and histogram whose only dimensions are
// the closed domain, outcome and cause. maintenance is the expected
// maintenance.domain field, or empty for none. It returns the tick count.
func RequireWorkerTick(t testing.TB, c *Capture, domain, outcome, cause, maintenance string) int {
	t.Helper()
	spans := map[trace.SpanID]bool{}
	for _, span := range c.Traces.GetSpans() {
		if span.Name != "brewmdm.worker."+domain {
			continue
		}
		attrs := attribute.NewSet(span.Attributes...)
		if value, _ := attrs.Value("error.type"); value.AsString() != cause {
			continue
		}
		if span.Parent.IsValid() || span.SpanKind != trace.SpanKindInternal || span.Status.Code != codes.Error || span.Status.Description != "" {
			t.Fatal("failed tick must be a root internal Error span without free text")
		}
		want := map[attribute.Key]string{"worker.domain": domain, "worker.outcome": outcome, "error.type": cause}
		if maintenance != "" {
			want["maintenance.domain"] = maintenance
		}
		if attrs.Len() != len(want) {
			t.Fatalf("failed tick span has %d attributes, want %d", attrs.Len(), len(want))
		}
		for key, expected := range want {
			if value, _ := attrs.Value(key); value.AsString() != expected {
				t.Fatalf("failed tick span %s missing", key)
			}
		}
		spans[span.SpanContext.SpanID()] = true
	}
	if len(spans) == 0 {
		t.Fatalf("no failed %s tick span with cause %s", domain, cause)
	}
	logs := 0
	for _, record := range c.Logs {
		if record.Body().AsString() != "brewmdm.worker.tick" || !spans[record.SpanID()] {
			continue
		}
		fields := map[string]string{}
		record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.String(); return true })
		want := map[string]string{"event.kind": "worker.tick", "worker.domain": domain, "worker.outcome": outcome, "error.type": cause}
		if maintenance != "" {
			want["maintenance.domain"] = maintenance
		}
		if record.SeverityText() != "WARN" || len(fields) != len(want) {
			t.Fatalf("failed tick log severity %s with %d fields", record.SeverityText(), len(fields))
		}
		for key, expected := range want {
			if fields[key] != expected {
				t.Fatalf("failed tick log %s missing", key)
			}
		}
		logs++
	}
	if logs != len(spans) {
		t.Fatalf("failed tick logs = %d, spans = %d", logs, len(spans))
	}
	var count int64
	var samples uint64
	for _, scope := range c.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				if m.Name != "brewmdm.worker.ticks" {
					continue
				}
				for _, point := range data.DataPoints {
					requireTickDimensions(t, point.Attributes)
					if matchesTick(point.Attributes, domain, outcome, cause) {
						count += point.Value
					}
				}
			case metricdata.Histogram[float64]:
				if m.Name != "brewmdm.worker.tick.duration" {
					continue
				}
				if m.Unit != "s" {
					t.Fatal("tick duration unit must be seconds")
				}
				for _, point := range data.DataPoints {
					requireTickDimensions(t, point.Attributes)
					if matchesTick(point.Attributes, domain, outcome, "") {
						samples += point.Count
					}
				}
			}
		}
	}
	if count != int64(len(spans)) || samples < uint64(len(spans)) {
		t.Fatalf("failed tick count/duration samples = %d/%d, spans = %d", count, samples, len(spans))
	}
	return len(spans)
}

func requireTickDimensions(t testing.TB, set attribute.Set) {
	t.Helper()
	for _, kv := range set.ToSlice() {
		if kv.Key != "domain" && kv.Key != "outcome" && kv.Key != "cause" {
			t.Fatalf("worker tick metric carries dimension %s", kv.Key)
		}
	}
}

func matchesTick(set attribute.Set, domain, outcome, cause string) bool {
	d, _ := set.Value("domain")
	o, _ := set.Value("outcome")
	if d.AsString() != domain || o.AsString() != outcome {
		return false
	}
	if cause == "" {
		return true
	}
	c, _ := set.Value("cause")
	return c.AsString() == cause
}
