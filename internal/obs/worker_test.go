package obs_test

import (
	"context"
	"log/slog"
	"math"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

// workerTickContext uses the production logger at the production default
// level, so a debug-only failure would not reach the exporter.
func workerTickContext(t *testing.T) (context.Context, *obstest.Capture) {
	t.Helper()
	capture := obstest.NewCapture(t)
	return obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo)), capture
}

func TestFailedWorkerTickIsVisibleAtInfoOnLogSpanAndCounter(t *testing.T) {
	ctx, capture := workerTickContext(t)
	if !obs.StartWorkerTick(ctx, obs.WorkerOutbox).Failed(obs.WorkerCauseUnavailable) {
		t.Fatal("failed tick was not recorded")
	}
	obstest.RequireWorkerTick(t, capture, "outbox", "failed", "unavailable", "")
}

func TestMaintenanceTickCarriesItsDomainOnSpanAndLogOnly(t *testing.T) {
	ctx, capture := workerTickContext(t)
	if !obs.StartMaintenanceTick(ctx, obs.MaintenanceDomainRetention).Failed(obs.WorkerCauseTaskFailed) {
		t.Fatal("maintenance tick was not recorded")
	}
	obstest.RequireWorkerTick(t, capture, "maintenance-scheduler", "failed", "task-failed", "retention")
}

func TestCompletedWorkerTickIsARootSpanWithDurationAndStaysDebug(t *testing.T) {
	capture := obstest.NewCapture(t)
	parentCtx, parent := capture.Provider.Tracer("test").Start(context.Background(), "unrelated-parent")
	ctx := obs.WithLogger(parentCtx, obs.NewLogger(slog.LevelInfo))
	if !obs.StartWorkerTick(ctx, obs.WorkerMagicLink).Completed() {
		t.Fatal("completed tick was not recorded")
	}
	parent.End()
	if len(capture.Logs) != 0 {
		t.Fatalf("completed tick logged %d records at info, want debug only", len(capture.Logs))
	}
	var tick *trace.SpanContext
	for _, span := range capture.Traces.GetSpans() {
		if span.Name != "brewmdm.worker.magic-link" {
			continue
		}
		if span.Parent.IsValid() || span.SpanKind != trace.SpanKindInternal || span.Status.Code == codes.Error {
			t.Fatal("completed tick must be an unparented internal span without error status")
		}
		if span.EndTime.Before(span.StartTime) {
			t.Fatal("tick span does not cover its interval")
		}
		tick = &span.SpanContext
	}
	if tick == nil {
		t.Fatal("completed tick exported no span")
	}
	if got := tickCount(t, capture, "brewmdm.worker.ticks", map[string]string{"domain": "magic-link", "outcome": "completed"}); got != 1 {
		t.Fatalf("completed tick count = %d", got)
	}
	if got := tickCount(t, capture, "brewmdm.worker.tick.duration", map[string]string{"domain": "magic-link", "outcome": "completed"}); got != 1 {
		t.Fatalf("completed tick duration samples = %d", got)
	}
}

func TestIdleWorkerTickIsCountedWithoutSpanOrInfoLog(t *testing.T) {
	ctx, capture := workerTickContext(t)
	if !obs.StartWorkerTick(ctx, obs.WorkerRecovery).Idle() {
		t.Fatal("idle tick was not recorded")
	}
	if len(capture.Traces.GetSpans()) != 0 || len(capture.Logs) != 0 {
		t.Fatal("idle tick must not export a span or an info log")
	}
	if got := tickCount(t, capture, "brewmdm.worker.ticks", map[string]string{"domain": "recovery", "outcome": "idle"}); got != 1 {
		t.Fatalf("idle tick count = %d", got)
	}
	if got := tickCount(t, capture, "brewmdm.worker.tick.duration", nil); got != 0 {
		t.Fatalf("idle tick recorded %d duration samples", got)
	}
}

func TestFailedTickDuringShutdownIsInterruptedAtDebug(t *testing.T) {
	ctx, capture := workerTickContext(t)
	ctx, cancel := context.WithCancel(ctx)
	tick := obs.StartWorkerTick(ctx, obs.WorkerOutbox)
	cancel()
	if !tick.Failed(obs.WorkerCauseUnavailable) {
		t.Fatal("interrupted tick was not recorded")
	}
	if len(capture.Logs) != 0 {
		t.Fatal("shutdown interruption must not warn")
	}
	for _, span := range capture.Traces.GetSpans() {
		if span.Status.Code == codes.Error {
			t.Fatal("shutdown interruption must not mark the span Error")
		}
	}
	if got := tickCount(t, capture, "brewmdm.worker.ticks", map[string]string{"domain": "outbox", "outcome": "interrupted"}); got != 1 {
		t.Fatalf("interrupted tick count = %d", got)
	}
}

func TestWorkerTickRejectsOpenVocabulary(t *testing.T) {
	ctx, capture := workerTickContext(t)
	if obs.StartWorkerTick(ctx, obs.WorkerDomain("device-0001")).Failed(obs.WorkerCauseUnavailable) ||
		obs.StartWorkerTick(ctx, obs.WorkerOutbox).Failed(obs.WorkerCause("pq: duplicate key")) ||
		obs.StartMaintenanceTick(ctx, obs.MaintenanceDomain("serial-C02X")).Completed() ||
		(obs.WorkerTick{}).Completed() {
		t.Fatal("open vocabulary was accepted")
	}
	if len(capture.Traces.GetSpans()) != 0 || len(capture.Logs) != 0 || tickCount(t, capture, "brewmdm.worker.ticks", nil) != 0 {
		t.Fatal("rejected vocabulary emitted a signal")
	}
}

func tickCount(t *testing.T, capture *obstest.Capture, name string, want map[string]string) int64 {
	t.Helper()
	var total int64
	for _, scope := range capture.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != name {
				continue
			}
			match := func(set attribute.Set) bool {
				for key, value := range want {
					if got, _ := set.Value(attribute.Key(key)); got.AsString() != value {
						return false
					}
				}
				return true
			}
			switch data := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, point := range data.DataPoints {
					if match(point.Attributes) {
						total += point.Value
					}
				}
			case metricdata.Histogram[float64]:
				for _, point := range data.DataPoints {
					if match(point.Attributes) {
						total += int64(min(point.Count, uint64(math.MaxInt64))) // #nosec G115 -- bounded by the min above.
					}
				}
			}
		}
	}
	return total
}

func TestDroppedWorkerTickStartsNoSpan(t *testing.T) {
	ctx, capture := workerTickContext(t)
	recorder := tracetest.NewSpanRecorder()
	capture.Provider.RegisterSpanProcessor(recorder)
	_ = obs.StartMaintenanceTick(ctx, obs.MaintenanceDomainRetention)
	_ = obs.StartWorkerTick(ctx, obs.WorkerOutbox)
	if started := len(recorder.Started()); started != 0 {
		t.Fatalf("an unended tick started %d spans, want none", started)
	}
	if !obs.StartWorkerTick(ctx, obs.WorkerOutbox).Completed() || len(recorder.Started()) != 1 || len(recorder.Ended()) != 1 {
		t.Fatal("a completed tick must start and end exactly one span")
	}
}

func TestWorkerTickDurationUsesSecondScaleBuckets(t *testing.T) {
	ctx, capture := workerTickContext(t)
	if !obs.StartWorkerTick(ctx, obs.WorkerReport).Completed() {
		t.Fatal("completed tick was not recorded")
	}
	want := []float64{0.005, 0.01, 0.025, 0.05, 0.075, 0.1, 0.25, 0.5, 0.75, 1, 2.5, 5, 7.5, 10, 30, 60, 120, 300}
	for _, scope := range capture.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm.worker.tick.duration" {
				continue
			}
			for _, point := range m.Data.(metricdata.Histogram[float64]).DataPoints {
				if !slices.Equal(point.Bounds, want) {
					t.Fatalf("tick duration bounds = %v", point.Bounds)
				}
				return
			}
		}
	}
	t.Fatal("no tick duration point")
}
