package obs_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
)

func TestRecordWorkerTickFailureIsVisibleAtInfo(t *testing.T) {
	capture := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	if !obs.RecordWorkerTick(ctx, obs.WorkerMaintenance, obs.WorkerFailed) || !obs.RecordWorkerTick(ctx, obs.WorkerMaintenance, obs.WorkerStarted) {
		t.Fatal("lifecycle outcomes were not recorded")
	}
	if len(capture.Logs) != 1 {
		t.Fatalf("info-level lifecycle records = %d, want only the failure", len(capture.Logs))
	}
	fields := map[string]string{}
	capture.Logs[0].WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.String(); return true })
	if capture.Logs[0].SeverityText() != "WARN" || fields["worker.outcome"] != "failed" || fields["error.type"] != "unavailable" {
		t.Fatalf("lifecycle failure = %s %v", capture.Logs[0].SeverityText(), fields)
	}
}
