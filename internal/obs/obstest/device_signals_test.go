package obstest

import (
	"runtime"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"go.opentelemetry.io/otel/trace"
)

// failureTB records a Fatal from the helper under test and stops that goroutine
// the way testing.T does, so a negative proof can observe the failure.
type failureTB struct {
	testing.TB
	failed bool
}

func (*failureTB) Helper() {}
func (f *failureTB) Fatal(...any) {
	f.failed = true
	runtime.Goexit()
}
func (f *failureTB) Fatalf(string, ...any) {
	f.failed = true
	runtime.Goexit()
}

func requireRefusalsFails(t *testing.T, e *DeviceSignals, refusals ...string) bool {
	t.Helper()
	probe := &failureTB{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.RequireRefusals(probe, "ade-enrol", refusals...)
	}()
	<-done
	return probe.failed
}

// RequireRefusals ties each refusal log to the span that carries the same step
// and cause, by trace and span id together. A log whose ids name another
// refusal's span, or another trace, fails.
func TestRequireRefusalsRejectsMisCorrelatedLogs(t *testing.T) {
	emit := func(t *testing.T) *DeviceSignals {
		t.Helper()
		ctx, signals := CaptureDeviceSignals(t.Context(), t)
		for _, refusal := range []obs.Refusal{
			{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolRequest, Cause: obs.CauseADEEnrolRequestInvalid, Status: 400},
			{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolCommit, Cause: obs.CauseADEEnrolBridgeExpired, Status: 403},
		} {
			if !obs.RecordRefusal(ctx, refusal) {
				t.Fatalf("refusal %+v not recorded", refusal)
			}
		}
		if len(signals.Records) != 2 {
			t.Fatalf("records = %d, want 2", len(signals.Records))
		}
		return signals
	}
	want := []string{"request/" + string(obs.CauseADEEnrolRequestInvalid), "commit/" + string(obs.CauseADEEnrolBridgeExpired)}

	t.Run("correctly correlated logs pass", func(t *testing.T) {
		if requireRefusalsFails(t, emit(t), want...) {
			t.Fatal("a correctly correlated refusal was rejected")
		}
	})
	t.Run("logs pointing at each other's spans fail", func(t *testing.T) {
		signals := emit(t)
		first, second := signals.Records[0].SpanID(), signals.Records[1].SpanID()
		signals.Records[0].SetSpanID(second)
		signals.Records[1].SetSpanID(first)
		if !requireRefusalsFails(t, signals, want...) {
			t.Fatal("logs correlated to the other refusal's span passed")
		}
	})
	t.Run("a log in another trace fails", func(t *testing.T) {
		signals := emit(t)
		signals.Records[0].SetTraceID(trace.TraceID{0xde, 0xad, 0xbe, 0xef})
		if !requireRefusalsFails(t, signals, want...) {
			t.Fatal("a log with the wrong trace id passed")
		}
	})
}
