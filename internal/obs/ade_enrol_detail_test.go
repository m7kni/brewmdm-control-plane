package obs_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace"
)

// refusalDetail returns the span attributes of the one refusal span and the
// attributes of the one refusal log, so a test can assert both carry a field.
func refusalDetail(t *testing.T, signals *obstest.DeviceSignals) (span, log map[string]any) {
	t.Helper()
	span, log = map[string]any{}, map[string]any{}
	spans := 0
	for _, s := range signals.Traces.GetSpans() {
		set := attribute.NewSet(s.Attributes...)
		if cause, _ := set.Value("error.type"); cause.AsString() == "" {
			continue
		}
		spans++
		for _, kv := range s.Attributes {
			span[string(kv.Key)] = kv.Value.AsInterface()
		}
	}
	logs := 0
	for _, r := range signals.Records {
		if r.Body().AsString() != "brewmdm.refusal" {
			continue
		}
		logs++
		r.WalkAttributes(func(kv attribute.KeyValue) bool { log[string(kv.Key)] = kv.Value.AsInterface(); return true })
	}
	if spans != 1 || logs != 1 {
		t.Fatalf("refusal spans=%d logs=%d, want one of each", spans, logs)
	}
	return span, log
}

func requireThreeMetricLabels(t *testing.T, signals *obstest.DeviceSignals) {
	t.Helper()
	found := false
	for _, scope := range signals.Metrics(t).ScopeMetrics {
		for _, m := range scope.Metrics {
			if m.Name != "brewmdm.refusals" {
				continue
			}
			for _, point := range m.Data.(metricdata.Sum[int64]).DataPoints {
				found = true
				if point.Attributes.Len() != 3 {
					t.Fatalf("refusal counter has %d labels, want the closed three", point.Attributes.Len())
				}
			}
		}
	}
	if !found {
		t.Fatal("no refusal counted")
	}
}

func TestBridgeCauseOfNamesOnlyBridgeCauses(t *testing.T) {
	bridge := 0
	for _, cause := range obs.ADEEnrolCauses() {
		_, ok := obs.BridgeCauseOf(causeError{cause})
		isBridge := len(cause) > 7 && cause[:7] == "bridge-"
		if ok != isBridge {
			t.Errorf("BridgeCauseOf(%q) = %t, want %t", cause, ok, isBridge)
		}
		if ok {
			bridge++
		}
	}
	if bridge != 14 {
		t.Fatalf("%d bridge causes, want 14", bridge)
	}
	for name, err := range map[string]error{"nil": nil, "plain": errors.New("private-error-marker")} {
		if got, ok := obs.BridgeCauseOf(err); ok {
			t.Errorf("%s: BridgeCauseOf = %q", name, got)
		}
	}
}

func TestSCEPRefusalRecordsBridgeCauseOnSpanAndLogNotMetric(t *testing.T) {
	for _, bridge := range []obs.Cause{obs.CauseADEEnrolBridgeExpired, obs.CauseADEEnrolBridgeAssignmentUnproven} {
		t.Run(string(bridge), func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			if !obs.RecordSCEPRefusalWithBridgeCause(ctx, obs.CauseSCEPPersistence, 503, obs.SCEPOperationPKI, obs.SCEPMessagePKCSReq, bridge) {
				t.Fatal("refusal not recorded")
			}
			span, log := refusalDetail(t, signals)
			for name, fields := range map[string]map[string]any{"span": span, "log": log} {
				if fields["brewmdm.ade.bridge_cause"] != string(bridge) || fields["error.type"] != string(obs.CauseSCEPPersistence) || fields["brewmdm.scep.message_type"] != "PKCSReq" {
					t.Errorf("%s fields = %v", name, fields)
				}
			}
			signals.RequireRefusals(t, "mdm-scep", "request/scep-persistence-unavailable")
			requireThreeMetricLabels(t, signals)
		})
	}
	t.Run("not a bridge cause is dropped and the refusal still records", func(t *testing.T) {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		if !obs.RecordSCEPRefusalWithBridgeCause(ctx, obs.CauseSCEPPersistence, 503, obs.SCEPOperationPKI, obs.SCEPMessagePKCSReq, obs.Cause("private-cause-marker")) {
			t.Fatal("refusal not recorded")
		}
		span, log := refusalDetail(t, signals)
		if _, ok := span["brewmdm.ade.bridge_cause"]; ok {
			t.Fatal("span carries an unclosed bridge cause")
		}
		if _, ok := log["brewmdm.ade.bridge_cause"]; ok {
			t.Fatal("log carries an unclosed bridge cause")
		}
		signals.AssertPrivate(t, []byte("private-cause-marker"))
	})
}

func TestADEEnrolRefusalRecordsReadbackAgeAndBoundAsNumbers(t *testing.T) {
	for _, cause := range []obs.Cause{obs.CauseADEEnrolDeviceNotAssigned, obs.CauseADEEnrolBridgeAssignmentUnproven} {
		t.Run(string(cause), func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			refusal := obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolAssignmentRead, Cause: cause, Status: 503}
			if !obs.RecordADEEnrolRefusalWithReadback(ctx, refusal, obs.ADEEnrolReadback{AgeSeconds: 1234, HasAge: true, BoundSeconds: 900}) {
				t.Fatal("refusal not recorded")
			}
			span, log := refusalDetail(t, signals)
			for name, fields := range map[string]map[string]any{"span": span, "log": log} {
				if fields["brewmdm.ade.readback_age_seconds"] != int64(1234) || fields["brewmdm.ade.readback_bound_seconds"] != int64(900) {
					t.Errorf("%s fields = %v", name, fields)
				}
			}
			signals.RequireRefusals(t, "ade-enrol", "assignment-read/"+string(cause))
			requireThreeMetricLabels(t, signals)
		})
	}
	t.Run("no readback leaves the age out and keeps the bound", func(t *testing.T) {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		refusal := obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolAssignmentRead, Cause: obs.CauseADEEnrolDeviceNotAssigned, Status: 503}
		obs.RecordADEEnrolRefusalWithReadback(ctx, refusal, obs.ADEEnrolReadback{BoundSeconds: 900})
		span, log := refusalDetail(t, signals)
		for name, fields := range map[string]map[string]any{"span": span, "log": log} {
			if _, ok := fields["brewmdm.ade.readback_age_seconds"]; ok || fields["brewmdm.ade.readback_bound_seconds"] != int64(900) {
				t.Errorf("%s fields = %v", name, fields)
			}
		}
	})
	t.Run("other causes and an unknown bound record plain refusals", func(t *testing.T) {
		for name, tc := range map[string]struct {
			cause    obs.Cause
			readback obs.ADEEnrolReadback
		}{
			"other cause":   {obs.CauseADEEnrolBridgeExpired, obs.ADEEnrolReadback{AgeSeconds: 5, HasAge: true, BoundSeconds: 900}},
			"unknown bound": {obs.CauseADEEnrolDeviceNotAssigned, obs.ADEEnrolReadback{AgeSeconds: 5, HasAge: true}},
		} {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			obs.RecordADEEnrolRefusalWithReadback(ctx, obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolAssignmentRead, Cause: tc.cause, Status: 503}, tc.readback)
			span, log := refusalDetail(t, signals)
			for _, fields := range []map[string]any{span, log} {
				if _, ok := fields["brewmdm.ade.readback_age_seconds"]; ok {
					t.Errorf("%s: age recorded: %v", name, fields)
				}
				if _, ok := fields["brewmdm.ade.readback_bound_seconds"]; ok {
					t.Errorf("%s: bound recorded: %v", name, fields)
				}
			}
		}
	})
}

type readbackError struct{ readback obs.ADEEnrolReadback }

func (readbackError) Error() string                            { return "private-readback-error-marker" }
func (e readbackError) ADEEnrolReadback() obs.ADEEnrolReadback { return e.readback }

func TestReadbackOfReadsOnlyUsableEvidence(t *testing.T) {
	if got, ok := obs.ReadbackOf(readbackError{obs.ADEEnrolReadback{AgeSeconds: 7, HasAge: true, BoundSeconds: 900}}); !ok || got.AgeSeconds != 7 || got.BoundSeconds != 900 {
		t.Fatalf("ReadbackOf = %+v, %t", got, ok)
	}
	for name, err := range map[string]error{"nil": nil, "plain": errors.New("x"), "no bound": readbackError{}} {
		if _, ok := obs.ReadbackOf(err); ok {
			t.Errorf("%s: evidence read", name)
		}
	}
}

func TestADEEnrolAdmittedLogsOneInfoLineWithTheClosedPlatform(t *testing.T) {
	for _, platform := range []obs.ADEEnrolPlatform{obs.ADEEnrolPlatformMacOS, obs.ADEEnrolPlatformIOS} {
		t.Run(string(platform), func(t *testing.T) {
			ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
			if !obs.RecordADEEnrolAdmitted(ctx, platform) {
				t.Fatal("admission not logged")
			}
			if len(signals.Records) != 1 {
				t.Fatalf("%d log records, want one", len(signals.Records))
			}
			record := signals.Records[0]
			fields := map[string]any{}
			record.WalkAttributes(func(kv attribute.KeyValue) bool { fields[string(kv.Key)] = kv.Value.AsInterface(); return true })
			if record.Severity() != otellog.SeverityInfo || record.Body().AsString() != "brewmdm.ade.enrol.admitted" || fields["brewmdm.ade.platform"] != string(platform) || len(fields) != 3 {
				t.Fatalf("record severity=%v body=%q fields=%v", record.Severity(), record.Body().AsString(), fields)
			}
			signals.RequireRefusals(t, "ade-enrol")
		})
	}
	t.Run("a platform outside the vocabulary logs nothing", func(t *testing.T) {
		ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
		for _, platform := range []obs.ADEEnrolPlatform{"", "iPadOS", "private-serial-marker"} {
			if obs.RecordADEEnrolAdmitted(ctx, platform) {
				t.Fatalf("platform %q logged", platform)
			}
		}
		if len(signals.Records) != 0 {
			t.Fatal("an unclosed platform reached the log")
		}
	})
}

// raceSpan ends the step the moment the refusal detail is written to it, as a
// concurrent End would. The End runs on another goroutine and gets a head start,
// so it lands inside the write unless the write holds the step's lock.
type raceSpan struct {
	trace.Span
	endStep func()
	once    sync.Once
}

func (s *raceSpan) SetAttributes(kv ...attribute.KeyValue) {
	for _, a := range kv {
		if a.Key == "brewmdm.ade.readback_bound_seconds" {
			s.once.Do(func() {
				go s.endStep()
				time.Sleep(100 * time.Millisecond)
			})
		}
	}
	s.Span.SetAttributes(kv...)
}

type raceTracer struct {
	trace.Tracer
	span *raceSpan
}

func (r raceTracer) Start(ctx context.Context, name string, opts ...trace.SpanStartOption) (context.Context, trace.Span) {
	ctx, span := r.Tracer.Start(ctx, name, opts...)
	if r.span.Span != nil {
		return ctx, span
	}
	r.span.Span = span
	return trace.ContextWithSpan(ctx, r.span), r.span
}

type raceProvider struct {
	trace.TracerProvider
	span *raceSpan
}

func (p raceProvider) Tracer(name string, opts ...trace.TracerOption) trace.Tracer {
	return raceTracer{Tracer: p.TracerProvider.Tracer(name, opts...), span: p.span}
}

// The readback detail must land on the span the refusal is recorded on, even
// when the step ends while the detail is being written. A write made after the
// step lock is released lands on an ended span, is dropped by the SDK, and the
// refusal then starts a fresh child that never carries it.
func TestADEEnrolRefusalDetailSurvivesStepEndDuringTheWrite(t *testing.T) {
	ctx, signals := obstest.CaptureDeviceSignals(t.Context(), t)
	refusal := obs.Refusal{Surface: obs.SurfaceADEEnrol, Step: obs.StepADEEnrolAssignmentRead, Cause: obs.CauseADEEnrolDeviceNotAssigned, Status: 503}
	racing := &raceSpan{}
	otel.SetTracerProvider(raceProvider{TracerProvider: otel.GetTracerProvider(), span: racing})
	stepCtx, end := obs.StartStep(ctx, refusal.Surface, refusal.Step)
	racing.endStep = end
	if !obs.RecordADEEnrolRefusalWithReadback(stepCtx, refusal, obs.ADEEnrolReadback{AgeSeconds: 1234, HasAge: true, BoundSeconds: 900}) {
		t.Fatal("refusal not recorded")
	}
	end()
	withDetail, refusalSpans := 0, 0
	for _, s := range signals.Traces.GetSpans() {
		set := attribute.NewSet(s.Attributes...)
		if cause, _ := set.Value("error.type"); cause.AsString() == "" {
			continue
		}
		refusalSpans++
		if bound, ok := set.Value("brewmdm.ade.readback_bound_seconds"); ok && bound.AsInt64() == 900 {
			withDetail++
		}
	}
	if refusalSpans != 1 || withDetail != 1 {
		t.Fatalf("refusal spans=%d, of which carry the readback detail=%d, want one of each", refusalSpans, withDetail)
	}
}
