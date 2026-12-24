package obs_test

import (
	"context"
	"log/slog"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
)

func TestDeviceRecorderRejectsUnclosedDetails(t *testing.T) {
	for _, f := range []struct {
		name      string
		operation obs.SCEPOperation
		message   obs.SCEPMessageType
	}{
		{"operation", obs.SCEPOperation("private-operation-secret"), obs.SCEPMessageUnknown},
		{"message", obs.SCEPOperationPKI, obs.SCEPMessageType("private-message-secret")},
		{"mismatched protocol", obs.SCEPOperationGetCACaps, obs.SCEPMessagePKCSReq},
	} {
		t.Run(f.name, func(t *testing.T) {
			exports := obstest.NewCapture(t)
			ctx, end := obs.StartStep(obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo)), obs.SurfaceSCEP, obs.StepDeviceRequest)
			obs.RecordSCEPDetails(ctx, f.operation, f.message)
			if obs.RecordSCEPRefusal(ctx, obs.CauseSCEPParse, 400, f.operation, f.message) {
				t.Fatal("unclosed details emitted")
			}
			end()
			if len(exports.Logs) != 0 {
				t.Fatal("unclosed details logged")
			}
			spans := exports.Traces.GetSpans()
			if len(spans) != 1 {
				t.Fatal("unclosed detail created extra spans")
			}
			attrs := attribute.NewSet(spans[0].Attributes...)
			for _, key := range []attribute.Key{"brewmdm.scep.operation", "brewmdm.scep.message_type", "error.type"} {
				if _, ok := attrs.Value(key); ok {
					t.Fatal("unclosed detail mutated span")
				}
			}
			for _, scope := range exports.Metrics(t).ScopeMetrics {
				for _, metric := range scope.Metrics {
					if metric.Name == "brewmdm.refusals" {
						t.Fatal("unclosed details counted")
					}
				}
			}
			obstest.AssertNoLeaks(t, exports.ExportedFields(t), []byte("private-operation-secret"), []byte("private-message-secret"))
		})
	}
}

func TestDeviceRecorderRejectsCrossSurfaceCauseAndOAuthCode(t *testing.T) {
	exports := obstest.NewCapture(t)
	ctx := obs.WithLogger(context.Background(), obs.NewLogger(slog.LevelInfo))
	for _, refusal := range []obs.Refusal{
		{Surface: obs.SurfaceMDMAsset, Step: obs.StepDeviceRequest, Cause: obs.CauseSCEPParse, Status: 400},
		{Surface: obs.SurfaceSCEP, Step: obs.StepDeviceRequest, Cause: obs.CauseSCEPParse, Status: 400, Code: obs.RefusalCode(obs.OAuthErrorInvalidClient)},
		{Surface: obs.SurfaceSCEP, Step: obs.StepAuthentication, Cause: obs.CauseSCEPParse, Status: 400},
		{Surface: obs.SurfaceMDMServiceConfig, Step: obs.StepDeviceRequest, Cause: obs.Cause("private-cause-secret"), Status: 400},
	} {
		if obs.RecordRefusal(ctx, refusal) {
			t.Fatal("invalid device refusal emitted")
		}
	}
	if len(exports.Traces.GetSpans()) != 0 || len(exports.Logs) != 0 || len(exports.Metrics(t).ScopeMetrics) != 0 {
		t.Fatal("invalid refusal emitted a signal")
	}
}
