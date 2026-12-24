package obs_test

import (
	"context"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	"go.opentelemetry.io/otel/attribute"
)

func TestDeviceObservationRejectsUnboundedAndCrossSurfaceDetails(t *testing.T) {
	ctx, signals := obstest.CaptureDeviceSignals(context.Background(), t)
	checkin, endCheckin := obs.StartStep(ctx, obs.SurfaceMDMCheckin, obs.StepDeviceCheckin)
	connect, endConnect := obs.StartStep(ctx, obs.SurfaceMDMConnect, obs.StepDeviceConnect)
	private := "private-device-identifier-marker"
	obs.ObserveCheckinMessage(checkin, private)
	obs.ObserveConnectStatus(connect, private)
	obs.ObserveConnectDelivery(connect, private)
	// Valid values on the wrong surface must not mutate another step either.
	obs.ObserveConnectStatus(checkin, "Error")
	obs.ObserveConnectDelivery(checkin, "DeviceInformation")
	obs.ObserveCheckinMessage(connect, "Authenticate")
	for _, r := range []obs.Refusal{
		{Surface: obs.SurfaceMDMCheckin, Step: obs.StepDeviceCheckin, Cause: obs.Cause(private)},
		{Surface: obs.SurfaceMDMCheckin, Step: obs.StepDeviceCheckin, Cause: obs.CauseConnectAdmissionRefused},
		{Surface: obs.SurfaceMDMConnect, Step: obs.StepDeviceConnect, Cause: obs.CauseCheckinAdmissionRefused},
		{Surface: obs.SurfaceMDMCheckin, Step: obs.StepDeviceCheckin, Cause: obs.CauseCheckinAdmissionRefused, Code: obs.RefusalCode(obs.OAuthErrorInvalidClient)},
		{Surface: obs.SurfaceMDMConnect, Step: obs.StepConnectObsoleteResult, Cause: obs.CauseConnectReportUnavailable},
	} {
		if obs.RecordRefusal(ctx, r) {
			t.Fatal("invalid device refusal accepted")
		}
	}
	endCheckin()
	endConnect()
	obs.ObserveCheckinMessage(checkin, "Authenticate")
	obs.ObserveConnectStatus(connect, "Idle")
	obs.ObserveConnectDelivery(connect, "DeviceInformation")
	if spans := signals.Traces.GetSpans(); len(spans) != 2 {
		t.Fatalf("invalid detail created %d spans, want original steps only", len(spans))
	} else {
		for _, span := range spans {
			if len(span.Attributes) != 2 {
				t.Fatal("unbounded, cross-surface or completed-step detail was recorded")
			}
			attrs := attribute.NewSet(span.Attributes...)
			if _, ok := attrs.Value("error.type"); ok {
				t.Fatal("invalid refusal marked a step")
			}
		}
	}
	signals.RequireCauses(t, "mdm-checkin")
	signals.RequireCauses(t, "mdm-connect")
	signals.AssertPrivate(t, []byte(private))
}
