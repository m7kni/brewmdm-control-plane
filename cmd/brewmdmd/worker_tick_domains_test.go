package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adesync"
)

func TestReportFailedTicksAreVisibleAtInfo(t *testing.T) {
	for name, tc := range map[string]struct {
		now        func(context.Context) (time.Time, error)
		runNextDue func(*testing.T) func(context.Context, time.Time) (bool, error)
	}{
		"database clock": {
			now: func(context.Context) (time.Time, error) { return time.Time{}, errors.New(workerTickSeed) },
			runNextDue: func(t *testing.T) func(context.Context, time.Time) (bool, error) {
				return func(context.Context, time.Time) (bool, error) { t.Error("ran without a clock"); return false, nil }
			},
		},
		"due report": {
			now: func(context.Context) (time.Time, error) { return time.Now(), nil },
			runNextDue: func(*testing.T) func(context.Context, time.Time) (bool, error) {
				return func(context.Context, time.Time) (bool, error) { return false, errors.New(workerTickSeed) }
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, capture := workerTickObservation(t)
			if prepared, err := observeReportTick(ctx, tc.now, tc.runNextDue(t)); prepared || err == nil || err.Error() != workerTickSeed {
				t.Fatalf("report tick = %t, %v; want the unchanged error", prepared, err)
			}
			requireFailedWorkerTick(t, capture, "report")
		})
	}
}

// The drainer stops on an error from Prepare. A live report failure must
// still be counted as a failed tick without becoming a drainer error.
func TestFailedReportDoesNotStopTheOutboxDrainer(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	now := func(context.Context) (time.Time, error) { return time.Now().UTC(), nil }
	fail := func(context.Context, time.Time) (bool, error) { return false, errors.New(workerTickSeed) }
	if prepared, err := runReportTick(ctx, now, fail); prepared || err != nil {
		t.Fatalf("failed report = %t, %v; want no preparation and no drainer error", prepared, err)
	}
	requireFailedWorkerTick(t, capture, "report")
	for _, want := range []bool{false, true} {
		if prepared, err := runReportTick(ctx, now, func(context.Context, time.Time) (bool, error) { return want, nil }); prepared != want || err != nil {
			t.Fatalf("later report = %t, %v; want %t, nil", prepared, err, want)
		}
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if prepared, err := runReportTick(cancelled, now, func(ctx context.Context, _ time.Time) (bool, error) { return false, ctx.Err() }); prepared || !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled report = %t, %v; want cancellation", prepared, err)
	}
}

func TestReportIdleAndCompletedTicksKeepTheirResult(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	now := func(context.Context) (time.Time, error) { return time.Now(), nil }
	for _, want := range []bool{false, true} {
		prepared, err := runReportTick(ctx, now, func(context.Context, time.Time) (bool, error) { return want, nil })
		if err != nil || prepared != want {
			t.Fatalf("report tick = %t, %v; want %t", prepared, err, want)
		}
	}
	if len(capture.Logs) != 0 {
		t.Fatal("idle and completed report ticks must stay at debug")
	}
	if spans := capture.Traces.GetSpans(); len(spans) != 1 || spans[0].Name != "brewmdm.worker.report" {
		t.Fatalf("report spans = %d, want one for the tick that did work", len(spans))
	}
}

func TestStatusSubscriptionRecomputationFailedTickIsVisibleAtInfo(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	if err := observeStatusSubscriptionTick(ctx, func(context.Context) (int, error) { return 0, errors.New(workerTickSeed) }); err == nil || err.Error() != workerTickSeed {
		t.Fatalf("status subscription tick error = %v, want the unchanged error", err)
	}
	requireFailedWorkerTick(t, capture, "status-subscription-recomputation")
}

// scriptedRenewals fails its first sweep and ends the run on its second.
type scriptedRenewals struct {
	calls  int
	cancel context.CancelFunc
}

func (renewals *scriptedRenewals) Reconcile(context.Context) (int, error) {
	renewals.calls++
	if renewals.calls == 1 {
		return 0, errors.New(workerTickSeed)
	}
	renewals.cancel()
	return 0, nil
}

func TestServiceCertificateRenewalFailedTickIsVisibleAtInfo(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	renewals := &scriptedRenewals{cancel: cancel}
	if err := (observedServiceCertificateRenewalRunner{renewals: renewals, cadence: time.Millisecond}).Run(ctx); err != nil {
		t.Fatalf("renewal runner error = %v", err)
	}
	if renewals.calls != 2 {
		t.Fatalf("renewal sweeps = %d, want a retry after the failure", renewals.calls)
	}
	requireFailedWorkerTick(t, capture, "service-certificate-renewal")
	// The fixed sweep warning is retained beside the tick record.
	warnings := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() == "service certificate renewal sweep failed" {
			warnings++
		}
	}
	if warnings != 1 {
		t.Fatalf("renewal sweep warnings = %d, want 1", warnings)
	}
}

func TestServiceCertificateRenewalSkipsCancelledRun(t *testing.T) {
	ctx, _ := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	cancel()

	renewals := &scriptedRenewals{cancel: cancel}
	if err := (observedServiceCertificateRenewalRunner{renewals: renewals, cadence: time.Hour}).Run(ctx); err != nil {
		t.Fatalf("renewal runner error = %v", err)
	}
	if renewals.calls != 0 {
		t.Fatal("cancelled renewal run started a sweep")
	}
}

type failingADECoordinates struct{ adeOperatorSource }

func (failingADECoordinates) Coordinates(context.Context) (ade.CredentialCoordinates, error) {
	return ade.CredentialCoordinates{}, errors.New(workerTickSeed)
}

func TestADESyncSchedulerFailedTickIsVisibleAtInfo(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	if err := (&adeScheduledRuntime{source: failingADECoordinates{}}).Run(ctx); !errors.Is(err, adesync.ErrUnavailable) {
		t.Fatalf("ADE scheduled tick error = %v, want unavailable", err)
	}
	requireFailedWorkerTick(t, capture, "ade-sync-scheduler")
}

type unavailableADECustody struct{ adeOperatorSource }

func (unavailableADECustody) Coordinates(context.Context) (ade.CredentialCoordinates, error) {
	return ade.CredentialCoordinates{}, ade.ErrCustodyUnavailable
}

func TestADESyncSchedulerWithoutCustodyIsIdle(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	if err := (&adeScheduledRuntime{source: unavailableADECustody{}}).Run(ctx); err != nil {
		t.Fatalf("ADE scheduled tick error = %v, want none without custody", err)
	}
	if len(capture.Traces.GetSpans()) != 0 || len(capture.Logs) != 0 {
		t.Fatal("an ADE tick without custody must be idle: no span and no info log")
	}
}

func TestStatusSubscriptionRecomputationSpansOnlySweepsThatRecomputed(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	for _, recomputed := range []int{0, 2, 0} {
		if err := observeStatusSubscriptionTick(ctx, func(context.Context) (int, error) { return recomputed, nil }); err != nil {
			t.Fatalf("status subscription sweep error = %v", err)
		}
	}
	spans := capture.Traces.GetSpans()
	if len(spans) != 1 || spans[0].Name != "brewmdm.worker.status-subscription-recomputation" {
		t.Fatalf("status subscription spans = %d, want one for the sweep that recomputed", len(spans))
	}
	if len(capture.Logs) != 0 {
		t.Fatal("idle and completed status subscription sweeps must stay at debug")
	}
}
