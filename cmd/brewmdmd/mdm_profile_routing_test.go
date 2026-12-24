package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

func TestMDMProfileRoutingReconcilesRepeatedlyAndStopsOnCancellation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls := 0
	runner := periodicMDMProfileRoutingRunner{cadence: time.Millisecond, store: mdmDeviceReconcilerFunc(func(context.Context) error {
		calls++
		if calls == 3 {
			cancel()
		}
		return nil
	})}
	if err := runner.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if calls != 3 {
		t.Fatalf("periodic reconciliation calls=%d, want three", calls)
	}
}

func TestMDMProfileRoutingSurvivesReconcileFailure(t *testing.T) {
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	calls := 0
	runner := periodicMDMProfileRoutingRunner{cadence: time.Millisecond, store: mdmDeviceReconcilerFunc(func(context.Context) error {
		calls++
		if calls == 1 {
			return errors.New(workerTickSeed)
		}
		cancel()
		return nil
	})}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("reconcile failure reached the supervisor: %v", err)
	}
	if calls != 2 {
		t.Fatalf("reconcile calls = %d, want the failed one and a retry", calls)
	}
	requireFailedWorkerTick(t, capture, "mdm-profile-reconcile")
	requireFixedWarning(t, capture, "MDM profile reconcile failed; retrying next tick")
}

func TestMDMProfileRoutingCommittedDeferralDoesNotBackOff(t *testing.T) {
	const cadence = 5 * time.Millisecond
	const deferrals = 12
	ctx, capture := workerTickObservation(t)
	ctx, cancel := context.WithTimeout(ctx, 100*cadence)
	defer cancel()
	calls := 0
	runner := periodicMDMProfileRoutingRunner{cadence: cadence, store: adeReleaseReconciler{
		profileRoutingReconciler: mdmDeviceReconcilerFunc(func(context.Context) error {
			calls++
			return profiles.ErrReconcileDeferred
		}),
		sweeper: profileRoutingSweepFunc(func(context.Context) error {
			switch calls {
			case deferrals + 1:
				return errors.New(workerTickSeed)
			case deferrals + 2:
				cancel()
			}
			return nil
		}),
	}}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("deferral reached the supervisor: %v", err)
	}
	// With the generic failure backoff, 100 ticks would allow at most 8
	// calls. Deferrals leave cadence alone; the unrelated sweep fault still
	// counts as unavailable and cancellation emits neither warning.
	if calls != deferrals+2 {
		t.Fatalf("reconcile calls = %d, want %d", calls, deferrals+2)
	}
	if got := obstest.RequireWorkerTick(t, capture, string(obs.WorkerMDMProfileReconcile), "failed", string(obs.WorkerCauseTaskFailed), ""); got != deferrals {
		t.Fatalf("deferred ticks = %d, want %d", got, deferrals)
	}
	requireFailedWorkerTick(t, capture, string(obs.WorkerMDMProfileReconcile))
	requireFixedWarning(t, capture, "MDM profile reconcile failed; retrying next tick")
	warnings := 0
	for _, record := range capture.Logs {
		if record.Body().AsString() == "MDM profile reconcile deferred assignment" {
			if record.SeverityText() != "WARN" || record.AttributesLen() != 0 {
				t.Fatal("deferral must be a warning with no attributes")
			}
			warnings++
		}
	}
	if warnings != deferrals {
		t.Fatalf("deferral warnings = %d, want %d", warnings, deferrals)
	}
}

type profileRoutingSweepFunc func(context.Context) error

func (sweep profileRoutingSweepFunc) Sweep(ctx context.Context) error { return sweep(ctx) }

func TestMDMProfileRoutingBacksOffARepeatingFault(t *testing.T) {
	const cadence = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 100*cadence)
	defer cancel()
	calls := 0
	runner := periodicMDMProfileRoutingRunner{cadence: cadence, store: mdmDeviceReconcilerFunc(func(context.Context) error {
		calls++
		return errors.New(workerTickSeed)
	})}
	if err := runner.Run(ctx); err != nil {
		t.Fatalf("repeating fault reached the supervisor: %v", err)
	}
	// 100 ticks allow attempts at ticks 0, 1, 3, 7, 15, 31, 61 and 91. Without
	// backoff the same window makes about 100.
	if calls < 2 || calls > 8 {
		t.Fatalf("reconcile attempts = %d over 100 ticks, want a retried and bounded run of at most 8", calls)
	}
}

func TestMDMProfileRoutingMissingDependenciesStopTheRunner(t *testing.T) {
	store := mdmDeviceReconcilerFunc(func(context.Context) error { return nil })
	var missingContext context.Context
	for name, run := range map[string]func() error{
		"context": func() error {
			return periodicMDMProfileRoutingRunner{store: store, cadence: time.Second}.Run(missingContext)
		},
		"store": func() error {
			return periodicMDMProfileRoutingRunner{cadence: time.Second}.Run(context.Background())
		},
		"cadence": func() error { return periodicMDMProfileRoutingRunner{store: store}.Run(context.Background()) },
	} {
		if err := run(); err == nil {
			t.Fatalf("missing %s did not stop the runner", name)
		}
	}
}

func TestMDMProfileRoutingOnlyDefersIsolatedHeldReleaseFaults(t *testing.T) {
	fault := errors.New("profile storage")
	for _, profile := range []error{nil, profiles.ErrReconcileDeferred, fault} {
		runner := adeReleaseReconciler{
			profileRoutingReconciler: mdmDeviceReconcilerFunc(func(context.Context) error { return profile }),
			sweeper:                  profileRoutingSweepFunc(func(context.Context) error { return mdm.TargetFailures(errors.New("release")) }),
		}
		got := runner.Reconcile(t.Context())
		if errors.Is(profile, fault) {
			if !errors.Is(got, fault) || mdm.IsTargetDeferred(got) {
				t.Fatalf("lost shared failure: %v", got)
			}
		} else if !mdm.IsTargetDeferred(got) {
			t.Fatalf("held enrolment delayed profile routing: %v", got)
		}
	}
}
