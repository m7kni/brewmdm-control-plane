package main

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
)

// placedRunner is a runner that knows its field name and counts its runs.
type placedRunner struct {
	name string
	mu   sync.Mutex
	runs int
	live int
}

func (runner *placedRunner) Run(ctx context.Context) error {
	runner.mu.Lock()
	runner.runs++
	runner.live++
	runner.mu.Unlock()
	<-ctx.Done()
	runner.mu.Lock()
	runner.live--
	runner.mu.Unlock()
	return nil
}

func (runner *placedRunner) seen() (runs, live int) {
	runner.mu.Lock()
	defer runner.mu.Unlock()
	return runner.runs, runner.live
}

// everyScheduledRunner fills each field of scheduledRunners with a runner
// named after the field, so a field added later is filled without this test
// being told about it.
func everyScheduledRunner(t *testing.T) (scheduledRunners, map[string]*placedRunner) {
	t.Helper()
	var runners scheduledRunners
	value := reflect.ValueOf(&runners).Elem()
	placed := map[string]*placedRunner{}
	for index := range value.NumField() {
		field := value.Type().Field(index)
		if field.Type != reflect.TypeFor[serviceRunner]() || !field.IsExported() {
			t.Fatalf("scheduledRunners.%s is %s; every field must be an exported serviceRunner so that it is placed in a set", field.Name, field.Type)
		}
		runner := &placedRunner{name: field.Name}
		value.Field(index).Set(reflect.ValueOf(runner))
		placed[field.Name] = runner
	}
	return runners, placed
}

func runnerNames(t *testing.T, runners []serviceRunner) []string {
	t.Helper()
	names := make([]string, 0, len(runners))
	for _, runner := range runners {
		placed, ok := runner.(*placedRunner)
		if !ok {
			t.Fatalf("a set holds %T, which is not a field of scheduledRunners", runner)
		}
		names = append(names, placed.name)
	}
	slices.Sort(names)
	return names
}

func TestEveryScheduledRunnerIsInExactlyOneOfTheClaimedAndSingletonSets(t *testing.T) {
	t.Parallel()
	runners, placed := everyScheduledRunner(t)
	claimed, singleton := runnerNames(t, runners.claimed()), runnerNames(t, runners.singleton())

	count := map[string]int{}
	for _, name := range slices.Concat(claimed, singleton) {
		count[name]++
	}
	for name := range placed {
		switch count[name] {
		case 0:
			t.Errorf("runner %s is in neither set: add it to claimed if it takes its work by a row lock or a lease of its own, otherwise to singleton", name)
		case 1:
		default:
			t.Errorf("runner %s is placed %d times; it belongs in exactly one set", name, count[name])
		}
	}

	// The claimed set is closed: these runners take their work by a row lock or
	// a lease of their own, or observe this node’s own health. Anything else is scheduled
	// work for the lease holder alone.
	wantClaimed := []string{"ADEProfileWorker", "DeviceWatch", "LayerComposer", "MaintenanceDomains", "Node", "PushDispatcher", "SignInWatch"}
	if !slices.Equal(claimed, wantClaimed) {
		t.Errorf("claimed set = %v, want %v", claimed, wantClaimed)
	}
	wantSingleton := slices.DeleteFunc(slices.Sorted(maps.Keys(placed)), func(name string) bool { return slices.Contains(wantClaimed, name) })
	if !slices.Equal(singleton, wantSingleton) {
		t.Errorf("singleton set = %v, want every other runner: %v", singleton, wantSingleton)
	}
	for _, name := range []string{"AdvisoryPeriodicRefresh", "MDMMaintenance", "AppleBusiness", "ReceiptMaintenance", "Remediation"} {
		if !slices.Contains(singleton, name) {
			t.Errorf("runner %s is not in the singleton set", name)
		}
	}
}

// grantedLease gives the lease when the test says so and takes it back the
// same way, as the maintenance lease does when another node takes over.
type grantedLease struct {
	grant  chan struct{}
	revoke chan struct{}
}

func (lease grantedLease) Run(ctx context.Context, work func(context.Context) error) error {
	select {
	case <-ctx.Done():
		return nil
	case <-lease.grant:
	}
	workCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- work(workCtx) }()
	select {
	case err := <-done:
		return err
	case <-lease.revoke:
		stop()
		if err := <-done; err != nil {
			return err
		}
		<-ctx.Done()
		return nil
	}
}

func TestTheMaintenanceRuntimeRunsTheSingletonSetOnlyWhileTheNodeHoldsTheLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runners, placed := everyScheduledRunner(t)
		claimed := runnerNames(t, runners.claimed())
		lease := grantedLease{grant: make(chan struct{}), revoke: make(chan struct{})}
		ctx, cancel := context.WithCancel(t.Context())
		finished := make(chan error, 1)
		go func() { finished <- runners.runtime(lease).Run(ctx) }()

		check := func(step string, singletonRuns, singletonLive int) {
			t.Helper()
			synctest.Wait()
			for name, runner := range placed {
				runs, live := runner.seen()
				wantRuns, wantLive := singletonRuns, singletonLive
				if slices.Contains(claimed, name) {
					wantRuns, wantLive = 1, 1
				}
				if runs != wantRuns || live != wantLive {
					t.Fatalf("%s: runner %s has run %d times and %d are live, want %d and %d", step, name, runs, live, wantRuns, wantLive)
				}
			}
		}
		check("before the lease", 0, 0)
		close(lease.grant)
		check("with the lease", 1, 1)
		close(lease.revoke)
		check("after the lease was lost", 1, 0)

		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

type failingLease struct{ err error }

func (lease failingLease) Run(context.Context, func(context.Context) error) error { return lease.err }

func TestALeasedRunnerNeedsItsLeaseAndItsServiceAndPassesTheLeaseErrorOn(t *testing.T) {
	t.Parallel()
	failure := errors.New("fixture lease failed")
	service := serviceRunnerFunc(func(context.Context) error { return nil })
	for name, runner := range map[string]leasedServiceRunner{
		"no lease":   {service: service},
		"no service": {lease: failingLease{}},
	} {
		if err := runner.Run(t.Context()); err == nil {
			t.Errorf("%s: Run() = nil, want an error", name)
		}
	}
	if err := (leasedServiceRunner{lease: failingLease{err: failure}, service: service}).Run(t.Context()); !errors.Is(err, failure) {
		t.Fatalf("Run() = %v, want the lease's error", err)
	}
	if err := serviceRunnerFunc(nil).Run(t.Context()); err == nil {
		t.Fatal("a nil runner function ran")
	}
}
