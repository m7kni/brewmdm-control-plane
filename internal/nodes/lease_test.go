package nodes

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// scriptedLeaseStore stands in for the database. It keeps time on the test's
// clock, which under synctest is also the clock the lease's timers run on.
type scriptedLeaseStore struct {
	mu          sync.Mutex
	held        bool
	generation  int64
	expires     time.Time
	unreachable bool // every statement blocks until its context ends
	takenOver   bool // the next renewal finds another holder
	acquires    []time.Time
	renewals    []time.Time
	releases    []time.Time
	sweeps      []time.Time
}

func (store *scriptedLeaseStore) blocked(ctx context.Context) error {
	store.mu.Lock()
	unreachable := store.unreachable
	store.mu.Unlock()
	if !unreachable {
		return nil
	}
	<-ctx.Done()
	return ctx.Err()
}

func (store *scriptedLeaseStore) acquire(ctx context.Context) (int64, bool, error) {
	if err := store.blocked(ctx); err != nil {
		return 0, false, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.acquires = append(store.acquires, time.Now())
	if store.held && time.Now().Before(store.expires) {
		return 0, false, nil
	}
	store.held, store.generation, store.expires = true, store.generation+1, time.Now().Add(LeaseLength)
	return store.generation, true, nil
}

func (store *scriptedLeaseStore) renew(ctx context.Context, generation int64) (bool, error) {
	if err := store.blocked(ctx); err != nil {
		return false, err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.takenOver || !store.held || generation != store.generation {
		return false, nil
	}
	store.renewals = append(store.renewals, time.Now())
	store.expires = time.Now().Add(LeaseLength)
	return true, nil
}

func (store *scriptedLeaseStore) release(ctx context.Context, generation int64) error {
	if err := store.blocked(ctx); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.held && generation == store.generation {
		store.held, store.expires = false, time.Now()
		store.releases = append(store.releases, time.Now())
	}
	return nil
}

func (store *scriptedLeaseStore) removeStaleNodes(ctx context.Context) error {
	if err := store.blocked(ctx); err != nil {
		return err
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.sweeps = append(store.sweeps, time.Now())
	return nil
}

func (store *scriptedLeaseStore) set(change func(*scriptedLeaseStore)) {
	store.mu.Lock()
	defer store.mu.Unlock()
	change(store)
}

func (store *scriptedLeaseStore) read() scriptedLeaseStore {
	store.mu.Lock()
	defer store.mu.Unlock()
	return scriptedLeaseStore{
		held: store.held, generation: store.generation, expires: store.expires,
		acquires: append([]time.Time(nil), store.acquires...), renewals: append([]time.Time(nil), store.renewals...),
		releases: append([]time.Time(nil), store.releases...), sweeps: append([]time.Time(nil), store.sweeps...),
	}
}

// leasedWork records each time the lease starts it and each time its context
// ends, and returns what the test tells it to.
type leasedWork struct {
	mu      sync.Mutex
	starts  []time.Time
	stops   []time.Time
	returns chan error // a value makes the running work return it at once
}

func newLeasedWork() *leasedWork { return &leasedWork{returns: make(chan error, 1)} }

func (work *leasedWork) run(ctx context.Context) error {
	work.mu.Lock()
	work.starts = append(work.starts, time.Now())
	work.mu.Unlock()
	select {
	case err := <-work.returns:
		return err
	case <-ctx.Done():
		work.mu.Lock()
		work.stops = append(work.stops, time.Now())
		work.mu.Unlock()
		return nil
	}
}

func (work *leasedWork) times() (starts, stops []time.Time) {
	work.mu.Lock()
	defer work.mu.Unlock()
	return append([]time.Time(nil), work.starts...), append([]time.Time(nil), work.stops...)
}

func scriptedLease(store *scriptedLeaseStore) (*Lease, *Registry) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	registry := &Registry{state: StateServing, draining: make(chan struct{}), logger: logger}
	return &Lease{registry: registry, store: store, logger: logger}, registry
}

func runLease(ctx context.Context, lease *Lease, work *leasedWork) <-chan error {
	finished := make(chan error, 1)
	go func() { finished <- lease.Run(ctx, work.run) }()
	return finished
}

func TestAHolderWhoseRenewalsAreBlockedStopsItsWorkBeforeTheLeaseExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, work := &scriptedLeaseStore{}, newLeasedWork()
		lease, _ := scriptedLease(store)
		ctx, cancel := context.WithCancel(t.Context())
		finished := runLease(ctx, lease, work)
		synctest.Wait()
		acquired := time.Now()
		if starts, _ := work.times(); len(starts) != 1 || !starts[0].Equal(acquired) {
			t.Fatalf("work starts = %v, want one on the first attempt at %s", starts, acquired)
		}
		if lease.registry.leaseHeld.Load() != 1 {
			t.Fatal("the node does not report that it holds the lease")
		}

		// The database stops answering before the first renewal.
		store.set(func(store *scriptedLeaseStore) { store.unreachable = true })
		expires := store.read().expires
		time.Sleep(LeaseLength + time.Second)
		synctest.Wait()

		_, stops := work.times()
		if len(stops) != 1 {
			t.Fatalf("work stops = %v, want exactly one", stops)
		}
		if got := stops[0].Sub(acquired); got != LeaseLocalDeadline {
			t.Fatalf("work stopped %s after the lease was granted, want %s", got, LeaseLocalDeadline)
		}
		if !stops[0].Before(expires) {
			t.Fatalf("work stopped at %s, which is not before the lease expired at %s", stops[0], expires)
		}
		if lease.registry.leaseHeld.Load() != 0 {
			t.Fatal("the node still reports that it holds the lease")
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

func TestTheLeaseIsRenewedEveryTenSecondsAndTheDeadlineFollowsTheLastRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, work := &scriptedLeaseStore{}, newLeasedWork()
		lease, _ := scriptedLease(store)
		ctx, cancel := context.WithCancel(t.Context())
		finished := runLease(ctx, lease, work)
		synctest.Wait()
		acquired := time.Now()

		time.Sleep(3*LeaseRenewInterval + time.Second)
		synctest.Wait()
		renewals := store.read().renewals
		if len(renewals) != 3 {
			t.Fatalf("renewals = %v, want three in 31 seconds", renewals)
		}
		for index, renewal := range renewals {
			if want := time.Duration(index+1) * LeaseRenewInterval; renewal.Sub(acquired) != want {
				t.Fatalf("renewal %d came %s after the lease was granted, want %s", index+1, renewal.Sub(acquired), want)
			}
		}
		if _, stops := work.times(); len(stops) != 0 {
			t.Fatalf("work stopped at %v while the lease was being renewed", stops)
		}

		store.set(func(store *scriptedLeaseStore) { store.unreachable = true })
		expires := store.read().expires
		time.Sleep(LeaseLength)
		synctest.Wait()
		_, stops := work.times()
		if len(stops) != 1 || stops[0].Sub(renewals[2]) != LeaseLocalDeadline || !stops[0].Before(expires) {
			t.Fatalf("work stops = %v, want one %s after the last renewal at %s and before the expiry at %s", stops, LeaseLocalDeadline, renewals[2], expires)
		}

		// When the database answers again and the old lease has expired, the node
		// takes the lease again at a new generation and restarts the work.
		store.set(func(store *scriptedLeaseStore) { store.unreachable = false })
		time.Sleep(LeaseLength)
		synctest.Wait()
		if starts, _ := work.times(); len(starts) != 2 || store.read().generation != 2 {
			t.Fatalf("work starts = %v at generation %d, want a second start at generation 2", starts, store.read().generation)
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

func TestWorkStopsWhenARenewalFindsAnotherHolderAndTheLeaseIsNotReleased(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, work := &scriptedLeaseStore{}, newLeasedWork()
		lease, _ := scriptedLease(store)
		ctx, cancel := context.WithCancel(t.Context())
		finished := runLease(ctx, lease, work)
		synctest.Wait()
		acquired := time.Now()

		store.set(func(store *scriptedLeaseStore) { store.takenOver = true })
		time.Sleep(LeaseRenewInterval + time.Second)
		synctest.Wait()
		_, stops := work.times()
		if len(stops) != 1 || stops[0].Sub(acquired) != LeaseRenewInterval {
			t.Fatalf("work stops = %v, want one at the first renewal", stops)
		}
		if read := store.read(); len(read.releases) != 0 || !read.held {
			t.Fatalf("a node that lost the lease released it: %#v", read.releases)
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

func TestTheLeaseIsReleasedOnACleanStopOnADrainAndWhenTheWorkReturns(t *testing.T) {
	failure := errors.New("fixture runner failed")
	for name, test := range map[string]struct {
		end       func(cancel context.CancelFunc, registry *Registry, work *leasedWork)
		want      error
		unplanned bool // Run returns although its context is still live
		wantStops int
	}{
		"clean stop": {end: func(cancel context.CancelFunc, _ *Registry, _ *leasedWork) { cancel() }, wantStops: 1},
		"drain": {end: func(_ context.CancelFunc, registry *Registry, _ *leasedWork) {
			registry.setState(StateDraining, DrainShutdown)
		}, wantStops: 1},
		"work fails": {end: func(_ context.CancelFunc, _ *Registry, work *leasedWork) { work.returns <- failure }, want: failure, unplanned: true},
		"work ends":  {end: func(_ context.CancelFunc, _ *Registry, work *leasedWork) { work.returns <- nil }, unplanned: true},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				store, work := &scriptedLeaseStore{}, newLeasedWork()
				lease, registry := scriptedLease(store)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				finished := runLease(ctx, lease, work)
				time.Sleep(time.Second)
				synctest.Wait()

				test.end(cancel, registry, work)
				synctest.Wait()
				ended := time.Now()
				read := store.read()
				if len(read.releases) != 1 || !read.releases[0].Equal(ended) || read.held {
					t.Fatalf("releases = %v, held = %v; want the lease released at once", read.releases, read.held)
				}
				if _, stops := work.times(); len(stops) != test.wantStops {
					t.Fatalf("work stops = %v, want %d", stops, test.wantStops)
				}
				if lease.registry.leaseHeld.Load() != 0 {
					t.Fatal("the node still reports that it holds the lease")
				}

				if name == "drain" {
					// A draining node keeps running and never asks for the lease again.
					time.Sleep(3 * LeaseLength)
					synctest.Wait()
					if read := store.read(); len(read.acquires) != 1 || read.held {
						t.Fatalf("a draining node asked for the lease again: %v", read.acquires)
					}
					select {
					case err := <-finished:
						t.Fatalf("Run() returned %v while the draining node was still serving", err)
					default:
					}
					cancel()
				}
				err := <-finished
				switch {
				case test.want != nil && !errors.Is(err, test.want):
					t.Fatalf("Run() = %v, want %v", err, test.want)
				case test.want == nil && test.unplanned && err == nil:
					t.Fatal("Run() = nil after the work ended on its own, want an error")
				case !test.unplanned && err != nil:
					t.Fatalf("Run() = %v", err)
				}
			})
		})
	}
}

func TestANodeWithoutTheLeaseAsksEveryTenSecondsAndRunsNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, work := &scriptedLeaseStore{held: true, generation: 7, expires: time.Now().Add(25 * time.Second)}, newLeasedWork()
		lease, _ := scriptedLease(store)
		ctx, cancel := context.WithCancel(t.Context())
		finished := runLease(ctx, lease, work)
		synctest.Wait()
		began := time.Now()

		time.Sleep(21 * time.Second)
		synctest.Wait()
		if starts, _ := work.times(); len(starts) != 0 {
			t.Fatalf("work started at %v while another node held the lease", starts)
		}
		time.Sleep(10 * time.Second)
		synctest.Wait()
		starts, _ := work.times()
		read := store.read()
		if len(starts) != 1 || starts[0].Sub(began) != 30*time.Second || read.generation != 8 {
			t.Fatalf("work starts = %v at generation %d, want one 30 seconds in, at generation 8", starts, read.generation)
		}
		for index, attempt := range read.acquires {
			if want := time.Duration(index) * LeaseRenewInterval; attempt.Sub(began) != want {
				t.Fatalf("attempt %d came %s in, want %s", index+1, attempt.Sub(began), want)
			}
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

func TestTheHolderRemovesStaleNodesWhenItTakesTheLeaseAndEveryMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store, work := &scriptedLeaseStore{}, newLeasedWork()
		lease, _ := scriptedLease(store)
		ctx, cancel := context.WithCancel(t.Context())
		finished := runLease(ctx, lease, work)
		synctest.Wait()
		began := time.Now()

		time.Sleep(2*time.Minute + time.Second)
		synctest.Wait()
		sweeps := store.read().sweeps
		if len(sweeps) != 3 {
			t.Fatalf("sweeps = %v, want one on taking the lease and one each minute", sweeps)
		}
		for index, sweep := range sweeps {
			if want := time.Duration(index) * time.Minute; sweep.Sub(began) != want {
				t.Fatalf("sweep %d came %s in, want %s", index+1, sweep.Sub(began), want)
			}
		}
		cancel()
		if err := <-finished; err != nil {
			t.Fatalf("Run() = %v", err)
		}
	})
}

func TestTheLeaseRefusesMissingDependencies(t *testing.T) {
	store := &scriptedLeaseStore{}
	lease, _ := scriptedLease(store)
	work := func(context.Context) error { return nil }
	if _, err := NewLease(nil); err == nil {
		t.Fatal("NewLease() accepted no registry")
	}
	if err := (*Lease)(nil).Run(t.Context(), work); err == nil {
		t.Fatal("Run() accepted no lease")
	}
	if err := lease.Run(t.Context(), nil); err == nil {
		t.Fatal("Run() accepted no work")
	}
	if got := store.read().acquires; len(got) != 0 {
		t.Fatalf("a refused lease asked the store: %v", got)
	}
}
