package advisory

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
)

// The daily refresh is due 24 hours after the last stored one. Each runtime
// below is a server that has just started, or has just been given the scheduled
// work: it knows only what the database holds.
func TestPeriodicRefreshFollowsTheLastStoredRefresh(t *testing.T) {
	harness := startAdvisoryReadSchema(t)
	pool := harness.ApplicationPool()

	start := func() (stop func()) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		// With the providers off a refresh contacts nothing and is still stored.
		runtime, err := NewRuntime(ctx, pool, config.AdvisoryConfig{}, WithProviderSwitch(func(context.Context) bool { return false }))
		if err != nil {
			t.Fatal(err)
		}
		finished := make(chan error, 1)
		go func() { finished <- runtime.RunPeriodicRefresh(ctx) }()
		return func() {
			t.Helper()
			cancel()
			if err := <-finished; err != nil {
				t.Fatalf("RunPeriodicRefresh() = %v", err)
			}
			for runtime.Scheduler.Running() {
				time.Sleep(time.Millisecond)
			}
		}
	}
	stored := func() (count int) {
		t.Helper()
		if err := pool.QueryRow(t.Context(), `SELECT count(*) FROM advisory_refreshes`).Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}
	wait := func(want int, why string) {
		t.Helper()
		for deadline := time.Now().Add(20 * time.Second); stored() < want; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d refreshes are stored after 20 seconds, want %d", why, stored(), want)
			}
		}
	}
	unchanged := func(want int, during time.Duration, why string) {
		t.Helper()
		for deadline := time.Now().Add(during); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if got := stored(); got != want {
				t.Fatalf("%s: %d refreshes are stored, want %d", why, got, want)
			}
		}
	}
	// Moves every stored refresh to one age.
	age := func(age time.Duration) {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `UPDATE advisory_refreshes SET inventory_as_of=moved.at, provider_as_of=moved.at, completed_at=moved.at
			FROM (SELECT clock_timestamp()-make_interval(secs => $1::float8) AS at) moved`, age.Seconds()); err != nil {
			t.Fatal(err)
		}
	}
	record := func() {
		t.Helper()
		if _, err := pool.Exec(t.Context(), `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
			SELECT $1,'multi','disabled',at,at,at FROM (SELECT clock_timestamp() AS at) moment`, uuid.New()); err != nil {
			t.Fatal(err)
		}
	}

	record()
	age(25 * time.Hour)
	stop := start()
	wait(2, "a refresh was already due when the server started")
	stop()

	// A restart, and a second server beside it, find a recent refresh.
	stopFirst, stopSecond := start(), start()
	unchanged(2, 2*time.Second, "servers started just after a refresh")
	stopFirst()
	stopSecond()

	// What is left of the day still counts after a restart.
	age(24*time.Hour - 8*time.Second)
	stop = start()
	unchanged(2, time.Second, "a refresh is due in eight seconds")
	wait(3, "the day of the last refresh ended")
	stop()

	// A refresh that another server stores in the meantime starts a new day.
	age(24*time.Hour - 8*time.Second)
	stop = start()
	record()
	unchanged(4, 11*time.Second, "another server stored a refresh")
	stop()
}
