package testdb

import (
	"context"
	"flag"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// maxOpenHarnesses bounds the databases a test binary has open at once.
// Parallel tests otherwise follow GOMAXPROCS, and each harness keeps at least
// six connections open on one server with max_connections=300.
const maxOpenHarnesses = 16

var slots = newHarnessSlots(maxOpenHarnesses)

// harnessSlots counts open harnesses by the test that owns them. A test waits
// for a slot while limit harnesses are open, except where waiting could never
// end:
//
//   - A test whose own name, or a parent test's name, already holds a slot is
//     let in at once. That holder cannot finish before this test does.
//   - The last test that go test's -parallel limit lets run is let in at once.
//     With every running test waiting here, the only holders left are parents
//     parked until their parallel subtests get a turn, which they cannot get.
//
// Those harnesses are counted, so the limit can be passed but not by a test
// that could have waited.
type harnessSlots struct {
	mu      sync.Mutex
	freed   *sync.Cond
	limit   int
	open    int
	waiting int
	holders map[string]int
}

func newHarnessSlots(limit int) *harnessSlots {
	s := &harnessSlots{limit: limit, holders: map[string]int{}}
	s.freed = sync.NewCond(&s.mu)
	return s
}

// acquire takes a slot for the named test and returns the call that frees it.
// parallel is the number of tests go test runs at once.
func (s *harnessSlots) acquire(name string, parallel int) func() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.heldByFamily(name) {
		s.waiting++
		for s.open >= s.limit && s.waiting < parallel {
			s.freed.Wait()
		}
		s.waiting--
	}
	s.open++
	s.holders[name]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.open--
		if s.holders[name]--; s.holders[name] == 0 {
			delete(s.holders, name)
		}
		s.freed.Broadcast()
	}
}

// heldByFamily reports whether the named test or one of its parents holds a
// slot. The caller holds mu.
func (s *harnessSlots) heldByFamily(name string) bool {
	for {
		if s.holders[name] > 0 {
			return true
		}
		cut := strings.LastIndexByte(name, '/')
		if cut < 0 {
			return false
		}
		name = name[:cut]
	}
}

// takeHarnessSlot holds a slot until the test ends. Call it before registering
// any other cleanup, so that the slot is freed only once the pools are closed
// and the database is dropped. A test calls t.Parallel before it starts a
// harness: one that parks while it holds a slot could leave serial tests
// waiting on it.
func takeHarnessSlot(t testing.TB) {
	t.Helper()
	t.Cleanup(slots.acquire(t.Name(), testParallelism()))
}

// capTestParallelism lowers -parallel, which defaults to the CPU count, to the
// harness limit. A test past that limit would only wait for a slot, and tests
// start their context deadline before they ask for a harness, so on a host
// with many CPUs the wait used the deadline up.
func capTestParallelism() {
	flag.Parse()
	if testParallelism() > maxOpenHarnesses {
		if err := flag.Set("test.parallel", strconv.Itoa(maxOpenHarnesses)); err != nil {
			panic(err)
		}
	}
}

// testParallelism is the binary's -parallel value.
func testParallelism() int {
	if value := flag.Lookup("test.parallel"); value != nil {
		if getter, ok := value.Value.(flag.Getter); ok {
			if parallel, ok := getter.Get().(int); ok {
				return parallel
			}
		}
	}
	return 1
}

// logConnections logs the server's client connections as the test ends, while
// its own pools are still open. The server refuses connections past
// max_connections=300, and the highest figure in a -v run shows how near a
// package comes to that.
func logConnections(t testing.TB, maintenance *pgxpool.Pool) {
	t.Helper()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var connections int
		if err := maintenance.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE backend_type = 'client backend'").Scan(&connections); err != nil {
			t.Logf("count postgres client connections: %v", err)
			return
		}
		t.Logf("postgres client connections: %d", connections)
	})
}
