package testdb

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type resetWaiter struct {
	testing.TB
	ctx context.Context
}

func (w resetWaiter) Context() context.Context { return w.ctx }

// Six serial drops can take longer together than any single reset is
// allowed to run. Waiting must still stop when the calling test ends.
func TestQueuedResetRespectsCallerCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		old := resetDrop
		defer func() { resetDrop = old }()
		resetDrop = make(chan struct{}, 1)
		resetDrop <- struct{}{}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		time.AfterFunc(31*time.Second, cancel)
		got := runRecorded(t, func(tb testing.TB) {
			new(Harness).Reset(resetWaiter{tb, ctx})
		})
		if !strings.Contains(got, "wait to reset PostgreSQL harness: context canceled") {
			t.Fatalf("queued reset stopped for %q, want caller cancellation", got)
		}
	})
}

// slotRequest is one acquire running in the background of a synctest bubble.
type slotRequest struct{ release func() }

func requestSlot(s *harnessSlots, name string, parallel int) *slotRequest {
	request := &slotRequest{}
	go func() { request.release = s.acquire(name, parallel) }()
	synctest.Wait()
	return request
}

func (r *slotRequest) granted() bool {
	synctest.Wait()
	return r.release != nil
}

func TestHarnessSlotsHoldATestBackUntilOneIsFreed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newHarnessSlots(2)
		first, second := requestSlot(s, "TestA", 8), requestSlot(s, "TestB", 8)
		if !first.granted() || !second.granted() {
			t.Fatal("a test waited while a slot was free")
		}
		third := requestSlot(s, "TestC", 8)
		if third.granted() {
			t.Fatal("a third test got a slot while two were open")
		}
		first.release()
		if !third.granted() {
			t.Fatal("the waiting test got no slot after one was freed")
		}
	})
}

// A holder cannot finish before its own second harness or its subtests do, so
// neither may wait for it. Those harnesses still count against other tests.
func TestHarnessSlotsNeverHoldBackAHoldersOwnFamily(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newHarnessSlots(1)
		parent := requestSlot(s, "TestA", 8)
		again := requestSlot(s, "TestA", 8)
		subtest := requestSlot(s, "TestA/case/inner", 8)
		if !again.granted() || !subtest.granted() {
			t.Fatal("a test waited on its own family")
		}
		// The name shares a prefix only: this is another test.
		other := requestSlot(s, "TestAB", 8)
		for _, held := range []*slotRequest{subtest, again, parent} {
			if other.granted() {
				t.Fatal("an unrelated test passed the limit")
			}
			held.release()
		}
		if !other.granted() {
			t.Fatal("the unrelated test got no slot once the family had finished")
		}
	})
}

// Parents parked behind their parallel subtests can hold every slot while every
// test that go test lets run is waiting. One must be let in, or nothing ends.
func TestHarnessSlotsLetTheLastRunnableTestIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newHarnessSlots(1)
		parked := requestSlot(s, "TestParent", 2)
		first := requestSlot(s, "TestB", 2)
		if first.granted() {
			t.Fatal("a test passed the limit while another could still run")
		}
		last := requestSlot(s, "TestC", 2)
		if !last.granted() {
			t.Fatal("every runnable test was left waiting")
		}
		last.release()
		if first.granted() {
			t.Fatal("a test passed the limit once another could run again")
		}
		parked.release()
		if !first.granted() {
			t.Fatal("the waiting test got no slot after the parent finished")
		}
	})
}

// Run with -parallel above the limit, or on a host with that many CPUs, this
// shows that Main lowered it.
func TestMainKeepsParallelTestsWithinTheHarnessLimit(t *testing.T) {
	if got := testParallelism(); got > maxOpenHarnesses {
		t.Fatalf("-parallel is %d, above the %d harnesses that may be open", got, maxOpenHarnesses)
	}
}
