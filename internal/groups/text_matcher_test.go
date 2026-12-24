package groups

import (
	"strconv"
	"testing"
)

func TestExtendedTextMatcherIsPreparedOncePerPredicate(t *testing.T) {
	for _, test := range []struct {
		predicate Predicate
		// The most allocations one further subject may cost. A regex run may
		// allocate a few when the race detector empties its pool.
		limit float64
	}{
		{Predicate{Fact: "hardware_model", Op: "matches", Value: `^(MacBook|Macmini|iMac)(Air|Pro)?[0-9]{1,2},[0-9]+$`}, 10},
		{Predicate{Fact: "hardware_model", Op: "one_of", Value: "iPad16,1\n iPhone17,1 \nMac16,1"}, 0},
	} {
		if got := matchExtendedText("Mac16,1", test.predicate); got != matchTrue && test.predicate.Op == "one_of" {
			t.Fatalf("%s: verdict=%v, want true", test.predicate.Op, got)
		}
		if got := testing.AllocsPerRun(100, func() { matchExtendedText("Mac16,1", test.predicate) }); got > test.limit {
			t.Errorf("%s: %v allocations for a further subject, want at most %v", test.predicate.Op, got, test.limit)
		}
	}
}

// One operation is one evaluation of 10,000 subjects.
func BenchmarkFleetExtendedText(b *testing.B) {
	predicates := []Predicate{
		{Op: "matches", Value: `^MacBook(Air|Pro)[0-9]+,[0-9]+$`},
		{Op: "matches", Value: `^Macmini[0-9]+,[0-9]+$`},
		{Op: "matches", Value: `^Mac1[4-6],[0-9]+$`},
		{Op: "one_of", Value: "iPad16,1\niPad16,2\niPhone17,1\niPhone17,2\nMac16,1"},
	}
	subjects := make([]string, 10_000)
	for i := range subjects {
		subjects[i] = "Mac16," + strconv.Itoa(i%16)
	}
	b.ReportAllocs()
	for b.Loop() {
		for _, subject := range subjects {
			for _, predicate := range predicates {
				matchExtendedText(subject, predicate)
			}
		}
	}
}
