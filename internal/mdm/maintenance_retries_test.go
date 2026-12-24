package mdm

import (
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestMaintenanceRetriesAcrossPagesAndRecovery(t *testing.T) {
	var retries EnrolmentRetries
	first, second := uuid.New(), uuid.New()
	retries.Advance(true)
	retries.Record(first, true)
	for range 8 {
		retries.Advance(false)
		if !retries.Ready(second) || !retries.Pending(first) {
			t.Fatal("lost a warning or deferred an unrelated target during paging")
		}
	}
	retries.Advance(true)
	if !retries.Ready(first) {
		t.Fatal("long page walk should satisfy the retry delay")
	}
	retries.Record(first, true)
	retries.Advance(true)
	if paused := retries.Paused(); len(paused) != 1 || paused[0] != first || retries.Ready(first) {
		t.Fatal("second failure did not wait two ticks")
	}
	retries.Advance(true)
	if len(retries.Paused()) != 0 || !retries.Ready(first) {
		t.Fatal("retry overdue")
	}
	retries.Record(first, false)
	if retries.Pending(first) {
		t.Fatal("successful target still pending")
	}
	retries.Record(first, true)
	retries.Advance(true)
	if !retries.Ready(first) {
		t.Fatal("successful recovery did not reset backoff")
	}
	retries.Record(first, true)
	retries.Advance(true)
	retries.Advance(true)
	if retries.Pending(first) {
		t.Fatal("retired target left a warning behind")
	}
}

func TestMaintenanceTargetFailurePreservesCauseAndNeverHidesSharedFailure(t *testing.T) {
	item := errors.New("item")
	batch := errors.New("batch")
	err := TargetFailures(item)
	if TargetFailures(nil) != nil || !errors.Is(err, item) || err.Error() != item.Error() || !IsTargetDeferred(err) || IsTargetDeferred(errors.Join(err, batch)) {
		t.Fatal("only a completed scan with item failures should defer")
	}
}
