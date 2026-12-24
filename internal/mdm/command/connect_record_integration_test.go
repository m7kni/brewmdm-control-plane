//go:build !no_testdb

package command

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// The connect path records the last MDM connect, Idle polls included, and
// rewrites it at most once per connectRecordInterval.
func TestConnectRecordsLastConnectAndThrottlesTheWrite(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := context.Background()
	id := seedQueueEnrolment(ctx, t, h, "connect-record")
	other := seedQueueEnrolment(ctx, t, h, "connect-record-other")
	queue := NewPostgresQueue(h.ApplicationPool())
	start := time.Date(2026, time.October, 29, 9, 0, 0, 0, time.UTC)
	connect := func(at time.Time, enrolment uuid.UUID) {
		t.Helper()
		queue.now = func() time.Time { return at }
		if _, err := queue.ReportAndNext(ctx, enrolment, Result{Status: "Idle"}); err != nil {
			t.Fatal(err)
		}
	}
	stored := func(enrolment uuid.UUID) (time.Time, bool) {
		t.Helper()
		var at time.Time
		rows, err := h.ApplicationPool().Query(ctx, `SELECT last_connect_at FROM mdm_enrolment_connects WHERE enrolment_id=$1`, enrolment)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		if !rows.Next() {
			return time.Time{}, false
		}
		if err = rows.Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.UTC(), true
	}
	if _, ok := stored(id); ok {
		t.Fatal("a connect row exists before any connect")
	}
	connect(start, id)
	if at, ok := stored(id); !ok || !at.Equal(start) {
		t.Fatalf("first Idle connect not recorded: %v %v", at, ok)
	}
	// Within the interval the stored value is left untouched.
	connect(start.Add(connectRecordInterval-time.Second), id)
	if at, _ := stored(id); !at.Equal(start) {
		t.Fatalf("throttle did not skip the write: %v", at)
	}
	connect(start.Add(30*time.Minute), id)
	if at, _ := stored(id); !at.Equal(start) {
		t.Fatalf("throttle did not skip the write: %v", at)
	}
	// At the interval it is rewritten, to the new connect time.
	later := start.Add(connectRecordInterval)
	connect(later, id)
	if at, _ := stored(id); !at.Equal(later) {
		t.Fatalf("stale value not rewritten: %v", at)
	}
	// Another enrolment has its own row, and the first connect did not touch it.
	if _, ok := stored(other); ok {
		t.Fatal("connect recorded against the wrong enrolment")
	}
	connect(later.Add(time.Minute), other)
	if at, ok := stored(other); !ok || !at.Equal(later.Add(time.Minute)) {
		t.Fatalf("second enrolment not recorded: %v %v", at, ok)
	}
	// A connect never touches mdm_enrolments, so its token facts stay put.
	var tally int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT token_update_tally FROM mdm_enrolments WHERE id=$1`, id).Scan(&tally); err != nil || tally != 1 {
		t.Fatalf("enrolment row changed: tally=%d err=%v", tally, err)
	}
}

// The first contact after an accepted push is recorded inside the write
// throttle, so a push observation can resolve; later contact is throttled.
func TestConnectInsideThrottleIsRecordedAfterAcceptedPush(t *testing.T) {
	t.Parallel()
	h := startCommandSchema(t)
	ctx := context.Background()
	id := seedQueueEnrolment(ctx, t, h, "connect-after-push")
	start := time.Date(2026, time.October, 29, 9, 0, 0, 0, time.UTC)
	connect := func(at time.Time) {
		t.Helper()
		if err := RecordConnect(ctx, h.ApplicationPool(), id, at); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() time.Time {
		t.Helper()
		var at time.Time
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT last_connect_at FROM mdm_enrolment_connects WHERE enrolment_id=$1`, id).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at.UTC()
	}
	connect(start)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_push_observations(enrolment_id,outcome,observed_at) VALUES($1,'accepted',$2)`, id, start.Add(10*time.Minute)); err != nil {
		t.Fatal(err)
	}
	connect(start.Add(5 * time.Minute)) // before the push: throttled
	if at := stored(); !at.Equal(start) {
		t.Fatalf("contact before the push rewrote the row: %v", at)
	}
	after := start.Add(11 * time.Minute)
	connect(after)
	if at := stored(); !at.Equal(after) {
		t.Fatalf("first contact after an accepted push not recorded: %v", at)
	}
	connect(after.Add(time.Minute)) // push now older than the stored contact: throttled
	if at := stored(); !at.Equal(after) {
		t.Fatalf("later contact inside the throttle rewrote the row: %v", at)
	}
}
