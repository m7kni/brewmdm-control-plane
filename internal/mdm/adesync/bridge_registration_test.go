package adesync

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

// Seed only through production observation writers; no SQL-crafted qualified
// receipt may hide a missing registration, baseline or readback invariant.
func seedRegistrationAssignment(ctx context.Context, t *testing.T, store *PostgresStore, b Binding) {
	t.Helper()
	profile := "profile"
	status := ade.ProfileStatus("assigned")
	full := func() {
		t.Helper()
		tx, err := store.BeginSync(ctx, b)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Close(ctx)
		if err = tx.Reset(ctx); err != nil {
			t.Fatal(err)
		}
		if err = tx.Apply(ctx, []ade.Device{{SerialNumber: "A", ProfileUUID: &profile, ProfileStatus: &status}}, fixtureNow); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx, Cursor{"CHECKPOINT", fixtureNow}); err != nil {
			t.Fatal(err)
		}
	}
	full()
	if err := store.PutDefinedProfile(ctx, b, profile, Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Registration fixture"}); err != nil {
		t.Fatal(err)
	}
	service, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
		return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
	}), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Assign(ctx, profile, []string{"A"}); err != nil {
		t.Fatal(err)
	}
	full()
}

type registrationResult struct {
	tx  SyncTransaction
	err error
}

func startRegistration(ctx context.Context, t *testing.T, store *PostgresStore, b Binding) (context.CancelFunc, func() registrationResult) {
	t.Helper()
	work, cancel := context.WithTimeout(ctx, 10*time.Second)
	results := make(chan registrationResult, 1)
	go func() { tx, err := store.BeginSync(work, b); results <- registrationResult{tx, err} }()
	received := false
	t.Cleanup(func() {
		cancel()
		if !received {
			select {
			case result := <-results:
				if result.tx != nil {
					result.tx.Close(context.Background())
				}
			case <-time.After(2 * time.Second):
				t.Error("BeginSync did not finish after cancellation")
			}
		}
	})
	return cancel, func() registrationResult {
		t.Helper()
		select {
		case result := <-results:
			received = true
			return result
		case <-work.Done():
			// A cancelled database operation must still return and release its pool slot.
			select {
			case result := <-results:
				received = true
				return result
			case <-time.After(2 * time.Second):
				t.Fatal("BeginSync did not return after deadline")
				return registrationResult{}
			}
		}
	}
}

func waitRegistrationLock(ctx context.Context, t *testing.T, observer *pgxpool.Pool, pid int) {
	t.Helper()
	wait, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		if err := observer.QueryRow(wait, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid=$1 AND wait_event_type='Lock' AND query LIKE '%mdm_ade_sync_state%')`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-wait.Done():
			t.Fatal("production BeginSync did not reach the state fence")
		case <-tick.C:
		}
	}
}

func TestBridgeRegistrationRetainsReaderFence(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	seedRegistrationAssignment(ctx, t, store, b)
	// One writer connection also catches any registration->page pool reacquisition
	// attempted before the registration transaction has released its connection.
	config := h.ApplicationPool().Config()
	config.MaxConns = 1
	writers, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writers.Close)
	writer, err := NewPostgresStore(writers)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = writers.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	reader, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback(ctx) }()
	admitted, err := ReadBridgeAssignment(ctx, reader, b, "A", "profile")
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		t.Helper()
		var n int
		if err := reader.QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2`, b.ServerID, b.CredentialVersion).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := count()
	stable := func() bool {
		t.Helper()
		got, err := ReadBridgeAssignment(ctx, reader, b, "A", "profile")
		return err == nil && got.ReceiptID == admitted.ReceiptID
	}
	// Cancellation while registration waits on an existing qualified reader must
	// not publish a failed attempt behind that reader's retained admission fence.
	cancelWaiting, finishCancelled := startRegistration(ctx, t, writer, b)
	waitRegistrationLock(ctx, t, h.AdminPool(), pid)
	cancelWaiting()
	cancelled := finishCancelled()
	if cancelled.tx != nil {
		cancelled.tx.Close(ctx)
		t.Fatal("cancelled BeginSync returned a page transaction")
	}
	if !errors.Is(cancelled.err, ErrUnavailable) {
		t.Fatalf("cancelled lock wait classification: %v", cancelled.err)
	}
	afterCancellation := count()
	stableAfterCancellation := stable()
	if err = writers.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	// A second live registration must also wait until the admitted reader commits.
	// Its subsequently failed page transaction must retain its separately committed
	// attempt and invalidate the old evidence, but only after that reader releases.
	_, finish := startRegistration(ctx, t, writer, b)
	waitRegistrationLock(ctx, t, h.AdminPool(), pid)
	during := count()
	stableBeforeCommit := stable()
	if err = reader.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	result := finish()
	if result.err != nil {
		t.Fatal(result.err)
	}
	result.tx.Close(ctx) // intentional page failure, never a completed empty sync
	later, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, readErr := ReadBridgeAssignment(ctx, later, b, "A", "profile")
	_ = later.Rollback(ctx)
	if !errors.Is(readErr, ErrBridgeAssignmentUnproven) {
		t.Fatalf("failed registered attempt did not invalidate old evidence after reader commit: %v", readErr)
	}
	var after int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2`, b.ServerID, b.CredentialVersion).Scan(&after); err != nil {
		t.Fatal(err)
	}
	t.Logf("reader fence: attempts before=%d after_cancel=%d while_held=%d after_release=%d; qualification stable=%t/%t", before, afterCancellation, during, after, stableAfterCancellation, stableBeforeCommit)
	if afterCancellation != before || during != before || !stableAfterCancellation || !stableBeforeCommit || after != before+1 {
		t.Fatal("durable attempt registration invalidated qualified evidence behind the retained reader fence")
	}
	// Failure under a different credential version cannot poison the old version's
	// latest-attempt predicate if it never commits a new version's page state.
	seedRegistrationAssignment(ctx, t, store, b)
	other, err := writer.BeginSync(ctx, Binding{"server", "v2"})
	if err != nil {
		t.Fatal(err)
	}
	other.Close(ctx)
	scoped, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = scoped.Rollback(ctx) }()
	if _, err = ReadBridgeAssignment(ctx, scoped, b, "A", "profile"); err != nil {
		t.Fatalf("different-version failed attempt invalidated current evidence: %v", err)
	}
	if _, err = ReadBridgeAssignment(ctx, scoped, Binding{"server", "v2"}, "A", "profile"); !errors.Is(err, ErrBridgeAssignmentUnproven) {
		t.Fatalf("different-version authority admitted: %v", err)
	}
}

func TestBridgeRegistrationFirstStateAndCancellation(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	config := h.ApplicationPool().Config()
	config.MaxConns = 1
	writers, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(writers.Close)
	writer, err := NewPostgresStore(writers)
	if err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = writers.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	b := Binding{"first-server", "v1"}
	creator, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = creator.Rollback(ctx) }()
	if _, err = creator.Exec(ctx, `INSERT INTO mdm_ade_sync_state(server_id,credential_version) VALUES($1,$2)`, b.ServerID, b.CredentialVersion); err != nil {
		t.Fatal(err)
	}
	stop, finish := startRegistration(ctx, t, writer, b)
	waitRegistrationLock(ctx, t, h.AdminPool(), pid)
	stop()
	result := finish()
	if result.tx != nil {
		result.tx.Close(ctx)
		t.Fatal("cancelled first-state race returned a page transaction")
	}
	if !errors.Is(result.err, ErrUnavailable) {
		t.Fatalf("cancelled first-state wait classification: %v", result.err)
	}
	if err = creator.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var states, attempts int
	counts := func() {
		t.Helper()
		if err = h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_sync_state WHERE server_id=$1),(SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1)`, b.ServerID).Scan(&states, &attempts); err != nil {
			t.Fatal(err)
		}
	}
	counts()
	if states != 0 || attempts != 0 {
		t.Fatalf("cancelled first-state registration committed orphan evidence: states=%d attempts=%d", states, attempts)
	}
	// With no committed state, production BeginSync must create and commit the
	// fence together with the attempt, before its rollback-able page transaction.
	first, err := writer.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if first.Cursor().Value != "" {
		t.Fatal("first server acquired a foreign checkpoint")
	}
	first.Close(ctx)
	counts()
	if states != 1 || attempts != 1 {
		t.Fatalf("page rollback lost first-state durable registration: states=%d attempts=%d", states, attempts)
	}
	// Recovery establishes a real full baseline, not a synthetic receipt for the
	// failed first attempt. This also exercises reuse of the single writer slot.
	full, err := writer.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	defer full.Close(ctx)
	if err = full.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if err = full.Commit(ctx, Cursor{"RECOVERED", fixtureNow}); err != nil {
		t.Fatal(err)
	}
	var complete int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sync_receipts WHERE server_id=$1 AND full_fetch`, b.ServerID).Scan(&complete); err != nil || complete != 1 {
		t.Fatalf("first-state recovery baseline: %d %v", complete, err)
	}
	counts()
	if states != 1 || attempts != 2 {
		t.Fatalf("first-state recovery overwrote failed-attempt history: %d %d", states, attempts)
	}
	// A context cancelled before registration never creates either row.
	alreadyCancelled, stopCancelled := context.WithCancel(ctx)
	stopCancelled()
	if tx, err := store.BeginSync(alreadyCancelled, Binding{"cancelled-server", "v1"}); err == nil {
		if tx != nil {
			tx.Close(ctx)
		}
		t.Fatal("pre-cancelled BeginSync succeeded")
	}
	var orphan bool
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_sync_state WHERE server_id='cancelled-server') OR EXISTS(SELECT 1 FROM mdm_ade_sync_attempts WHERE server_id='cancelled-server')`).Scan(&orphan); err != nil || orphan {
		t.Fatalf("pre-cancelled registration created state/evidence: %v %v", orphan, err)
	}
}
