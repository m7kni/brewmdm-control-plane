package adesync

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// AC1: while Apple holds a page response, an enrolment reading the same
// server's sync state must complete without waiting for the sync to finish.
func TestADESyncAllowsEnrolmentReadWhileAppleHoldsPage(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	seedRegistrationAssignment(ctx, t, store, b)

	pageEntered := make(chan struct{})
	releasePage := make(chan struct{})
	var enterOnce, releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(releasePage) }) }

	s, err := New(wireClient(t, func(r *http.Request) (*http.Response, error) {
		enterOnce.Do(func() { close(pageEntered) })
		select {
		case <-releasePage:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		return reply(200, page("AFTER-HOLD", false, `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:02Z"}`)), nil
	}), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fixtureNow }

	syncDone := make(chan error, 1)
	go func() {
		_, err := s.SyncWithSummary(ctx)
		syncDone <- err
	}()
	var syncErr error
	var waitOnce sync.Once
	waitSync := func() error {
		waitOnce.Do(func() {
			syncErr = <-syncDone
		})
		return syncErr
	}
	t.Cleanup(func() {
		release()
		_ = waitSync()
	})

	select {
	case <-pageEntered:
	case err := <-syncDone:
		waitOnce.Do(func() { syncErr = err })
		t.Fatalf("sync finished before Apple page request arrived: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}

	enrolCtx, enrolCancel := context.WithTimeout(ctx, 2*time.Second)
	defer enrolCancel()
	tx, err := h.ApplicationPool().BeginTx(enrolCtx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatalf("begin enrolment tx: %v", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err := HoldBridgeAssignmentFence(enrolCtx, tx, b.ServerID); err != nil {
		t.Fatalf("enrolment sync-state read blocked while Apple held page response: %v", err)
	}
	got, err := ReadBridgeAssignment(enrolCtx, tx, b, "A", "profile")
	if err != nil || got.ReceiptID == "" {
		t.Fatalf("enrolment assignment read failed while Apple held page response: receipt=%q err=%v", got.ReceiptID, err)
	}
	if err := tx.Commit(enrolCtx); err != nil {
		t.Fatalf("commit enrolment tx: %v", err)
	}

	release()
	if err := waitSync(); err != nil {
		t.Fatalf("sync failed after Apple released page response: %v", err)
	}
	var saved string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "AFTER-HOLD" {
		t.Fatalf("cursor after held sync = %q (err=%v), want AFTER-HOLD", saved, err)
	}
}
