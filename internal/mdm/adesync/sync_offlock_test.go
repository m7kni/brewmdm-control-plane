package adesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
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

func commitExternalSync(ctx context.Context, store *PostgresStore, b Binding, full bool, serial, cursor string) error {
	tx, err := store.BeginSync(ctx, b)
	if err != nil {
		return err
	}
	defer tx.Close(ctx)
	if full {
		if err = tx.Reset(ctx); err != nil {
			return err
		}
	}
	op := ade.OperationType("added")
	opDate := fixtureNow.Add(time.Second)
	d := ade.Device{SerialNumber: serial}
	if !full {
		d.OpType = &op
		d.OpDate = &opDate
	}
	if err = tx.Apply(ctx, []ade.Device{d}, fixtureNow); err != nil {
		return err
	}
	return tx.Commit(ctx, Cursor{cursor, fixtureNow})
}

// AC2: if the cursor or credential changes while pages are being read, the sync
// discards the fetched pages without storing them and restarts from current state.
func TestADESyncDiscardsAndRestartsWhenStateChangesMidFetch(t *testing.T) {
	t.Parallel()
	t.Run("cursor-changed", func(t *testing.T) {
		h, store := database(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b := Binding{"server", "v1"}
		if err := commitExternalSync(ctx, store, b, true, "SEED", "C0"); err != nil {
			t.Fatal(err)
		}

		calls := 0
		s, err := New(wireClient(t, func(r *http.Request) (*http.Response, error) {
			calls++
			var input struct {
				Cursor string `json:"cursor"`
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				return nil, err
			}
			switch calls {
			case 1:
				if r.URL.Path != "/devices/sync" || input.Cursor != "C0" {
					return nil, fmt.Errorf("call 1 got %s cursor=%q", r.URL.Path, input.Cursor)
				}
				if err := commitExternalSync(ctx, store, b, false, "OTHER", "C1"); err != nil {
					return nil, err
				}
				return reply(200, page("STALE-CURSOR", false, `{"serial_number":"STALE","op_type":"added","op_date":"2030-01-01T00:00:05Z"}`)), nil
			case 2:
				if r.URL.Path != "/devices/sync" || input.Cursor != "C1" {
					return nil, fmt.Errorf("call 2 got %s cursor=%q, want /devices/sync C1", r.URL.Path, input.Cursor)
				}
				return reply(200, page("C2", false, `{"serial_number":"FRESH","op_type":"added","op_date":"2030-01-01T00:00:06Z"}`)), nil
			default:
				return nil, fmt.Errorf("unexpected call %d", calls)
			}
		}), store, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return fixtureNow }

		summary, err := s.SyncWithSummary(ctx)
		if err != nil {
			t.Fatalf("sync failed after mid-fetch cursor change: %v", err)
		}
		if calls != 2 || summary.Mode != "incremental" || summary.Pages != 1 || summary.DevicesSeen != 1 || summary.ReadbackRowsWritten != 1 {
			t.Fatalf("unexpected restart summary: calls=%d summary=%+v", calls, summary)
		}
		var staleDevices, staleOps, staleObs int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='STALE'),
 (SELECT count(*) FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number='STALE'),
 (SELECT count(*) FROM mdm_ade_bridge_observations WHERE serial_number='STALE')`, b.ServerID).Scan(&staleDevices, &staleOps, &staleObs); err != nil {
			t.Fatal(err)
		}
		if staleDevices != 0 || staleOps != 0 || staleObs != 0 {
			t.Fatalf("discarded page stored rows: devices=%d ops=%d obs=%d", staleDevices, staleOps, staleObs)
		}
		var kept int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number IN ('OTHER','FRESH')`, b.ServerID).Scan(&kept); err != nil || kept != 2 {
			t.Fatalf("expected OTHER and FRESH devices, count=%d err=%v", kept, err)
		}
		var saved string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "C2" {
			t.Fatalf("cursor=%q err=%v, want C2", saved, err)
		}
	})

	t.Run("credential-changed", func(t *testing.T) {
		h, store := database(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b := Binding{"server", "v1"}
		if err := commitExternalSync(ctx, store, b, true, "SEED", "C0"); err != nil {
			t.Fatal(err)
		}

		calls := 0
		s, err := New(wireClient(t, func(r *http.Request) (*http.Response, error) {
			calls++
			var input struct {
				Cursor string `json:"cursor"`
			}
			if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
				return nil, err
			}
			switch calls {
			case 1:
				if r.URL.Path != "/devices/sync" || input.Cursor != "C0" {
					return nil, fmt.Errorf("call 1 got %s cursor=%q", r.URL.Path, input.Cursor)
				}
				if err := commitExternalSync(ctx, store, Binding{"server", "v2"}, true, "V2-DEV", "C-V2"); err != nil {
					return nil, err
				}
				return reply(200, page("STALE-CURSOR", false, `{"serial_number":"STALE-CRED","op_type":"added","op_date":"2030-01-01T00:00:05Z"}`)), nil
			case 2:
				if r.URL.Path != "/server/devices" || input.Cursor != "" {
					return nil, fmt.Errorf("call 2 got %s cursor=%q, want full fetch /server/devices", r.URL.Path, input.Cursor)
				}
				return reply(200, page("C-V1-FRESH", false, `{"serial_number":"RECOVERED-V1"}`)), nil
			default:
				return nil, fmt.Errorf("unexpected call %d", calls)
			}
		}), store, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return fixtureNow }

		summary, err := s.SyncWithSummary(ctx)
		if err != nil {
			t.Fatalf("sync failed after mid-fetch credential change: %v", err)
		}
		if calls != 2 || summary.Mode != "full" || summary.Pages != 1 || summary.DevicesSeen != 1 || summary.ReadbackRowsWritten != 1 {
			t.Fatalf("unexpected restart summary after credential change: calls=%d summary=%+v", calls, summary)
		}
		var staleDevices, staleOps, staleObs int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='STALE-CRED'),
 (SELECT count(*) FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number='STALE-CRED'),
 (SELECT count(*) FROM mdm_ade_bridge_observations WHERE serial_number='STALE-CRED')`, b.ServerID).Scan(&staleDevices, &staleOps, &staleObs); err != nil {
			t.Fatal(err)
		}
		if staleDevices != 0 || staleOps != 0 || staleObs != 0 {
			t.Fatalf("discarded page stored rows after credential change: devices=%d ops=%d obs=%d", staleDevices, staleOps, staleObs)
		}
		var version, saved string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT credential_version, cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&version, &saved); err != nil || version != "v1" || saved != "C-V1-FRESH" {
			t.Fatalf("sync state=(%q,%q) err=%v, want (v1,C-V1-FRESH)", version, saved, err)
		}
		var recovered int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='RECOVERED-V1'`, b.ServerID).Scan(&recovered); err != nil || recovered != 1 {
			t.Fatalf("recovered device count=%d err=%v, want 1", recovered, err)
		}
	})
}

// AC3: devices and cursor from one sync commit together; a failure part way
// leaves both unchanged while recording the failed attempt.
func TestADESyncFailurePartWayLeavesDevicesAndCursorUnchanged(t *testing.T) {
	t.Parallel()
	t.Run("incremental-mid-page-failure", func(t *testing.T) {
		h, store := database(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b := Binding{"server", "v1"}
		seedRegistrationAssignment(ctx, t, store, b)

		calls := 0
		s, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return reply(200, page("MID", true, `{"serial_number":"PARTIAL","op_type":"added","op_date":"2030-01-01T00:00:05Z"}`)), nil
			}
			return reply(http.StatusForbidden, `{"error":"ACCESS_DENIED"}`), nil
		}), store, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return fixtureNow }

		if _, err := s.SyncWithSummary(ctx); err == nil {
			t.Fatal("partial incremental sync unexpectedly succeeded")
		}
		var partialDevices, partialOps, partialObs int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='PARTIAL'),
 (SELECT count(*) FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number='PARTIAL'),
 (SELECT count(*) FROM mdm_ade_bridge_observations WHERE serial_number='PARTIAL')`, b.ServerID).Scan(&partialDevices, &partialOps, &partialObs); err != nil {
			t.Fatal(err)
		}
		if partialDevices != 0 || partialOps != 0 || partialObs != 0 {
			t.Fatalf("failed mid-page sync stored partial rows: devices=%d ops=%d obs=%d", partialDevices, partialOps, partialObs)
		}
		var saved string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "CHECKPOINT" {
			t.Fatalf("cursor changed on partial failure: %q err=%v", saved, err)
		}
		tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(context.Background()) }()
		if _, err := ReadBridgeAssignment(ctx, tx, b, "A", "profile"); !errors.Is(err, ErrBridgeAssignmentUnproven) {
			t.Fatalf("failed sync did not invalidate stale bridge assignment: %v", err)
		}
	})

	t.Run("full-mid-page-failure", func(t *testing.T) {
		h, store := database(t)
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		b := Binding{"server", "v1"}
		if err := commitExternalSync(ctx, store, b, true, "KEEP", "OLD"); err != nil {
			t.Fatal(err)
		}

		calls := 0
		s, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
			calls++
			if calls == 1 {
				return reply(200, page("MID", true, `{"serial_number":"PARTIAL-FULL"}`)), nil
			}
			return reply(http.StatusForbidden, `{"error":"ACCESS_DENIED"}`), nil
		}), store, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		s.now = func() time.Time { return fixtureNow }

		if _, err := s.FullSyncWithSummary(ctx); err == nil {
			t.Fatal("partial full sync unexpectedly succeeded")
		}
		var kept, partial int
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='KEEP'),
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='PARTIAL-FULL')`, b.ServerID).Scan(&kept, &partial); err != nil {
			t.Fatal(err)
		}
		if kept != 1 || partial != 0 {
			t.Fatalf("failed full sync mutated devices: kept=%d partial=%d", kept, partial)
		}
		var saved string
		if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "OLD" {
			t.Fatalf("cursor changed on partial full failure: %q err=%v", saved, err)
		}
	})
}

// AC4: two nodes syncing one server concurrently apply each change once and
// leave bridge assignment evidence valid.
func TestTwoNodesSyncingSameServerApplyEachChangeOnce(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	seedRegistrationAssignment(ctx, t, store, b)

	var mu sync.Mutex
	entered := 0
	bothEntered := make(chan struct{})
	apple := func(r *http.Request) (*http.Response, error) {
		var input struct {
			Cursor string `json:"cursor"`
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			return nil, err
		}
		if r.URL.Path != "/devices/sync" {
			return nil, fmt.Errorf("unexpected path %s", r.URL.Path)
		}
		switch input.Cursor {
		case "CHECKPOINT":
			mu.Lock()
			entered++
			if entered == 2 {
				close(bothEntered)
			}
			mu.Unlock()
			select {
			case <-bothEntered:
			case <-r.Context().Done():
				return nil, r.Context().Err()
			}
			return reply(200, page("C1", false, `{"serial_number":"DELTA","op_type":"added","op_date":"2030-01-01T00:00:05Z"}`)), nil
		case "C1":
			return reply(200, page("C1", false, ``)), nil
		default:
			return nil, fmt.Errorf("unexpected cursor %q", input.Cursor)
		}
	}

	nodes := make([]*Service, 2)
	for i := range nodes {
		nodeStore, err := NewPostgresStore(h.ApplicationPool())
		if err != nil {
			t.Fatal(err)
		}
		svc, err := New(wireClient(t, apple), nodeStore, b, "https://control.example.invalid")
		if err != nil {
			t.Fatal(err)
		}
		svc.now = func() time.Time { return fixtureNow }
		nodes[i] = svc
	}

	type outcome struct {
		summary SyncSummary
		err     error
	}
	results := make([]outcome, len(nodes))
	var wg sync.WaitGroup
	for i, svc := range nodes {
		wg.Add(1)
		go func(idx int, s *Service) {
			defer wg.Done()
			summary, err := s.SyncWithSummary(ctx)
			results[idx] = outcome{summary: summary, err: err}
		}(i, svc)
	}
	wg.Wait()

	var totalReadbacks int64
	for i, res := range results {
		if res.err != nil {
			t.Fatalf("node %d sync failed: %v", i, res.err)
		}
		totalReadbacks += res.summary.ReadbackRowsWritten
	}
	if totalReadbacks != 1 {
		t.Fatalf("total readbacks across both nodes = %d, want 1 (%+v)", totalReadbacks, results)
	}
	var devices, ops, obs int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT
 (SELECT count(*) FROM mdm_ade_devices WHERE server_id=$1 AND serial_number='DELTA'),
 (SELECT count(*) FROM mdm_ade_device_operations WHERE server_id=$1 AND serial_number='DELTA'),
 (SELECT count(*) FROM mdm_ade_bridge_observations WHERE serial_number='DELTA')`, b.ServerID).Scan(&devices, &ops, &obs); err != nil {
		t.Fatal(err)
	}
	if devices != 1 || ops != 1 || obs != 1 {
		t.Fatalf("DELTA applied more than once or missing: devices=%d ops=%d obs=%d", devices, ops, obs)
	}
	var saved string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "C1" {
		t.Fatalf("cursor after two-node sync = %q err=%v, want C1", saved, err)
	}
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if got, err := ReadBridgeAssignment(ctx, tx, b, "A", "profile"); err != nil || got.ReceiptID == "" {
		t.Fatalf("bridge assignment invalidated after two-node sync: receipt=%q err=%v", got.ReceiptID, err)
	}
}

// Cancelling a started sync while Apple holds a page must still persist a
// durable failed attempt so stale bridge evidence is invalidated; a context
// cancelled before sync state is read must create neither state nor attempt.
func TestADESyncCancellationRecordsDurableAttempt(t *testing.T) {
	t.Parallel()
	h, store := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	seedRegistrationAssignment(ctx, t, store, b)

	var beforeAttempts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2`, b.ServerID, b.CredentialVersion).Scan(&beforeAttempts); err != nil {
		t.Fatal(err)
	}

	pageEntered := make(chan struct{})
	var enterOnce sync.Once
	s, err := New(wireClient(t, func(r *http.Request) (*http.Response, error) {
		enterOnce.Do(func() { close(pageEntered) })
		<-r.Context().Done()
		return nil, r.Context().Err()
	}), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fixtureNow }

	syncCtx, stopSync := context.WithCancel(ctx)
	defer stopSync()
	syncDone := make(chan error, 1)
	go func() {
		_, err := s.SyncWithSummary(syncCtx)
		syncDone <- err
	}()
	select {
	case <-pageEntered:
	case err := <-syncDone:
		t.Fatalf("sync exited before Apple request: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	stopSync()
	if err := <-syncDone; err == nil {
		t.Fatal("cancelled sync unexpectedly succeeded")
	}

	var afterAttempts int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_sync_attempts WHERE server_id=$1 AND credential_version=$2`, b.ServerID, b.CredentialVersion).Scan(&afterAttempts); err != nil {
		t.Fatal(err)
	}
	if afterAttempts != beforeAttempts+1 {
		t.Fatalf("attempts after mid-fetch cancel = %d, want %d", afterAttempts, beforeAttempts+1)
	}
	var saved string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT cursor_value FROM mdm_ade_sync_state WHERE server_id=$1`, b.ServerID).Scan(&saved); err != nil || saved != "CHECKPOINT" {
		t.Fatalf("cursor changed on cancelled sync: %q err=%v", saved, err)
	}
	tx, err := h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if _, err := ReadBridgeAssignment(ctx, tx, b, "A", "profile"); !errors.Is(err, ErrBridgeAssignmentUnproven) {
		t.Fatalf("cancelled started sync did not invalidate stale bridge assignment: %v", err)
	}

	// Pre-cancelled context must fail before starting and create no rows.
	preCancelled, stopPre := context.WithCancel(ctx)
	stopPre()
	preSvc, err := New(wireClient(t, func(*http.Request) (*http.Response, error) {
		return nil, errors.New("unexpected provider call on pre-cancelled context")
	}), store, Binding{"pre-cancelled-server", "v1"}, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := preSvc.SyncWithSummary(preCancelled); err == nil {
		t.Fatal("pre-cancelled sync unexpectedly succeeded")
	}
	var orphan bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_ade_sync_state WHERE server_id='pre-cancelled-server') OR EXISTS(SELECT 1 FROM mdm_ade_sync_attempts WHERE server_id='pre-cancelled-server')`).Scan(&orphan); err != nil || orphan {
		t.Fatalf("pre-cancelled sync created state or attempt: orphan=%v err=%v", orphan, err)
	}
}
