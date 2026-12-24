package adesync

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/ade"
)

func TestBridgeAssignmentIsolationContract(t *testing.T) {
	t.Parallel()
	for _, reader := range bridgeAssignmentReaders {
		t.Run(reader.name, func(t *testing.T) { bridgeAssignmentIsolationContract(t, reader.read) })
	}
}

func bridgeAssignmentIsolationContract(t *testing.T, ReadBridgeAssignment bridgeAssignmentReader) {
	t.Run("prior-repeatable-read-snapshot", func(t *testing.T) {
		f := newIntentFixture(t)
		rr, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rr.Rollback(f.ctx) }()
		rc, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Rollback(f.ctx) }()
		// Establish real earlier snapshots without taking the admission lock.
		// Qualified evidence was produced by the actual client and PG writers.
		for _, tx := range []pgx.Tx{rr, rc} {
			var count int
			if err = tx.QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_assignment_intents`).Scan(&count); err != nil || count != 1 {
				t.Fatalf("prior snapshot: intents=%d err=%v", count, err)
			}
			if int64(tx.Conn().PgConn().PID()) == int64(f.pid) {
				t.Fatal("reader shares the writer connection")
			}
		}
		// Production registration commits under the state UPDATE fence on a
		// separate connection. Intentionally abandon the command before provider
		// work: the unresolved v2 intent must deny v1 admission as well.
		intent, err := f.store.registerAssignment(f.ctx, Binding{"server", "v2"}, "other", []string{"A"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		var unknown int
		if err = rc.QueryRow(f.ctx, `SELECT count(*) FROM mdm_ade_assignment_intents i WHERE intent_id=$1 AND NOT EXISTS(SELECT 1 FROM mdm_ade_assignment_completions c WHERE c.intent_id=i.intent_id)`, intent.id).Scan(&unknown); err != nil || unknown != 1 {
			t.Fatalf("separately committed unresolved intent missing: %d %v", unknown, err)
		}
		gotRR, rrErr := ReadBridgeAssignment(f.ctx, rr, f.binding, "A", "profile")
		gotRC, rcErr := ReadBridgeAssignment(f.ctx, rc, f.binding, "A", "profile")
		// SHOW after the reader also proves rejection did not abort the caller
		// transaction or silently rewrite its isolation to obtain fresh truth.
		var isolation string
		if err = rr.QueryRow(f.ctx, `SHOW transaction_isolation`).Scan(&isolation); err != nil || isolation != "repeatable read" {
			t.Fatalf("caller RR isolation changed or transaction aborted: %q %v", isolation, err)
		}
		if err = rr.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		if err = rc.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		t.Logf("public reader after separately committed v2 unknown: RR admitted=%t, RC refused=%t; caller RR remained %q and committed", rrErr == nil, errors.Is(rcErr, ErrBridgeAssignmentUnproven), isolation)
		if !errors.Is(rrErr, ErrBridgeAssignmentUnproven) || gotRR != (BridgeAssignment{}) {
			t.Errorf("prior RR snapshot admitted old v1 evidence despite committed cross-version unknown: %v", rrErr)
		}
		if !errors.Is(rcErr, ErrBridgeAssignmentUnproven) || gotRC != (BridgeAssignment{}) {
			t.Errorf("READ COMMITTED failed to observe durable unknown: %v", rcErr)
		}
	})
	// Reject unsupported isolation even when every intent is complete and the
	// underlying observation is otherwise eligible. No pool-default assumption.
	for _, isolation := range []pgx.TxIsoLevel{pgx.ReadCommitted, pgx.RepeatableRead, pgx.Serializable, pgx.ReadUncommitted} {
		t.Run(string(isolation)+"-without-unknown", func(t *testing.T) {
			f := newIntentFixture(t)
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: isolation})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			var before, after string
			if err = tx.QueryRow(f.ctx, `SHOW transaction_isolation`).Scan(&before); err != nil || before != string(isolation) {
				t.Fatalf("fixture isolation not established: %q %v", before, err)
			}
			got, readErr := ReadBridgeAssignment(f.ctx, tx, f.binding, "A", "profile")
			if err = tx.QueryRow(f.ctx, `SHOW transaction_isolation`).Scan(&after); err != nil || after != before {
				t.Fatalf("reader changed caller isolation or aborted transaction: %q %v", after, err)
			}
			if err = tx.Commit(f.ctx); err != nil {
				t.Fatal(err)
			}
			if isolation == pgx.ReadCommitted {
				if readErr != nil || got.ReceiptID == "" {
					t.Fatalf("supported READ COMMITTED positive refused: %v", readErr)
				}
			} else if !errors.Is(readErr, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
				t.Fatalf("unsupported %s admitted otherwise-qualified observation: %v", isolation, readErr)
			}
		})
	}
}

func TestBridgeAssignmentClientAndPostgres(t *testing.T) {
	t.Parallel()
	for _, reader := range bridgeAssignmentReaders {
		t.Run(reader.name, func(t *testing.T) { bridgeAssignmentClientAndPostgres(t, reader.read) })
	}
}

func bridgeAssignmentClientAndPostgres(t *testing.T, ReadBridgeAssignment bridgeAssignmentReader) {
	h, store := database(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	b := Binding{"server", "v1"}
	document := `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
	failPage := false
	s, err := New(wireClient(t, func(r *http.Request) (*http.Response, error) {
		switch r.URL.Path {
		case "/profile":
			return reply(200, `{"profile_uuid":"profile"}`), nil
		case "/profile/devices":
			return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
		default:
			if failPage {
				return reply(500, `{}`), nil
			}
			return reply(200, page("CURSOR", false, document)), nil
		}
	}), store, b, "https://control.example.invalid")
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return fixtureNow }
	sync := func() {
		t.Helper()
		if err := s.Sync(ctx); err != nil {
			t.Fatal(err)
		}
	}
	read := func(binding Binding, serial, profile string, want bool) BridgeAssignment {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		got, err := ReadBridgeAssignment(ctx, tx, binding, serial, profile)
		if want && err != nil {
			t.Fatalf("qualified assignment refused: %v", err)
		}
		if !want && !errors.Is(err, ErrBridgeAssignmentUnproven) {
			t.Fatalf("unproven assignment admitted or misclassified: %v", err)
		}
		counts, reportErr := store.CurrentReadback(ctx, binding, profile, []string{serial})
		if reportErr != nil || (want && counts != (ReadbackSummary{Current: 1})) || (!want && counts != (ReadbackSummary{NotCurrent: 1})) {
			t.Fatal("operator readback summary disagrees with the complete retained predicate", reportErr)
		}
		return got
	}
	sync()
	if _, err = s.Define(ctx, Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Constructed bridge profile", IsMDMRemovable: true}); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Assign(ctx, "profile", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	// A matching observation from before the successful command is not readback.
	read(b, "A", "profile", false)
	document = ""
	sync()
	read(b, "A", "profile", false)
	document = `{"serial_number":"A","profile_uuid":"profile","profile_status":"pushed","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
	sync()
	qualified := read(b, "A", "profile", true)
	for _, wrong := range []struct {
		binding         Binding
		serial, profile string
	}{
		{Binding{"other", "v1"}, "A", "profile"}, {Binding{"server", "v2"}, "A", "profile"}, {b, "B", "profile"}, {b, "A", "other"},
	} {
		read(wrong.binding, wrong.serial, wrong.profile, false)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Age the complete command/readback history together, preserving its causal
	// order. Neither an old sync nor an unchanged old device readback expires
	// assignment authority; an empty incremental sync need not refresh the device.
	exec(`UPDATE mdm_ade_sync_receipts SET sync_started_at=sync_started_at-interval '30 days',sync_completed_at=sync_completed_at-interval '30 days'`)
	exec(`UPDATE mdm_ade_profile_assignments SET observed_at=observed_at-interval '30 days'`)
	exec(`UPDATE mdm_ade_assignment_completions SET completed_at=completed_at-interval '30 days'`)
	exec(`UPDATE mdm_ade_bridge_assignment_receipts SET observed_at=observed_at-interval '30 days'`)
	read(b, "A", "profile", true)
	document = ""
	sync()
	qualified = read(b, "A", "profile", true)
	// Future/inconsistent receipt clocks still refuse admission.
	exec(`UPDATE mdm_ade_sync_receipts SET sync_completed_at=clock_timestamp()+interval '2 seconds' WHERE receipt_id=$1`, qualified.ReceiptID)
	read(b, "A", "profile", false)
	exec(`UPDATE mdm_ade_sync_receipts SET sync_completed_at=$2 WHERE receipt_id=$1`, qualified.ReceiptID, qualified.SyncCompletedAt)
	read(b, "A", "profile", true)
	exec(`UPDATE mdm_ade_profiles SET defined_credential_version=NULL WHERE profile_uuid='profile'`)
	read(b, "A", "profile", false)
	// Fetch-only persistence must not manufacture local Define provenance.
	if err = store.PutProfile(ctx, b, "profile", Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Fetched profile"}); err != nil {
		t.Fatal(err)
	}
	read(b, "A", "profile", false)
	if err = store.PutDefinedProfile(ctx, b, "profile", Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Defined profile"}); err != nil {
		t.Fatal(err)
	}
	read(b, "A", "profile", true)
	// Later unassignment or deletion closes admission, even if a subsequent
	// observation restores the projection without a new successful command.
	for _, contradiction := range []string{
		`{"serial_number":"A","profile_uuid":"profile","profile_status":"empty","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`,
		`{"serial_number":"A","op_type":"deleted","op_date":"2030-01-01T00:00:01Z"}`,
	} {
		document = contradiction
		sync()
		read(b, "A", "profile", false)
		document = `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
		sync()
		read(b, "A", "profile", false)
		if _, err = s.Assign(ctx, "profile", []string{"A"}); err != nil {
			t.Fatal(err)
		}
		sync()
		read(b, "A", "profile", true)
	}
	// A later observed wrong UUID remains a contradiction even after a matching
	// row overwrites the current projection and even after a full reset.
	document = `{"serial_number":"A","profile_uuid":"other","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
	sync()
	read(b, "A", "profile", false)
	document = `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
	sync()
	read(b, "A", "profile", false)
	// A genuinely new successful command plus later readback can qualify again;
	// retained earlier contradictions are not silently erased.
	if _, err = s.Assign(ctx, "profile", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	sync()
	read(b, "A", "profile", true)
	// A conflicting successful command is retained even if its mutable result
	// projection is later overwritten by a failure.
	if err = store.PutDefinedProfile(ctx, b, "other", Target{"macos", 27, 0}, ade.ProfileDefinition{ProfileName: "Other defined profile"}); err != nil {
		t.Fatal(err)
	}
	if err = store.SaveAssignment(ctx, b, "other", map[string]string{"A": "SUCCESS"}, 1); err != nil {
		t.Fatal(err)
	}
	read(b, "A", "profile", false)
	if err = store.SaveAssignment(ctx, b, "other", map[string]string{"A": "FAILED"}, 1); err != nil {
		t.Fatal(err)
	}
	read(b, "A", "profile", false)
	if _, err = s.Assign(ctx, "profile", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	sync()
	read(b, "A", "profile", true)
	failPage = true
	if err = s.Sync(ctx); err == nil {
		t.Fatal("failed provider run accepted")
	}
	failPage = false
	var retainedBefore, retainedAfter int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_bridge_observations`).Scan(&retainedBefore); err != nil {
		t.Fatal(err)
	}
	abandoned, err := store.BeginSync(ctx, b)
	if err != nil {
		t.Fatal(err)
	}
	if err = abandoned.Apply(ctx, []ade.Device{{SerialNumber: "UNCOMMITTED"}}, fixtureNow); err != nil {
		t.Fatal(err)
	}
	abandoned.Close(ctx)
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_bridge_observations`).Scan(&retainedAfter); err != nil || retainedAfter != retainedBefore {
		t.Fatal("partial run published observation history")
	}
	// Failure must invalidate use of an earlier fresh success; it cannot look
	// like a completed empty incremental run to a new authority transition.
	read(b, "A", "profile", false)
	document = `{"serial_number":"A","op_type":"deleted","op_date":"2030-01-01T00:00:02Z"}`
	sync()
	read(b, "A", "profile", false)
	exec(`UPDATE mdm_ade_sync_state SET cursor_observed_at=clock_timestamp()-interval '8 days' WHERE server_id='server'`)
	document = `{"serial_number":"A","profile_uuid":"profile","profile_status":"assigned","op_type":"modified","op_date":"2030-01-01T00:00:01Z"}`
	sync()
	read(b, "A", "profile", false)
	// Version changes force a full baseline, and cannot borrow old SUCCESS rows.
	s.binding = Binding{"server", "v2"}
	sync()
	read(s.binding, "A", "profile", false)
	if _, err = s.Assign(ctx, "profile", []string{"A"}); err != nil {
		t.Fatal(err)
	}
	sync()
	read(s.binding, "A", "profile", true)
	read(b, "A", "profile", false)
	// Receipt and contradictory history are append-only for application/delivery.
	if _, err = h.ApplicationPool().Exec(ctx, `DELETE FROM mdm_ade_bridge_observations`); err == nil {
		t.Fatal("application erased retained contradictions")
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_ade_sync_receipts SET credential_version='forged'`); err == nil {
		t.Fatal("application rewrote complete receipt")
	}
	if _, err = h.DeliveryPool().Exec(ctx, `SELECT * FROM mdm_ade_sync_receipts`); err == nil {
		t.Fatal("delivery read ADE authority evidence")
	}
}
