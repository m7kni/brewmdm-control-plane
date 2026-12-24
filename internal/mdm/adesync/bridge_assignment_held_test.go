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

type bridgeAssignmentReader = func(context.Context, pgx.Tx, Binding, string, string) (BridgeAssignment, error)

var bridgeAssignmentReaders = []struct {
	name string
	read bridgeAssignmentReader
}{{"initial", ReadBridgeAssignment}, {"held", ReadBridgeAssignmentHeld}}

func TestBridgeAssignmentBothPredicateFaults(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	for _, test := range []struct{ name, sql string }{
		{"head-receipt", `UPDATE mdm_ade_sync_state SET bridge_receipt_id=NULL`},
		{"latest-attempt", `INSERT INTO mdm_ade_sync_attempts(server_id,credential_version) VALUES ('server','v1')`},
		{"baseline-version", `UPDATE mdm_ade_sync_receipts SET credential_version='foreign' WHERE full_fetch`},
		{"baseline-order", `UPDATE mdm_ade_sync_receipts SET sync_completed_at=clock_timestamp()+interval '1 hour' WHERE full_fetch`},
		{"readback-before-command", `UPDATE mdm_ade_sync_receipts SET sync_started_at=(SELECT min(observed_at) FROM mdm_ade_profile_assignments) WHERE receipt_id IN (SELECT receipt_id FROM mdm_ade_bridge_readbacks)`},
		{"local-definition", `UPDATE mdm_ade_profiles SET defined_credential_version=NULL`},
		{"current-uuid", `UPDATE mdm_ade_devices SET document=jsonb_set(document,'{profile_uuid}','"other"')`},
		{"current-status", `UPDATE mdm_ade_devices SET document=jsonb_set(document,'{profile_status}','"empty"')`},
		{"current-deleted", `UPDATE mdm_ade_devices SET deleted=true`},
		{"assignment-state", `UPDATE mdm_ade_profile_assignments SET state='FAILED'`},
		{"command-attempt", `UPDATE mdm_ade_assignment_intents SET attempt=2`},
		{"command-serial", `UPDATE mdm_ade_assignment_intents SET serials=ARRAY['B']`},
		{"completion-binding", `UPDATE mdm_ade_assignment_completions SET completed_at=completed_at+interval '1 second'`},
		{"success-binding", `UPDATE mdm_ade_bridge_assignment_receipts SET state='FAILED'`},
		{"future-clock", `UPDATE mdm_ade_sync_receipts SET sync_started_at=sync_started_at+interval '1 hour',sync_completed_at=sync_completed_at+interval '1 hour'`},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := f.h.MigrationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if _, err = tx.Exec(f.ctx, test.sql); err != nil {
				t.Fatal(err)
			}
			for _, reader := range bridgeAssignmentReaders {
				t.Run(reader.name, func(t *testing.T) {
					got, err := reader.read(f.ctx, tx, f.binding, "A", "profile")
					if !errors.Is(err, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
						t.Fatalf("mutated evidence admitted or nonzero error result: %+v %v", got, err)
					}
				})
			}
		})
	}
}

func TestBridgeAssignmentBothUnknownAcrossVersions(t *testing.T) {
	t.Parallel()
	for _, reader := range bridgeAssignmentReaders {
		t.Run(reader.name, func(t *testing.T) {
			f := newIntentFixture(t)
			assert := func(want bool) {
				t.Helper()
				tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				got, err := reader.read(f.ctx, tx, f.binding, "A", "profile")
				if want {
					if err != nil || got.ReceiptID == "" {
						t.Fatalf("positive: %+v %v", got, err)
					}
				} else if !errors.Is(err, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
					t.Fatalf("unknown cleared: %+v %v", got, err)
				}
			}
			assert(true)
			if _, err := f.store.registerAssignment(f.ctx, Binding{"server", "v2"}, "other", []string{"A"}, 1); err != nil {
				t.Fatal(err)
			}
			assert(false)
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_ade_assignment_intents SET registered_at=clock_timestamp()-interval '30 days' WHERE credential_version='v2'`); err != nil {
				t.Fatal(err)
			}
			assert(false)
			if _, err := f.service.Assign(f.ctx, "profile", []string{"A"}); err != nil {
				t.Fatal(err)
			}
			f.readback(t, f.binding, "profile", "A", "B")
			assert(false)
		})
	}
}

func TestBridgeAssignmentBothLaterCommandOrder(t *testing.T) {
	t.Parallel()
	for _, reader := range bridgeAssignmentReaders {
		t.Run(reader.name, func(t *testing.T) {
			f := newIntentFixture(t)
			early, err := f.store.registerAssignment(f.ctx, f.binding, "profile", []string{"A"}, 1)
			if err != nil {
				t.Fatal(err)
			}
			later, err := f.store.registerAssignment(f.ctx, Binding{"server", "v2"}, "other", []string{"A"}, 1)
			if err != nil {
				t.Fatal(err)
			}
			// Later command completes first; its command order must survive the older
			// response arriving last and overwriting the same-version projection.
			if err = f.store.completeAssignment(f.ctx, later, ade.AssignmentResponse{ProfileUUID: "other", Devices: map[string]string{"A": "SUCCESS"}}); err != nil {
				t.Fatal(err)
			}
			if err = f.store.completeAssignment(f.ctx, early, ade.AssignmentResponse{ProfileUUID: "profile", Devices: map[string]string{"A": "SUCCESS"}}); err != nil {
				t.Fatal(err)
			}
			f.readback(t, f.binding, "profile", "A", "B")
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			got, err := reader.read(f.ctx, tx, f.binding, "A", "profile")
			_ = tx.Rollback(f.ctx)
			if !errors.Is(err, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
				t.Fatalf("later conflicting command order lost: %+v %v", got, err)
			}
			f.transport = func(*http.Request) (*http.Response, error) {
				return reply(200, `{"profile_uuid":"profile","devices":{"A":"SUCCESS"}}`), nil
			}
			if _, err = f.service.Assign(f.ctx, "profile", []string{"A"}); err != nil {
				t.Fatal(err)
			}
			f.readback(t, f.binding, "profile", "A", "B")
			tx, err = f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			got, err = reader.read(f.ctx, tx, f.binding, "A", "profile")
			if err != nil || got.ReceiptID == "" {
				t.Fatalf("strictly later nonoverlapping success refused: %+v %v", got, err)
			}
		})
	}
}

func TestBridgeAssignmentBothInvalidAndErrors(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	for _, reader := range bridgeAssignmentReaders {
		t.Run(reader.name, func(t *testing.T) {
			for _, test := range []struct {
				name            string
				b               Binding
				serial, profile string
			}{
				{"binding", Binding{}, "A", "profile"},
				{"serial", f.binding, "", "profile"},
				{"profile", f.binding, "A", ""},
			} {
				t.Run(test.name, func(t *testing.T) {
					tx, err := f.h.ApplicationPool().Begin(f.ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(f.ctx) }()
					got, err := reader.read(f.ctx, tx, test.b, test.serial, test.profile)
					if !errors.Is(err, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
						t.Fatalf("invalid: %+v %v", got, err)
					}
				})
			}
			t.Run("nil-tx", func(t *testing.T) {
				got, err := reader.read(f.ctx, nil, f.binding, "A", "profile")
				if !errors.Is(err, ErrBridgeAssignmentUnproven) || got != (BridgeAssignment{}) {
					t.Fatalf("nil tx: %+v %v", got, err)
				}
			})
			t.Run("closed-tx", func(t *testing.T) {
				tx, err := f.h.ApplicationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err = tx.Rollback(f.ctx); err != nil {
					t.Fatal(err)
				}
				got, err := reader.read(f.ctx, tx, f.binding, "A", "profile")
				if !errors.Is(err, ErrUnavailable) || got != (BridgeAssignment{}) {
					t.Fatalf("closed tx: %+v %v", got, err)
				}
			})
			t.Run("predicate-sql-fault", func(t *testing.T) {
				tx, err := f.h.MigrationPool().Begin(f.ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(f.ctx) }()
				if _, err = tx.Exec(f.ctx, `ALTER TABLE mdm_ade_bridge_readbacks RENAME TO fixture_missing_readbacks`); err != nil {
					t.Fatal(err)
				}
				got, err := reader.read(f.ctx, tx, f.binding, "A", "profile")
				if !errors.Is(err, ErrUnavailable) || got != (BridgeAssignment{}) {
					t.Fatalf("predicate SQL fault: %+v %v", got, err)
				}
			})
		})
	}
}

// Matching committed evidence is deliberately not protected by an initial
// reader prefix. Held is observation-only, not a certificate of held locks.
func TestBridgeAssignmentHeldDoesNotReacquireStateFence(t *testing.T) {
	t.Parallel()
	f := newIntentFixture(t)
	blocker, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err = blocker.Exec(f.ctx, `SELECT server_id FROM mdm_ade_sync_state WHERE server_id='server' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	for _, reader := range []struct {
		name string
		read func(context.Context, pgx.Tx, Binding, string, string) (BridgeAssignment, error)
		held bool
	}{{"held", ReadBridgeAssignmentHeld, true}, {"initial", ReadBridgeAssignment, false}} {
		t.Run(reader.name, func(t *testing.T) {
			tx, err := f.h.ApplicationPool().BeginTx(f.ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			ctx, cancel := context.WithTimeout(f.ctx, 750*time.Millisecond)
			defer cancel()
			got, err := reader.read(ctx, tx, f.binding, "A", "profile")
			if reader.held {
				if err != nil || got.ReceiptID == "" || got.BaselineReceiptID == "" {
					t.Fatalf("held full predicate could not read fixed committed evidence behind competing row lock: %+v %v", got, err)
				}
			} else if !errors.Is(err, ErrUnavailable) || !errors.Is(ctx.Err(), context.DeadlineExceeded) || got != (BridgeAssignment{}) {
				t.Fatalf("initial reader failed to retain state fence: %+v %v context=%v", got, err, ctx.Err())
			}
		})
	}
}
