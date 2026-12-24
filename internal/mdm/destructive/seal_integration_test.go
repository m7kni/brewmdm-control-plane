package destructive_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/destructive"
)

// A NEW Mac Lock must finish with the sole connection, not just replay a
// receipt made using a larger pool. Real production custody seals the body.
func TestDestructiveNewMacLockWithOnePoolSlot(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	session := x.session(t, "admin")
	enrolment, _ := x.enrol(t, mac)
	config := x.app.Config().Copy()
	config.MaxConns, config.MinConns = 1, 0
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	service := destructive.NewService(pool, audit.NewPostgresAppender(), x.factory)
	r := request(destructive.CommandDeviceLock, enrolment)
	r.PIN, r.Message = sentinelPIN, sentinelMessage
	k := key()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	first, err := service.Enqueue(ctx, session, enrolment, r, k)
	cancel()
	if err != nil {
		t.Fatalf("new Mac Lock with sole pool slot: %v", err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	replay, err := service.Enqueue(ctx, session, enrolment, r, k)
	if err != nil || replay != first {
		t.Fatalf("replay differs or failed: %v", err)
	}
	r.PIN = "000000"
	if _, err = service.Enqueue(ctx, session, enrolment, r, k); !errors.Is(err, destructive.ErrConflict) {
		t.Fatalf("changed PIN: %v", err)
	}
	if commands, audits := x.counts(t); commands != 1 || audits != 1 {
		t.Fatalf("effects commands=%d audits=%d", commands, audits)
	}
	if x.sealedBodies(t, first.CommandUUID) != 1 {
		t.Fatal("missing sealed body")
	}
	reply := x.deliver(t, mdmcommand.NewPostgresQueue(x.app).WithSecretMaterialiser(x.materialiser(t)), enrolment)
	if reply.Command == nil || reply.Command.UUID != first.CommandUUID.String() || decode(t, reply.Body)["PIN"] != sentinelPIN {
		t.Fatal("sealed body did not deliver the original PIN/command")
	}
	assertNoLeak(t, x, sentinelPIN)
}

// Observe the actual PostgreSQL wait, not a delay or an application signal.
func waitForSealBlocker(ctx context.Context, t *testing.T, pool *pgxpool.Pool, waiter, blocker int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		var blocked bool
		if err := pool.QueryRow(ctx, `SELECT $2::int=ANY(pg_blocking_pids($1))`, waiter, blocker).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("service did not reach expected PostgreSQL blocker")
		case <-tick.C:
		}
	}
}

// Digest custody has already finished when the first target wait is observed.
// Then a real envelope-row lock stalls SEAL custody, while another transaction
// proves that both canonical target and full authority resources were released.
// Mutations in that gap must not inherit authority from the first transaction.
func TestDestructiveMacLockRevalidatesAfterSealWait(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	for _, name := range []string{"revoked session", "removed right", "changed target", "expiry during final target wait"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			session := x.session(t, "admin")
			enrolment, channel := x.enrol(t, mac)
			config := x.app.Config().Copy()
			config.MaxConns, config.MinConns = 1, 0
			pool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			var servicePID int
			if err = pool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&servicePID); err != nil {
				t.Fatal(err)
			}
			targetHold, err := x.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = targetHold.Rollback(ctx) }()
			if _, err = mdmboundary.LockTargetMutationScope(ctx, targetHold, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
				t.Fatal(err)
			}
			var targetPID int
			if err = targetHold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&targetPID); err != nil {
				t.Fatal(err)
			}
			service := destructive.NewService(pool, audit.NewPostgresAppender(), x.factory)
			r := request(destructive.CommandDeviceLock, enrolment)
			r.PIN = sentinelPIN
			done := make(chan error, 1)
			go func() { _, e := service.Enqueue(ctx, session, enrolment, r, key()); done <- e }()
			joined := false
			defer func() {
				cancel()
				if !joined {
					select {
					case enqueueErr := <-done:
						_ = enqueueErr // Cancellation cleanup drains the result; assertions run on the joined path.
					case <-time.After(2 * time.Second):
						t.Error("enqueue did not stop on cancellation")
					}
				}
			}()
			waitForSealBlocker(ctx, t, x.h.MigrationPool(), servicePID, targetPID)
			envelopeHold, err := x.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = envelopeHold.Rollback(ctx) }()
			if _, err = envelopeHold.Exec(ctx, `SELECT 1 FROM instance_dek_envelopes WHERE singleton FOR UPDATE`); err != nil {
				t.Fatal(err)
			}
			var envelopePID int
			if err = envelopeHold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&envelopePID); err != nil {
				t.Fatal(err)
			}
			if err = targetHold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			waitForSealBlocker(ctx, t, x.h.MigrationPool(), servicePID, envelopePID)

			probe, err := x.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = probe.Rollback(ctx) }()
			if _, err = probe.Exec(ctx, `SET LOCAL lock_timeout='1s'`); err != nil {
				t.Fatal(err)
			}
			if _, err = mdmboundary.LockTargetMutationScope(ctx, probe, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
				t.Fatalf("seal retained target resources: %v", err)
			}
			var now time.Time
			if err = probe.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
				t.Fatal(err)
			}
			if err = auth.RequireFreshSessionCapability(ctx, probe, uuid.MustParse(session.UserID), uuid.MustParse(session.ID), now, authz.DeviceDestructive); err != nil {
				t.Fatalf("seal retained authority resources: %v", err)
			}
			want := destructive.ErrForbidden
			switch name {
			case "revoked session":
				_, err = probe.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session.ID)
			case "removed right":
				_, err = probe.Exec(ctx, `UPDATE mdm_issued_access_rights SET rights_mask=0 WHERE enrolment_id=$1`, enrolment)
				want = destructive.ErrIneligible
			case "changed target":
				// Still eligible and producing identical XML: exact target snapshot
				// comparison, not merely body comparison, must detect this change.
				_, err = probe.Exec(ctx, `UPDATE mdm_devices SET os_version='27.1' WHERE device_channel_id=$1`, channel)
				want = destructive.ErrConflict
			case "expiry during final target wait":
				_, err = probe.Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, session.ID)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = probe.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if name == "expiry during final target wait" {
				// Hold only the canonical target prefix across the second pass.
				finalHold, e := x.h.MigrationPool().Begin(ctx)
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = finalHold.Rollback(ctx) }()
				if _, e = mdmboundary.LockTargetMutationScope(ctx, finalHold, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{enrolment}}); e != nil {
					t.Fatal(e)
				}
				var finalPID int
				if e = finalHold.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&finalPID); e != nil {
					t.Fatal(e)
				}
				if e = envelopeHold.Rollback(ctx); e != nil {
					t.Fatal(e)
				}
				waitForSealBlocker(ctx, t, x.h.MigrationPool(), servicePID, finalPID)
				var live bool
				if e = x.h.MigrationPool().QueryRow(ctx, `SELECT idle_expires_at>clock_timestamp() FROM sessions WHERE id=$1`, session.ID).Scan(&live); e != nil || !live {
					t.Fatalf("session was not live at observed final target wait: %v", e)
				}
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for {
					var expired bool
					if e = x.h.MigrationPool().QueryRow(ctx, `SELECT idle_expires_at<=clock_timestamp() FROM sessions WHERE id=$1`, session.ID).Scan(&expired); e != nil {
						t.Fatal(e)
					}
					if expired {
						break
					}
					select {
					case <-ctx.Done():
						t.Fatal(ctx.Err())
					case <-tick.C:
					}
				}
				if e = finalHold.Rollback(ctx); e != nil {
					t.Fatal(e)
				}
			} else if err = envelopeHold.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case err = <-done:
				joined = true
				if !errors.Is(err, want) {
					t.Fatalf("post-seal refusal=%v want %v", err, want)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			if commands, audits := x.counts(t); commands != 0 || audits != 0 {
				t.Fatalf("refused preparation effects commands=%d audits=%d", commands, audits)
			}
			var sealed, receipts int
			if err = x.app.QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_sealed_command_bodies),(SELECT count(*) FROM mdm_remote_operation_receipts)`).Scan(&sealed, &receipts); err != nil || sealed != 0 || receipts != 0 {
				t.Fatalf("refused preparation sealed=%d receipts=%d err=%v", sealed, receipts, err)
			}
			assertNoLeak(t, x, sentinelPIN)
		})
	}
}
