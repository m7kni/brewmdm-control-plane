package rotation_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/filevault"
)

// Each wait is observed in PostgreSQL, and released only after database time
// crosses the authority boundary. A timer alone cannot satisfy this proof.
func TestFirstEpochInstallationRechecksAuthorityAfterWait(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, wait, boundary string }{
		{"escrow freshness", "escrow", "fresh_at"},
		{"escrow idle expiry", "escrow", "idle_expires_at"},
		{"escrow absolute expiry", "escrow", "absolute_expires_at"},
		{"epoch insert freshness", "epoch", "fresh_at"},
		{"audit insert freshness", "audit", "fresh_at"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newHarness(t)
			keys, err := filevault.NewEscrowKeyService(x.manager)
			if err != nil {
				t.Fatal(err)
			}
			prepared, err := keys.PrepareFirst(x.ctx)
			if err != nil {
				t.Fatal(err)
			}
			x.exec(`DELETE FROM mdm_filevault_escrow_keys`)
			x.exec(`DELETE FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created'`)
			owner, session := x.session("owner", 0)
			competingOwner, competingSession := x.session("owner", 0)
			blockerPool := x.h.ApplicationPool()
			if tc.wait == "epoch" || tc.wait == "audit" {
				// Only the fixture's table lock needs the owner. The competing
				// save and the installation under test run as the application.
				blockerPool = x.h.MigrationPool()
			}
			blocker, err := blockerPool.Begin(x.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(x.ctx) }()
			switch tc.wait {
			case "escrow":
				// A real competing first save owns the lock and an uncommitted
				// epoch/audit. Its rollback must not authorize the stale waiter.
				if installed, err := keys.InstallFirst(x.ctx, blocker, prepared, competingOwner, competingSession); err != nil || !installed {
					t.Fatalf("competing first save: installed=%t err=%v", installed, err)
				}
			case "epoch":
				_, err = blocker.Exec(x.ctx, `LOCK TABLE mdm_filevault_escrow_keys IN SHARE MODE`)
			case "audit":
				_, err = blocker.Exec(x.ctx, `LOCK TABLE audit_events IN SHARE MODE`)
			}
			if err != nil {
				t.Fatal(err)
			}
			waiter, err := x.h.ApplicationPool().Begin(x.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = waiter.Rollback(x.ctx) }()
			var boundary time.Time
			// Column names come only from the closed fixture cases above.
			boundarySQL := `UPDATE sessions SET ` + tc.boundary + `=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING ` + tc.boundary
			if tc.boundary == "fresh_at" {
				boundarySQL = `UPDATE sessions SET fresh_at=clock_timestamp()-$2::interval+interval '2 seconds' WHERE id=$1 RETURNING fresh_at+$2::interval`
				err = x.h.MigrationPool().QueryRow(x.ctx, boundarySQL, session, authz.FreshnessWindow.String()).Scan(&boundary)
			} else {
				if tc.boundary == "absolute_expires_at" {
					// Sessions require idle expiry <= absolute expiry.
					boundarySQL = `UPDATE sessions SET idle_expires_at=statement_timestamp()+interval '2 seconds',absolute_expires_at=statement_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING absolute_expires_at`
				}
				err = x.h.MigrationPool().QueryRow(x.ctx, boundarySQL, session).Scan(&boundary)
			}
			if err != nil {
				t.Fatal(err)
			}
			pid := waiter.Conn().PgConn().PID()
			blockerPID := blocker.Conn().PgConn().PID()
			type result struct {
				installed bool
				err       error
			}
			done := make(chan result, 1)
			go func() {
				installed, err := keys.InstallFirst(x.ctx, waiter, prepared, owner, session)
				done <- result{installed, err}
			}()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			observedWait := false
			for {
				var blocked, crossed bool
				if err := x.h.MigrationPool().QueryRow(x.ctx, `SELECT $2::int=ANY(pg_blocking_pids($1)),clock_timestamp()>=$3::timestamptz`, pid, blockerPID, boundary).Scan(&blocked, &crossed); err != nil {
					t.Fatal(err)
				}
				if blocked && !crossed {
					observedWait = true
				}
				if crossed {
					if !observedWait || !blocked {
						t.Fatal("did not observe the real transaction wait before and across the authority boundary")
					}
					break
				}
				select {
				case result := <-done:
					t.Fatalf("installation returned before observed wait: %+v", result)
				case <-x.ctx.Done():
					t.Fatal(x.ctx.Err())
				case <-ticker.C:
				}
			}
			if err := blocker.Rollback(x.ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case result := <-done:
				if result.err == nil {
					// Commit unexpected success so the durable assertion also detects
					// the bug; rolling it back unconditionally would hide persistence.
					if err := waiter.Commit(x.ctx); err != nil {
						t.Fatal(err)
					}
				} else if err := waiter.Rollback(x.ctx); err != nil {
					t.Fatal(err)
				}
				if result.installed || !errors.Is(result.err, auth.ErrSessionUnavailable) {
					t.Errorf("expired waiter installed=%t err=%v; want session unavailable", result.installed, result.err)
				}
			case <-x.ctx.Done():
				t.Fatal(x.ctx.Err())
			}
			var epochs, audits int
			if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created')`).Scan(&epochs, &audits); err != nil {
				t.Fatal(err)
			}
			if epochs != 0 || audits != 0 {
				t.Fatalf("expired waiter persisted epochs=%d audits=%d", epochs, audits)
			}
		})
	}
}

func TestFirstEpochInstallationRequiresFreshOwner(t *testing.T) {
	t.Parallel()
	x := newHarness(t)
	keys, err := filevault.NewEscrowKeyService(x.manager)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := keys.PrepareFirst(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	// No device or escrow row references the bootstrap certificate yet.
	x.exec(`DELETE FROM mdm_filevault_escrow_keys`)
	x.exec(`DELETE FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created'`)
	owner, session := x.session("owner", 0)
	operator, operatorSession := x.session("operator", 0)
	x.exec(`UPDATE sessions SET fresh_at=clock_timestamp()-interval '6 minutes' WHERE id=$1`, session)
	for _, authority := range [][2]uuid.UUID{{owner, session}, {operator, operatorSession}} {
		tx, err := x.h.ApplicationPool().Begin(x.ctx)
		if err != nil {
			t.Fatal(err)
		}
		installed, installErr := keys.InstallFirst(x.ctx, tx, prepared, authority[0], authority[1])
		_ = tx.Rollback(x.ctx)
		if installErr == nil || installed {
			t.Fatal("epoch installation accepted non-fresh-Owner authority")
		}
	}
	var keysBefore, auditsBefore int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created')`).Scan(&keysBefore, &auditsBefore); err != nil {
		t.Fatal(err)
	}
	if keysBefore != 0 || auditsBefore != 0 {
		t.Fatal("refused installation persisted custody or audit")
	}
	x.exec(`UPDATE sessions SET fresh_at=clock_timestamp() WHERE id=$1`, session)
	tx, err := x.h.ApplicationPool().Begin(x.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(x.ctx) }()
	installed, err := keys.InstallFirst(x.ctx, tx, prepared, owner, session)
	if err != nil || !installed {
		t.Fatalf("fresh Owner installation: installed=%t err=%v", installed, err)
	}
	if err := tx.Commit(x.ctx); err != nil {
		t.Fatal(err)
	}
	var total, audits int
	if err := x.h.ApplicationPool().QueryRow(x.ctx, `SELECT (SELECT count(*) FROM mdm_filevault_escrow_keys),(SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.escrow-key-created' AND actor_user_id=$1)`, owner).Scan(&total, &audits); err != nil {
		t.Fatal(err)
	}
	if total != 1 || audits != 1 {
		t.Fatalf("installation keys=%d Owner audits=%d", total, audits)
	}
}
