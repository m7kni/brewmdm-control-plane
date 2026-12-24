package enrolmentlife

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
)

func assertADERetirementRolledBack(t *testing.T, f *adeRetirementFixture) {
	t.Helper()
	var receipts, barriers, audits, outbox, archives, disabled, retired int
	err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT
 (SELECT count(*) FROM mdm_enrolment_retirement_receipts),
 (SELECT count(*) FROM mdm_retired_device_channels)+(SELECT count(*) FROM mdm_retired_profile_lineages),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'),
 (SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type='mdm.enrolment.retired')),
 (SELECT count(*) FROM mdm_issued_access_rights_archive),
 (SELECT count(*) FROM mdm_enrolments WHERE NOT enabled),
 (SELECT count(*) FROM mdm_ade_bridge_events WHERE kind='retired')`).Scan(&receipts, &barriers, &audits, &outbox, &archives, &disabled, &retired)
	if err != nil || receipts+barriers+audits+outbox+archives+disabled+retired != 0 {
		t.Fatalf("partial retirement survived rollback: %d %d %d %d %d %d %d %v", receipts, barriers, audits, outbox, archives, disabled, retired, err)
	}
}
func waitRetirementBackend(t *testing.T, f *adeRetirementFixture, pid int) {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity a JOIN pg_locks l ON l.pid=a.pid WHERE a.pid=$1 AND a.wait_event_type='Lock' AND NOT l.granted)`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-timer.C:
			t.Fatal("no observed native retirement lock wait")
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
}
func holdRetirementLastLineage(t *testing.T, f *adeRetirementFixture) (pgx.Tx, [32]byte, int) {
	t.Helper()
	manual := sha256.Sum256([]byte("synthetic-profile-lineage"))
	small, large := manual, f.pending
	if bytes.Compare(small[:], large[:]) > 0 {
		small, large = large, small
	}
	blocker, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = blocker.Rollback(context.Background()) })
	if err = mdmboundary.LockProfileLineage(f.ctx, blocker, large[:]); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err = f.pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return blocker, small, pid
}

type retirementResult struct {
	receipt RetirementReceipt
	err     error
}

func startNativeRetirement(ctx context.Context, f *adeRetirementFixture) <-chan retirementResult {
	done := make(chan retirementResult, 1)
	go func() { receipt, err := f.service.Retire(ctx, f.request); done <- retirementResult{receipt, err} }()
	return done
}
func awaitRetirement(t *testing.T, f *adeRetirementFixture, done <-chan retirementResult) retirementResult {
	t.Helper()
	select {
	case result := <-done:
		return result
	case <-f.ctx.Done():
		t.Fatal("retirement did not finish")
		return retirementResult{}
	}
}

func TestADERetirementConstructorAndLegacyRefusal(t *testing.T) {
	t.Parallel()
	f := newADERetirementFixture(t)
	cfg := f.service.config
	// Deliberately forge a full structural copy of this fresh, unused core,
	// retaining its ORIGINAL owner pointer. Test-only reflection avoids a
	// copylock assignment; no live mutex is copied, and the forged core must
	// be refused by constructor identity checks before its mutex is reached.
	copied := new(adebridge.BridgeCore)
	reflect.ValueOf(copied).Elem().Set(reflect.ValueOf(f.core).Elem())
	for _, core := range []*adebridge.BridgeCore{nil, {}, copied, retirementCore(f.ctx, t, f.h.ApplicationPool())} {
		if s, err := NewADE(cfg, core); err == nil || s != nil {
			t.Fatal("foreign/zero/copied constructor graph accepted")
		}
	}
	legacy, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	result, err := legacy.Retire(f.ctx, f.request)
	if err == nil || result.RetirementID != uuid.Nil {
		t.Fatal("legacy retirement bypassed ADE history")
	}
	assertADERetirementRolledBack(t, f)
	f.pool.Close()
	if _, err = NewADE(cfg, f.core); err != nil {
		t.Fatalf("constructor performed readiness I/O: %v", err)
	}
}

func TestADERetirementManualOriginAndConcurrentReplay(t *testing.T) {
	t.Parallel()
	for _, closed := range []bool{false, true} {
		t.Run(fmt.Sprintf("manual-closed-%v", closed), func(t *testing.T) {
			f := newRetirementOriginFixture(t, false)
			if !closed {
				var err error
				f.service, err = New(f.service.config)
				if err != nil {
					t.Fatal(err)
				}
			}
			r, err := f.service.Retire(f.ctx, f.request)
			if err != nil || r.LineageCount != 1 {
				t.Fatalf("manual native retirement changed: %+v %v", r, err)
			}
		})
	}
	t.Run("same-key-native-contention", func(t *testing.T) {
		f := newADERetirementFixture(t)
		blocker, _, firstPID := holdRetirementLastLineage(t, f)
		first := startNativeRetirement(f.ctx, f)
		waitRetirementBackend(t, f, firstPID)
		pool, err := pgxpool.NewWithConfig(f.ctx, f.pool.Config())
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		config := f.service.config
		config.Pool = pool
		other, err := NewADE(config, retirementCore(f.ctx, t, pool))
		if err != nil {
			t.Fatal(err)
		}
		var pid int
		if err = pool.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		second := make(chan retirementResult, 1)
		go func() { receipt, err := other.Retire(f.ctx, f.request); second <- retirementResult{receipt, err} }()
		waitRetirementBackend(t, f, pid)
		if err = blocker.Commit(f.ctx); err != nil {
			t.Fatal(err)
		}
		a, b := awaitRetirement(t, f, first), awaitRetirement(t, f, second)
		if a.err != nil || b.err != nil || a.receipt.RetirementID != b.receipt.RetirementID || !a.receipt.Valid() || !b.receipt.Valid() {
			t.Fatalf("concurrent native replay failed: %v %v", a.err, b.err)
		}
		var count int
		if err = f.pool.QueryRow(f.ctx, `SELECT count(*) FROM mdm_enrolment_retirement_receipts`).Scan(&count); err != nil || count != 1 {
			t.Fatalf("duplicate retirement: %d %v", count, err)
		}
	})
}

func TestADERetirementDeadlineAndActorExpiryAfterObservedWait(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"original-deadline", "actor-expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newADERetirementFixture(t)
			blocker, small, pid := holdRetirementLastLineage(t, f)
			ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
			defer cancel()
			if mode == "actor-expiry" {
				cancel()
				ctx = f.ctx
				if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1`, f.request.SessionID); err != nil {
					t.Fatal(err)
				}
			}
			done := startNativeRetirement(ctx, f)
			waitRetirementBackend(t, f, pid)
			// The complete union must have acquired the smaller lineage BEFORE waiting
			// on the larger one. This observes real advisory locks, not call ordering.
			probe, err := f.h.ApplicationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			var got bool
			err = probe.QueryRow(f.ctx, `SELECT pg_try_advisory_xact_lock(hashtextextended($1,0))`, fmt.Sprintf("brewmdm.mdm-profile-lineage/v1:%x", small)).Scan(&got)
			_ = probe.Rollback(f.ctx)
			if err != nil || got {
				t.Fatalf("sorted union prefix not retained: got=%v err=%v", got, err)
			}
			if mode == "actor-expiry" {
				ticker := time.NewTicker(10 * time.Millisecond)
				defer ticker.Stop()
				for {
					var expired bool
					if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()>=idle_expires_at FROM sessions WHERE id=$1`, f.request.SessionID).Scan(&expired); err != nil {
						t.Fatal(err)
					}
					if expired {
						break
					}
					select {
					case <-f.ctx.Done():
						t.Fatal(f.ctx.Err())
					case <-ticker.C:
					}
				}
				if err = blocker.Commit(f.ctx); err != nil {
					t.Fatal(err)
				}
			}
			result := awaitRetirement(t, f, done)
			if result.err == nil || result.receipt.RetirementID != uuid.Nil {
				t.Fatal("expired operation released a receipt")
			}
			if mode == "actor-expiry" && !errors.Is(result.err, ErrForbidden) {
				t.Fatalf("not native actor expiry: %v", result.err)
			}
			assertADERetirementRolledBack(t, f)
		})
	}
}

func TestADERetirementReselectsCompleteUnionAfterWait(t *testing.T) {
	t.Parallel()
	f := newADERetirementFixture(t)
	blocker, _, pid := holdRetirementLastLineage(t, f)
	done := startNativeRetirement(f.ctx, f)
	waitRetirementBackend(t, f, pid)
	// A committed storage interleaving changes the complete discovery while the
	// owner waits. It is not an issuer/authority grant. Preserve immutable history
	// and valid constraints, then add a new pending reservation for the same UDID.
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	next := sha256.Sum256([]byte("new preferred retirement lineage while waiting"))
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,previous_revision,kind,state,reason,occurred_at) VALUES($1,2,1,'expired','expired','deadline',clock_timestamp())`, []any{f.pending[:]}},
		{`UPDATE mdm_ade_enrolment_bridges SET revision=2,state='expired',updated_at=(SELECT occurred_at FROM mdm_ade_bridge_events WHERE challenge_sha256=$1 AND revision=2) WHERE challenge_sha256=$1`, []any{f.pending[:]}},
		{`INSERT INTO mdm_scep_challenges(digest,expires_at) SELECT $2,expires_at FROM mdm_scep_challenges WHERE digest=$1`, []any{f.pending[:], next[:]}},
		{`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask,issued_at) SELECT $2,rights_mask,issued_at FROM mdm_issued_profile_rights WHERE challenge_sha256=$1`, []any{f.pending[:], next[:]}},
		{`INSERT INTO mdm_ade_profile_provenance SELECT $2,server_id,credential_reference,credential_version,intended_profile_uuid,serial_number,claimed_udid,signer_policy_id,machineinfo_sha256,machineinfo_signer_sha256,machineinfo_anchor_sha256,machineinfo_metadata,rights_mask,reserved_at,pending_deadline FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, []any{f.pending[:], next[:]}},
		{`INSERT INTO mdm_ade_bridge_events(challenge_sha256,revision,kind,state,occurred_at) SELECT $2,1,'reserved','reserved',reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, []any{f.pending[:], next[:]}},
		{`INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,updated_at) SELECT $2,server_id,serial_number,claimed_udid,1,'reserved',reserved_at FROM mdm_ade_profile_provenance WHERE challenge_sha256=$1`, []any{f.pending[:], next[:]}},
		{`INSERT INTO mdm_ade_bridge_admissions SELECT $2,revision,envelope_revision,credential_expires_at,receipt_id,baseline_receipt_id,readback_receipt_id,assignment_intent_id,assignment_receipt_id,sync_started_at,sync_completed_at,checked_at FROM mdm_ade_bridge_admissions WHERE challenge_sha256=$1`, []any{f.pending[:], next[:]}},
	} {
		if _, err = tx.Exec(f.ctx, q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	result := awaitRetirement(t, f, done)
	if !errors.Is(result.err, ErrConflict) || result.receipt.RetirementID != uuid.Nil {
		t.Fatalf("changed set accepted: %v", result.err)
	}
	assertADERetirementRolledBack(t, f)
	// A separately authorized new operation includes all retained terminal and
	// pending lineages; it does not switch the first operation's locked choice.
	receipt, err := f.service.Retire(f.ctx, f.request)
	if err != nil || receipt.LineageCount != 3 {
		t.Fatalf("fresh full-set operation failed: %+v %v", receipt, err)
	}
}

func TestADERetirementArchiveIDBindingAfterFlush(t *testing.T) {
	t.Parallel()
	f := newADERetirementFixture(t)
	// Test-only privileged deferred rewrite: preserve every non-default field
	// and the complete ID set, but swap the producer IDs between archive rows.
	// No permission or trigger is added to product SQL.
	_, err := f.h.MigrationPool().Exec(f.ctx, `CREATE FUNCTION retirement_archive_swap() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=public,pg_catalog AS $$
 DECLARE ids uuid[]; temporary uuid:=gen_random_uuid();
 BEGIN
 SELECT array_agg(id ORDER BY id) INTO ids FROM mdm_issued_access_rights_archive;
 IF cardinality(ids)<>2 THEN RAISE EXCEPTION 'unexpected fixture archive set'; END IF;
 UPDATE mdm_issued_access_rights_archive SET id=temporary WHERE id=ids[1];
 UPDATE mdm_issued_access_rights_archive SET id=ids[1] WHERE id=ids[2];
 UPDATE mdm_issued_access_rights_archive SET id=ids[2] WHERE id=temporary;
 RETURN NULL;
 END $$;
 CREATE CONSTRAINT TRIGGER retirement_archive_swap AFTER INSERT ON mdm_enrolment_retirement_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION retirement_archive_swap()`)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := f.service.Retire(f.ctx, f.request)
	if err == nil || receipt.RetirementID != uuid.Nil {
		t.Fatal("swapped producer archive identities accepted")
	}
	assertADERetirementRolledBack(t, f)
	if _, err = f.h.MigrationPool().Exec(f.ctx, `DROP TRIGGER retirement_archive_swap ON mdm_enrolment_retirement_receipts; DROP FUNCTION retirement_archive_swap()`); err != nil {
		t.Fatal(err)
	}
	if _, err = f.service.Retire(f.ctx, f.request); err != nil {
		t.Fatalf("restored archive identity positive: %v", err)
	}
}

func TestADERetirementExactPostimagesAndDeferredRollback(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, table, when, event, body string }{
		{"audit", "audit_events", "BEFORE", "INSERT", `NEW.data=jsonb_set(NEW.data,'{targetEnrolmentId}',to_jsonb('11111111-1111-4111-8111-111111111111'::text)); RETURN NEW;`},
		{"outbox", "outbox_events", "BEFORE", "INSERT", `NEW.available_at=NEW.available_at+interval '1 second'; RETURN NEW;`},
		{"enrolment", "mdm_enrolments", "BEFORE", "UPDATE", `NEW.created_at=NEW.created_at+interval '1 second'; RETURN NEW;`},
		{"archive", "mdm_issued_access_rights_archive", "BEFORE", "INSERT", `NEW.issued_at=NEW.issued_at+interval '1 second'; RETURN NEW;`},
		{"deferred", "mdm_enrolment_retirement_receipts", "AFTER", "INSERT", `RAISE EXCEPTION 'synthetic deferred retirement failure';`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newADERetirementFixture(t)
			constraint, deferred := "", ""
			if tc.name == "deferred" {
				constraint = "CONSTRAINT "
				deferred = "DEFERRABLE INITIALLY DEFERRED "
			}
			ddl := fmt.Sprintf(`CREATE FUNCTION retirement_test_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s END $$; CREATE %sTRIGGER retirement_test_fault %s %s ON %s %sFOR EACH ROW EXECUTE FUNCTION retirement_test_fault()`, tc.body, constraint, tc.when, tc.event, tc.table, deferred)
			if _, err := f.h.MigrationPool().Exec(f.ctx, ddl); err != nil {
				t.Fatal(err)
			}
			receipt, err := f.service.Retire(f.ctx, f.request)
			if err == nil || receipt.RetirementID != uuid.Nil {
				t.Fatal("rewritten/failed postimage released retirement")
			}
			assertADERetirementRolledBack(t, f)
			if _, err = f.h.MigrationPool().Exec(f.ctx, fmt.Sprintf(`DROP TRIGGER retirement_test_fault ON %s; DROP FUNCTION retirement_test_fault()`, tc.table)); err != nil {
				t.Fatal(err)
			}
			if _, err = f.service.Retire(f.ctx, f.request); err != nil {
				t.Fatalf("restored positive failed: %v", err)
			}
		})
	}
}
