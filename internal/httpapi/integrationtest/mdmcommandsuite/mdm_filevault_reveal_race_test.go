package mdmcommandsuite

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// fvHolder is a competing transaction on its own superuser connection. Its
// deadlock_timeout is long so that, in a deadlock, the reveal always detects
// and is aborted first.
type fvHolder struct {
	tx  pgx.Tx
	pid int32
}

func (f *fvRevealFixture) hold(t *testing.T, sql string, args ...any) *fvHolder {
	t.Helper()
	ctx := context.Background()
	tx, err := f.h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	holder := &fvHolder{tx: tx}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holder.pid); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SET LOCAL deadlock_timeout='10min'`); err != nil {
		t.Fatal(err)
	}
	if sql != "" {
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	return holder
}

func (holder *fvHolder) release(t *testing.T) {
	t.Helper()
	if err := holder.tx.Commit(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// fvProbe polls a PostgreSQL condition at a short fixed interval until it
// holds or the bound passes. It orders nothing by time: each step is a probe.
func (f *fvRevealFixture) fvProbe(t *testing.T, what string, condition func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !condition() {
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		case <-ticker.C:
		}
	}
}

func (f *fvRevealFixture) blockedBy(t *testing.T, holder *fvHolder) int {
	t.Helper()
	var n int
	if err := f.h.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, holder.pid).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (f *fvRevealFixture) waitBlockedBy(t *testing.T, holder *fvHolder) {
	t.Helper()
	f.waitBlockedCount(t, holder, 1)
}

// waitBlockedCount waits until want backends in this database are waiting
// behind the holder, directly or queued behind another of its waiters.
func (f *fvRevealFixture) waitBlockedCount(t *testing.T, holder *fvHolder, want int) {
	t.Helper()
	f.fvProbe(t, fmt.Sprintf("%d backends blocked behind the holder", want), func() bool {
		var n int
		if err := f.h.AdminPool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND pid<>$1 AND cardinality(pg_blocking_pids(pid))>0`, holder.pid).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n >= want && f.blockedBy(t, holder) >= 1
	})
}

func (f *fvRevealFixture) await(t *testing.T, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case response := <-done:
		return response
	case <-time.After(2 * time.Minute):
		t.Fatal("reveal request did not answer")
		return nil
	}
}

// answered reports whether the request answered while the holder still holds:
// it waits for the answer only as long as the probe bound.
func (f *fvRevealFixture) answeredWhileHeld(t *testing.T, done <-chan *httptest.ResponseRecorder, holder *fvHolder) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	select {
	case response := <-done:
		return response, true
	case <-time.After(45 * time.Second):
		holder.release(t)
		return f.await(t, done), false
	}
}

func (f *fvRevealFixture) dbAfter(t *testing.T, at string) bool {
	t.Helper()
	var after bool
	if err := f.h.AdminPool().QueryRow(context.Background(), `SELECT clock_timestamp() > $1::timestamptz`, at).Scan(&after); err != nil {
		t.Fatal(err)
	}
	return after
}

// awaitSignal waits for a test seam to fire, bounded so a missing seam fails
// the test instead of hanging it.
func (f *fvRevealFixture) awaitSignal(t *testing.T, what string, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(45 * time.Second):
		t.Fatalf("%s never happened", what)
	}
}

// The race the last review found: admission must not wait on a locked
// session row. The holder keeps the row well past the shortened deadline.
func TestFileVaultRevealAdmissionDoesNotWaitOnALockedSession(t *testing.T) {
	t.Parallel()
	t.Run("reveal", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		f.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1`, f.session)
		holder := f.hold(t, `SELECT 1 FROM sessions WHERE id=$1 FOR UPDATE`, f.session)
		admitted := make(chan int, 1)
		f.hooks.afterAdmission = func() { admitted <- f.blockedBy(t, holder) }
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		select {
		case blocked := <-admitted:
			if blocked != 0 {
				t.Fatalf("a backend was blocked by the session holder during admission: %d", blocked)
			}
		case response := <-done:
			t.Fatalf("answered %d before admission completed: %s", response.Code, response.Body)
		case <-time.After(45 * time.Second):
			holder.release(t)
			t.Fatal("admission did not complete while the session row was held")
		}
		f.waitBlockedBy(t, holder)
		response, held := f.answeredWhileHeld(t, done, holder)
		if !held {
			t.Fatalf("answered only after the holder released: %d", response.Code)
		}
		requireGenericRefusal(t, "deadline expiry", response)
		holder.release(t)
		f.requireNoRevealEffects(t)
	})
	// Real writers on the same row: a logout paused before COMMIT commits
	// after the reveal was admitted; a touch extending the idle expiry never
	// buys the reveal time.
	t.Run("logout", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		holder := f.hold(t, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.session)
		admitted := make(chan struct{})
		f.hooks.afterAdmission = func() { close(admitted) }
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		f.awaitSignal(t, "admission", admitted)
		f.waitBlockedBy(t, holder)
		holder.release(t)
		requireGenericRefusal(t, "logout during wait", f.await(t, done))
		f.requireNoRevealEffects(t)
	})
	t.Run("touch", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		f.exec(t, `UPDATE sessions SET absolute_expires_at=clock_timestamp()+interval '3 hours',idle_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1`, f.session)
		holder := f.hold(t, `UPDATE sessions SET idle_expires_at=idle_expires_at+interval '1 hour',last_seen_at=clock_timestamp() WHERE id=$1`, f.session)
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		f.waitBlockedBy(t, holder)
		response, held := f.answeredWhileHeld(t, done, holder)
		if !held {
			t.Fatalf("a pending touch extended the deadline: %d", response.Code)
		}
		requireGenericRefusal(t, "touch during wait", response)
		holder.release(t)
		f.requireNoRevealEffects(t)
	})
}

// D is the session's earliest expiry.
func TestFileVaultRevealDeadlineIsTheEarliestExpiry(t *testing.T) {
	t.Parallel()
	// The schema keeps idle_expires_at <= absolute_expires_at, so the idle
	// expiry is the session's earliest; this proves it governs.
	for _, column := range []string{"idle_expires_at"} {
		t.Run(column, func(t *testing.T) {
			f := newFVRevealFixture(t, "owner")
			f.exec(t, `UPDATE sessions SET `+column+`=clock_timestamp()+interval '4 seconds' WHERE id=$1`, f.session)
			holder := f.hold(t, `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, f.user)
			done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
			f.waitBlockedBy(t, holder)
			response, held := f.answeredWhileHeld(t, done, holder)
			if !held {
				t.Fatalf("reveal waited past the session expiry for the holder: %d", response.Code)
			}
			requireGenericRefusal(t, "session expiry", response)
			holder.release(t)
			f.requireNoRevealEffects(t)
		})
	}
}

// A shorter session expiry read under lock after admission tightens the
// monotonic cutoff that governs publication, even across a gated COMMIT.
func TestFileVaultRevealCutoffFollowsShortenedDeadline(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	f.exec(t, `CREATE FUNCTION fv_reveal_gate() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN PERFORM pg_advisory_lock(341); PERFORM pg_advisory_unlock(341); RETURN NULL; END $body$`)
	f.exec(t, `CREATE CONSTRAINT TRIGGER fv_reveal_gate AFTER UPDATE ON mdm_filevault_status DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fv_reveal_gate()`)
	gate := f.hold(t, `SELECT pg_advisory_lock(341)`)
	var expiry string
	f.hooks.afterAdmission = func() {
		if err := f.h.MigrationPool().QueryRow(context.Background(), `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1 RETURNING idle_expires_at::text`, f.session).Scan(&expiry); err != nil {
			t.Error(err)
		}
	}
	done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	f.waitBlockedBy(t, gate)
	f.fvProbe(t, "the shortened session expiry", func() bool { return expiry != "" && f.dbAfter(t, expiry) })
	gate.release(t)
	response := f.await(t, done)
	if response.Code == http.StatusOK || strings.Contains(response.Body.String(), fvRevealSentinel) {
		t.Fatalf("published past the shortened deadline: %d", response.Code)
	}
	if n := f.reveals(t); n > 1 {
		t.Fatalf("audits = %d", n)
	}
}

// A deadlock with an existing writer that locks session before user is the
// generic refusal for the victim reveal, never a 503 and never retried.
func TestFileVaultRevealDeadlockIsGenericRefusal(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	// The shape of LockPolicyOwnerAuthority and RequireFreshGeneralSession:
	// the session row first, then the user row.
	other := f.hold(t, `SELECT 1 FROM sessions WHERE id=$1 FOR UPDATE`, f.session)
	done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	f.waitBlockedBy(t, other)
	otherDone := make(chan error, 1)
	go func() {
		_, err := other.tx.Exec(context.Background(), `SELECT 1 FROM users WHERE id=$1 FOR UPDATE`, f.user)
		otherDone <- err
	}()
	requireGenericRefusal(t, "deadlock victim", f.await(t, done))
	if err := <-otherDone; err != nil {
		t.Fatalf("the surviving writer failed: %v", err)
	}
	other.release(t)
	f.requireNoRevealEffects(t)
}

// observed_at is evaluated after the relation lock wait, so a session that
// expired while admission waited on ACCESS EXCLUSIVE is refused.
func TestFileVaultRevealAdmissionClockFollowsRelationWaits(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	var expiry string
	if err := f.h.MigrationPool().QueryRow(context.Background(), `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1 RETURNING idle_expires_at::text`, f.session).Scan(&expiry); err != nil {
		t.Fatal(err)
	}
	holder := f.hold(t, `LOCK TABLE sessions IN ACCESS EXCLUSIVE MODE`)
	done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
	f.waitBlockedBy(t, holder)
	f.fvProbe(t, "the session expiry", func() bool { return f.dbAfter(t, expiry) })
	holder.release(t)
	if response := f.await(t, done); response.Code != http.StatusUnauthorized {
		t.Fatalf("expired during the relation wait = %d %s", response.Code, response.Body)
	}
}

// A new Authenticate (same enrolment) after the escrow refuses.
func TestFileVaultRevealRefusesChangedGeneration(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	f.exec(t, `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, fvRevealDevice)
	requireGenericRefusal(t, "changed generation", f.post(t, fvRevealDevice, "reveal", fvRevealBody))
	if n := f.opens.Load(); n != 0 {
		t.Fatalf("changed generation opened custody %d times", n)
	}
}

// Unattested or unusable custody refuses.
func TestFileVaultRevealRefusesUnattestedCustody(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]string{
		"no source stamp":                   `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=NULL WHERE device_channel_id=$1`,
		"old-generation stamp":              `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`,
		"rotation without its stamp":        `UPDATE mdm_filevault_prk_escrow SET source='rotate_result' WHERE device_channel_id=$1`,
		"rotating status":                   `UPDATE mdm_filevault_status SET state='rotation_awaiting_confirmation' WHERE device_channel_id=$1`,
		"open anomaly":                      `UPDATE mdm_filevault_status SET anomaly_open=true WHERE device_channel_id=$1`,
		"retention marker":                  `UPDATE mdm_filevault_status SET retained_after_unenrolment_since=clock_timestamp() WHERE device_channel_id=$1`,
		"held or previous only":             `UPDATE mdm_filevault_status SET current_escrow_id=NULL WHERE device_channel_id=$1`,
		"confirmation in another enrolment": `UPDATE mdm_filevault_prk_escrow SET source_authentication_generation=NULL,confirmed_authentication_generation=(SELECT authentication_generation FROM mdm_devices WHERE device_channel_id=$1),last_confirmed_at=clock_timestamp(),last_confirmed_command_id=source_command_id,last_confirmed_enrolment_id=(SELECT id FROM mdm_enrolments WHERE device_channel_id='filevault-reveal-other') WHERE device_channel_id=$1`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFVRevealFixture(t, "owner")
			f.exec(t, statement, fvRevealDevice)
			requireGenericRefusal(t, name, f.post(t, fvRevealDevice, "reveal", fvRevealBody))
			if n := f.opens.Load(); n != 0 {
				t.Fatalf("%s opened custody %d times", name, n)
			}
		})
	}
	t.Run("stale status is still revealable", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		f.exec(t, `UPDATE mdm_filevault_status SET state='stale' WHERE device_channel_id=$1`, fvRevealDevice)
		response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
		requireRevealedSentinel(t, response, fvRevealDevice)
		if !strings.Contains(response.Body.String(), `"state":"stale"`) {
			t.Fatalf("stale reveal state: %s", response.Body)
		}
	})
}

// Authenticate, CheckOut and ingestion take the target prefix; the reveal
// serialises with them in both orders.
func TestFileVaultRevealSerialisesWithTargetWriters(t *testing.T) {
	t.Parallel()
	t.Run("writer first", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		writer := f.hold(t, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-device-channel/v1:"+fvRevealDevice)
		if _, err := writer.tx.Exec(context.Background(), `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, fvRevealDevice); err != nil {
			t.Fatal(err)
		}
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		f.waitBlockedBy(t, writer)
		writer.release(t)
		requireGenericRefusal(t, "changed by the writer", f.await(t, done))
	})
	t.Run("reveal first", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		paused, resume := make(chan struct{}), make(chan struct{})
		var resumeOnce sync.Once
		t.Cleanup(func() { resumeOnce.Do(func() { close(resume) }) })
		f.hooks.beforeCommit = func() { close(paused); <-resume }
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		f.awaitSignal(t, "the paused commit", paused)
		writer := f.hold(t, "")
		writerDone := make(chan error, 1)
		go func() {
			if _, err := writer.tx.Exec(context.Background(), `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-device-channel/v1:"+fvRevealDevice); err != nil {
				writerDone <- err
				return
			}
			_, err := writer.tx.Exec(context.Background(), `UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, fvRevealDevice)
			writerDone <- err
		}()
		f.fvProbe(t, "the writer waiting on the reveal", func() bool {
			var waiting bool
			err := f.h.AdminPool().QueryRow(context.Background(), `SELECT cardinality(pg_blocking_pids($1))>0`, writer.pid).Scan(&waiting)
			return err == nil && waiting
		})
		resumeOnce.Do(func() { close(resume) })
		requireRevealedSentinel(t, f.await(t, done), fvRevealDevice)
		if err := <-writerDone; err != nil {
			t.Fatal(err)
		}
		writer.release(t)
	})
}

func TestFileVaultRevealOpensInsideTheTransaction(t *testing.T) {
	t.Parallel()
	for name, statement := range map[string]string{
		"missing envelope":       `DELETE FROM instance_dek_envelopes`,
		"wrong wrapping version": `UPDATE instance_dek_envelopes SET wrapping_key_version=9`,
		"corrupt envelope":       `UPDATE instance_dek_envelopes SET tag=decode(repeat('00',16),'hex')`,
		"corrupt key":            `UPDATE mdm_filevault_prk_escrow SET tag=decode(repeat('00',16),'hex') WHERE device_channel_id='` + fvRevealDevice + `'`,
	} {
		t.Run(name, func(t *testing.T) {
			f := newFVRevealFixture(t, "owner")
			f.exec(t, statement)
			acquired := f.h.ApplicationPool().Stat().AcquireCount()
			requireGenericRefusal(t, name, f.post(t, fvRevealDevice, "reveal", fvRevealBody))
			if leases := f.h.ApplicationPool().Stat().AcquireCount() - acquired; leases != 1 {
				t.Fatalf("%s took %d pool leases", name, leases)
			}
			if name == "missing envelope" {
				if n := f.count(t, `SELECT count(*) FROM instance_dek_envelopes`); n != 0 {
					t.Fatal("the reveal initialised a new envelope")
				}
			}
			if f.reveals(t) != 0 {
				t.Fatal("a refused open audited a reveal")
			}
		})
	}
}

func TestFileVaultRevealLateCommitReturnsNoKey(t *testing.T) {
	t.Parallel()
	t.Run("gated commit", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		var expiry string
		if err := f.h.MigrationPool().QueryRow(context.Background(), `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1 RETURNING idle_expires_at::text`, f.session).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		f.exec(t, `CREATE FUNCTION fv_reveal_gate() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN PERFORM pg_advisory_lock(341); PERFORM pg_advisory_unlock(341); RETURN NULL; END $body$`)
		f.exec(t, `CREATE CONSTRAINT TRIGGER fv_reveal_gate AFTER UPDATE ON mdm_filevault_status DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fv_reveal_gate()`)
		gate := f.hold(t, `SELECT pg_advisory_lock(341)`)
		done := f.goPost(f.token, f.csrf, fvRevealDevice, "reveal", fvRevealBody)
		f.waitBlockedBy(t, gate)
		f.fvProbe(t, "the session expiry", func() bool { return f.dbAfter(t, expiry) })
		gate.release(t)
		response := f.await(t, done)
		if response.Code == http.StatusOK || strings.Contains(response.Body.String(), fvRevealSentinel) {
			t.Fatalf("late commit published the key: %d", response.Code)
		}
		if n := f.reveals(t); n > 1 {
			t.Fatalf("late commit audited %d", n)
		}
	})
	t.Run("acknowledgement after the cutoff", func(t *testing.T) {
		f := newFVRevealFixture(t, "owner")
		var expiry string
		if err := f.h.MigrationPool().QueryRow(context.Background(), `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1 RETURNING idle_expires_at::text`, f.session).Scan(&expiry); err != nil {
			t.Fatal(err)
		}
		f.hooks.afterCommit = func() { f.fvProbe(t, "the session expiry", func() bool { return f.dbAfter(t, expiry) }) }
		response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
		requireGenericRefusal(t, "acknowledged after the cutoff", response)
		if n := f.reveals(t); n != 1 {
			t.Fatalf("committed-but-late reveal audits = %d, want exactly 1", n)
		}
		if n := f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE revealed_since_rotation`); n != 1 {
			t.Fatal("committed-but-late reveal did not keep its marker")
		}
	})
}

func TestFileVaultRevealUnknownCommitReturnsNoKey(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "owner")
	f.hooks.commit = func(ctx context.Context, tx pgx.Tx) error {
		if err := tx.Commit(ctx); err != nil {
			return err
		}
		return fmt.Errorf("acknowledgement lost: %w", io.ErrUnexpectedEOF)
	}
	response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
	if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), fvRevealSentinel) || !strings.Contains(response.Body.String(), `"retryable":false`) || response.Header().Get("Retry-After") != "" {
		t.Fatalf("unknown commit = %d retry-after=%q %s", response.Code, response.Header().Get("Retry-After"), response.Body)
	}
}

// A cutoff that fires while COMMIT is in flight leaves the outcome unknown: the
// reveal may have committed, with its audit event, so the answer is the
// unknown-outcome 503, never the generic 403 that reads as nothing happened.
func TestFileVaultRevealCutoffDuringCommitIsUnknownOutcome(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		commit    func(context.Context, pgx.Tx) error
		committed bool
	}{
		"committed while the cutoff fired": {func(ctx context.Context, tx pgx.Tx) error {
			if err := tx.Commit(context.Background()); err != nil {
				return err
			}
			<-ctx.Done()
			return ctx.Err()
		}, true},
		"cutoff fired before the acknowledgement": {func(ctx context.Context, tx pgx.Tx) error {
			<-ctx.Done()
			return tx.Commit(ctx)
		}, false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFVRevealFixture(t, "owner")
			f.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '4 seconds' WHERE id=$1`, f.session)
			f.hooks.commit = tc.commit
			response := f.post(t, fvRevealDevice, "reveal", fvRevealBody)
			if response.Code != http.StatusServiceUnavailable || strings.Contains(response.Body.String(), fvRevealSentinel) || !strings.Contains(response.Body.String(), `"retryable":false`) || response.Header().Get("Retry-After") != "" {
				t.Fatalf("cutoff during COMMIT = %d retry-after=%q %s", response.Code, response.Header().Get("Retry-After"), response.Body)
			}
			if tc.committed {
				if n := f.reveals(t); n != 1 {
					t.Fatalf("the committed reveal audits = %d, want exactly 1", n)
				}
			}
		})
	}
}

func TestFileVaultRevealCommitsAuditAndMarker(t *testing.T) {
	t.Parallel()
	f := newFVRevealFixture(t, "admin")
	requireRevealedSentinel(t, f.post(t, fvRevealDevice, "reveal", `{"reasonCode":"security_investigation"}`), fvRevealDevice)
	if n := f.count(t, `SELECT count(*) FROM audit_events WHERE event_type='mdm.filevault.prk-revealed' AND actor_user_id=$1 AND data=jsonb_build_object('schemaVersion',1,'prkGeneration',1,'fallbackGeneration',NULL,'reasonCode','security_investigation') AND position($2 in data::text)=0`, f.user, fvRevealSentinel); n != 1 {
		t.Fatalf("v1 audit events = %d", n)
	}
	if n := f.count(t, `SELECT count(*) FROM mdm_filevault_status WHERE device_channel_id=$1 AND revealed_since_rotation`, fvRevealDevice); n != 1 {
		t.Fatal("marker not set")
	}
}
