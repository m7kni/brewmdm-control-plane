package enrolmentlife

import (
	"context"
	"errors"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

type failingAudit struct{}

func (failingAudit) Append(context.Context, audit.Transaction, audit.Entry) error {
	return errors.New("scripted audit refusal")
}

func TestLifecycleRequiresSignedInOwnerBeforeBusinessLookup(t *testing.T) {
	for _, scenario := range []struct{ name, statement string }{
		{"operator", `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`},
		{"auditor", `UPDATE access_assignments SET role='auditor' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`},
		{"disabled-user", `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`},
		{"session-without-identity", `UPDATE sessions SET oidc_identity_id=NULL WHERE user_id=$1`},
		{"disabled-identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`},
		{"revoked-session", `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`},
		// Profile issue and retirement are both routine (#1550): a stale proof
		// refuses neither.
		{"stale-session", `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour' WHERE user_id=$1`},
		{"expired-session", `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE user_id=$1`},
		{"recovery", `UPDATE sessions SET scope='recovery',oidc_identity_id=NULL WHERE user_id=$1`},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			h := lifecycleDatabase(t)
			r := lifecycleOwner(t, h)
			ctx := context.Background()
			if _, err := h.MigrationPool().Exec(ctx, scenario.statement, r.OwnerUserID); err != nil {
				t.Fatal(err)
			}
			s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
			if _, err := s.Issue(ctx, r); scenario.name == "stale-session" && errors.Is(err, ErrForbidden) {
				t.Fatalf("issue an hour after sign-in=%v, want past authority", err)
			} else if scenario.name != "stale-session" && !errors.Is(err, ErrForbidden) {
				t.Fatalf("issue=%v", err)
			}
			if _, err := s.Retire(ctx, RetirementRequest{IssueRequest: r, EnrolmentID: uuid.New()}); scenario.name == "stale-session" && errors.Is(err, ErrForbidden) {
				t.Fatalf("retire an hour after sign-in=%v, want past authority", err)
			} else if scenario.name != "stale-session" && !errors.Is(err, ErrForbidden) {
				t.Fatalf("retire=%v", err)
			}
			var count int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM mdm_enrolment_retirement_receipts)+(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox_events)`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("unauthorized side effects=%d err=%v", count, err)
			}
		})
	}
}

func TestRetirementRollsBackAuditFailureAndSerializesSameKey(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	ctx := context.Background()
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	r := RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: failingAudit{}}}
	if _, err := s.Retire(ctx, r); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("audit failure=%v", err)
	}
	var active, receipts, tombstones, archived int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolments WHERE enabled),(SELECT count(*) FROM mdm_enrolment_retirement_receipts),(SELECT count(*) FROM mdm_retired_device_channels),(SELECT count(*) FROM mdm_issued_access_rights_archive)`).Scan(&active, &receipts, &tombstones, &archived); err != nil {
		t.Fatal(err)
	}
	if active != 2 || receipts != 0 || tombstones != 0 || archived != 0 {
		t.Fatal("failed audit committed partial retirement")
	}
	s.config.Audit = audit.NewPostgresAppender()
	// Separate fresh Owners let both transactions reach the idempotency lock.
	// One actor must win; the other receives the closed key conflict.
	other := lifecycleOwner(t, h)
	other.IdempotencyDigest = owner.IdempotencyDigest
	other.RequestFingerprint = owner.RequestFingerprint
	requests := []RetirementRequest{r, {IssueRequest: other, EnrolmentID: f.target}}
	results := make([]RetirementReceipt, 2)
	errs := make([]error, 2)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range requests {
		wg.Add(1)
		go func(i int) { defer wg.Done(); <-start; results[i], errs[i] = s.Retire(ctx, requests[i]) }(i)
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range errs {
		if err == nil {
			if winner != -1 {
				t.Fatal("two actors used one key")
			}
			winner = i
		} else if !errors.Is(err, ErrConflict) {
			t.Fatalf("concurrent retire error=%v", err)
		}
	}
	if winner < 0 {
		t.Fatal("no retirement succeeded")
	}
	replay, err := s.Retire(ctx, requests[winner])
	if err != nil || !reflect.DeepEqual(replay, results[winner]) {
		t.Fatalf("winner replay changed: %v", err)
	}
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.enrolment.retired'`).Scan(&receipts); err != nil || receipts != 1 {
		t.Fatalf("concurrent success audits=%d err=%v", receipts, err)
	}
}

func TestRetirementRefusesForeignLineageWithoutPartialEffects(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	ctx := context.Background()
	owner := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_scep_identities SET device_channel_id='foreign-channel' WHERE device_channel_id IS NULL`); err != nil {
		t.Fatal(err)
	}
	owner.IdempotencyDigest, owner.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	s := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	if _, err := s.Retire(ctx, RetirementRequest{IssueRequest: owner, EnrolmentID: f.target}); !errors.Is(err, ErrConflict) {
		t.Fatalf("foreign lineage=%v", err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_retired_device_channels`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("foreign conflict mutated tombstones=%d err=%v", count, err)
	}
}

func TestLifecycleRechecksFreshnessAfterIdempotencyLockWait(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"issue", "retire"} {
		t.Run(operation, func(t *testing.T) {
			h := lifecycleDatabase(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			request := lifecycleOwner(t, h)
			target := uuid.New()
			domain := "brewmdm.mdm-profile-issue/v1:"
			if operation == "retire" {
				domain = "brewmdm.mdm-enrolment-retire/v1:"
				request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), &target)
			}
			blocker, err := h.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(context.Background()) }()
			if err = lockKey(ctx, blocker, domain, request.IdempotencyDigest); err != nil {
				t.Fatal(err)
			}
			// Issue and retirement are routine (#1550): the session idles out
			// during the wait.
			expiry := `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '7 seconds' WHERE id=$1 AND $2::double precision > 0 RETURNING idle_expires_at`
			var staleAt time.Time
			if err = h.MigrationPool().QueryRow(ctx, expiry, request.SessionID, authz.FreshnessWindow.Seconds()).Scan(&staleAt); err != nil {
				t.Fatal(err)
			}
			service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
			done := make(chan error, 1)
			go func() {
				if operation == "issue" {
					_, err := service.Issue(ctx, request)
					done <- err
				} else {
					_, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: target})
					done <- err
				}
			}()
			deadline := time.Now().Add(6 * time.Second)
			for {
				var waiting bool
				if err = h.MigrationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND NOT granted)`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("request did not reach the held key lock while fresh")
				}
				time.Sleep(10 * time.Millisecond)
			}
			for {
				var stale bool
				if err = h.MigrationPool().QueryRow(ctx, `SELECT clock_timestamp()>=$1`, staleAt).Scan(&stale); err != nil {
					t.Fatal(err)
				}
				if stale {
					break
				}
				time.Sleep(20 * time.Millisecond)
			}
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err = <-done; !errors.Is(err, ErrForbidden) {
				t.Fatalf("stale authority after lock wait=%v", err)
			}
		})
	}
}

// The same live session retains authority as Admin, then loses it as Operator.
func TestLifecycleFollowsTheOwnersLiveRole(t *testing.T) {
	h := lifecycleDatabase(t)
	request := lifecycleOwner(t, h)
	ctx := context.Background()
	service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	retire := func() error {
		_, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: uuid.New()})
		return err
	}
	if err := retire(); err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("Owner = %v, want past authority", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='admin' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, request.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	if err := retire(); err == nil || errors.Is(err, ErrForbidden) {
		t.Fatalf("Admin = %v, want past authority", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, request.OwnerUserID); err != nil {
		t.Fatal(err)
	}
	if err := retire(); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator = %v, want forbidden", err)
	}
	if _, err := service.Issue(ctx, request); !errors.Is(err, ErrForbidden) {
		t.Fatalf("Operator issue = %v, want forbidden", err)
	}
}

func TestRetirementAuditIsClosedAndReceiptIsImmutable(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	request := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	ctx := context.Background()
	request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	r := RetirementRequest{IssueRequest: request, EnrolmentID: f.target}
	service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	if _, err := service.Retire(ctx, r); err != nil {
		t.Fatal(err)
	}
	for _, expression := range []string{`data || '{"challenge":"synthetic-forbidden"}'::jsonb`, `data - 'schemaVersion'`, `data || '{"identityDisposition":"revoked"}'::jsonb`} {
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,occurred_at,data) SELECT event_type,actor_user_id,subject_id,occurred_at,`+expression+` FROM audit_events WHERE event_type='mdm.enrolment.retired' LIMIT 1`); err == nil {
			t.Fatal("open retirement audit admitted")
		}
	}
	for _, table := range []string{"mdm_enrolment_retirement_receipts", "mdm_retired_device_channels", "mdm_retired_profile_lineages"} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE `+table+` SET retired_at=retired_at`); err == nil {
			t.Fatalf("application changed immutable %s", table)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_retirement_receipts SET identity_count=identity_count+1`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Retire(ctx, r); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("corrupt receipt replay=%v", err)
	}
}

func TestRetirementReplayReconcilesParkedCommands(t *testing.T) {
	t.Parallel()
	h := lifecycleDatabase(t)
	request := lifecycleOwner(t, h)
	f := seedRetirement(t, h)
	ctx := context.Background()
	request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), &f.target)
	r := RetirementRequest{IssueRequest: request, EnrolmentID: f.target}
	service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
	receipt, err := service.Retire(ctx, r)
	if err != nil || receipt.ParkedCommandCount == 0 {
		t.Fatalf("retire=%v count=%d", err, receipt.ParkedCommandCount)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_retirement_receipts SET parked_command_count=parked_command_count+1 WHERE id=$1`, receipt.RetirementID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Retire(ctx, r); !errors.Is(err, ErrUnavailable) {
		t.Errorf("corrupt parked count replay=%v", err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_retirement_receipts SET parked_command_count=parked_command_count-1 WHERE id=$1`, receipt.RetirementID); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolment_queue SET parked_at=parked_at-interval '1 second' WHERE park_reason='enrolment-retired'`); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Retire(ctx, r); !errors.Is(err, ErrUnavailable) {
		t.Errorf("corrupt parked timestamp replay=%v", err)
	}
}

func waitForLifecycleLock(ctx context.Context, t *testing.T, pool *pgxpool.Pool, blockerPID uint32) {
	t.Helper()
	for {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1::integer=ANY(pg_blocking_pids(pid)))`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("authority contender never reached the held database lock")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestLifecycleAuthorityMutationWinsBeforeLockWait(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"demote", "revoke"} {
		for _, operation := range []string{"issue", "retire"} {
			t.Run(mutation+"/"+operation, func(t *testing.T) {
				h := lifecycleDatabase(t)
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				request := lifecycleOwner(t, h)
				blocker, err := h.MigrationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = blocker.Rollback(context.Background()) }()
				statement := `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`
				if mutation == "revoke" {
					statement = `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`
				}
				if _, err := blocker.Exec(ctx, statement, request.OwnerUserID); err != nil {
					t.Fatal(err)
				}
				service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: audit.NewPostgresAppender()}}
				done := make(chan error, 1)
				go func() {
					if operation == "issue" {
						_, err := service.Issue(ctx, request)
						done <- err
					} else {
						_, err := service.Retire(ctx, RetirementRequest{IssueRequest: request, EnrolmentID: uuid.New()})
						done <- err
					}
				}()
				waitForLifecycleLock(ctx, t, h.MigrationPool(), blocker.Conn().PgConn().PID())
				if err := blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, ErrForbidden) {
					t.Fatalf("authority change after lock wait admitted operation: %v", err)
				}
				var effects int
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_scep_challenges)+(SELECT count(*) FROM mdm_profile_issuance_receipts)+(SELECT count(*) FROM mdm_enrolment_retirement_receipts)+(SELECT count(*) FROM audit_events)+(SELECT count(*) FROM outbox_events)`).Scan(&effects); err != nil || effects != 0 {
					t.Fatalf("authority loser effects=%d err=%v", effects, err)
				}
			})
		}
	}
}

func TestLifecycleAuthorityMutationWaitsUntilRetirementCommits(t *testing.T) {
	t.Parallel()
	for _, mutation := range []string{"demote", "revoke"} {
		t.Run(mutation, func(t *testing.T) {
			h := lifecycleDatabase(t)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			request := lifecycleOwner(t, h)
			f := seedRetirement(t, h)
			request.IdempotencyDigest, request.RequestFingerprint = Digests(uuid.NewString(), &f.target)
			r := RetirementRequest{IssueRequest: request, EnrolmentID: f.target}
			gate := gatedLifecycleAudit{entered: make(chan struct{}), release: make(chan struct{})}
			service := &Service{config: Config{Pool: h.ApplicationPool(), Audit: gate}}
			retired := make(chan error, 1)
			go func() { _, err := service.Retire(ctx, r); retired <- err }()
			select {
			case <-gate.entered:
			case err := <-retired:
				t.Fatalf("retirement before barrier: %v", err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			released := false
			defer func() {
				if !released {
					close(gate.release)
				}
			}()
			var retirementPID uint32
			if err := h.MigrationPool().QueryRow(ctx, `SELECT pid FROM pg_locks WHERE database = (SELECT oid FROM pg_database WHERE datname = current_database()) AND locktype='advisory' AND granted LIMIT 1`).Scan(&retirementPID); err != nil {
				t.Fatal(err)
			}
			changed := make(chan error, 1)
			statement := `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`
			if mutation == "revoke" {
				statement = `UPDATE sessions SET revoked_at=clock_timestamp() WHERE user_id=$1`
			}
			go func() { _, err := h.MigrationPool().Exec(ctx, statement, request.OwnerUserID); changed <- err }()
			waitForLifecycleLock(ctx, t, h.MigrationPool(), retirementPID)
			close(gate.release)
			released = true
			if err := <-retired; err != nil {
				t.Fatalf("authorized retirement lost ordering: %v", err)
			}
			if err := <-changed; err != nil {
				t.Fatal(err)
			}
			if _, err := service.Retire(ctx, r); !errors.Is(err, ErrForbidden) {
				t.Fatalf("changed authority replay: %v", err)
			}
			var receipts, audits, outbox int
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_enrolment_retirement_receipts),(SELECT count(*) FROM audit_events),(SELECT count(*) FROM outbox_events)`).Scan(&receipts, &audits, &outbox); err != nil || receipts != 1 || audits != 1 || outbox != 1 {
				t.Fatalf("authority ordering effects=%d/%d/%d err=%v", receipts, audits, outbox, err)
			}
		})
	}
}
