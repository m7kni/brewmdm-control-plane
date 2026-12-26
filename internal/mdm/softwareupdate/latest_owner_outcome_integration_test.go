package softwareupdate

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// latestAuthorityBarrier belongs only to this test's service pool. Resolve is
// synchronous: PrepareConn and the device callback run on its calling goroutine.
// Only the UPDATE runs concurrently, delivering its result through pending.
// Observing a lock waiter does NOT order it ahead of a later authorization.
// PrepareConn supplies that missing barrier, outside the preceding transaction
// and before store.WithTx can BEGIN the next one, without any production hook.
type latestAuthorityBarrier struct {
	blockerPID uint32
	pending    <-chan error
	applied    int
	applyErr   error
}

func latestAuthorityPool(ctx context.Context, t *testing.T, h *testdb.Harness) (*pgxpool.Pool, *latestAuthorityBarrier) {
	t.Helper()
	barrier := &latestAuthorityBarrier{}
	config := h.ApplicationPool().Config()
	config.PrepareConn = func(ctx context.Context, conn *pgx.Conn) (bool, error) {
		if barrier.applyErr != nil {
			return true, barrier.applyErr
		}
		if barrier.pending != nil {
			select {
			case err := <-barrier.pending:
				barrier.pending = nil
				if err != nil {
					barrier.applyErr = fmt.Errorf("apply queued authority change: %w", err)
					return true, barrier.applyErr
				}
				barrier.applied++
			case <-ctx.Done():
				return true, ctx.Err()
			}
		}
		barrier.blockerPID = conn.PgConn().PID()
		return true, nil
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool, barrier
}

// queue starts one autocommit UPDATE and returns only when that exact backend
// is blocked by the service's current transaction. Do not wait for completion
// here: the device callback still holds the authorization locks it needs.
func (b *latestAuthorityBarrier) queue(ctx context.Context, t *testing.T, h *testdb.Harness, statement string, args ...any) {
	t.Helper()
	if b.pending != nil || b.blockerPID == 0 {
		t.Fatal("authority change requires one active service transaction and no pending change")
	}
	conn, err := h.AdminPool().Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pid := conn.Conn().PgConn().PID()
	done := make(chan error, 1)
	b.pending = done
	go func() {
		defer conn.Release()
		tag, err := conn.Exec(ctx, statement, args...)
		if err == nil && tag.RowsAffected() != 1 {
			err = fmt.Errorf("authority change affected %d rows, want 1", tag.RowsAffected())
		}
		done <- err
	}()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT $1::int = ANY(pg_blocking_pids($2::int))`, b.blockerPID, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case err := <-done:
			t.Fatalf("authority change finished before observing the transaction lock: %v", err)
		case <-ctx.Done():
			t.Fatalf("waiting for authority change to block: %v", ctx.Err())
		case <-ticker.C: // Poll for the real lock edge, not elapsed-time ordering.
		}
	}
}

func (b *latestAuthorityBarrier) requireApplied(t *testing.T, want int, result LatestResolveResult, err error) {
	t.Helper()
	if b.pending != nil || b.applied != want || b.applyErr != nil {
		t.Fatalf("authority change was not applied before the next transaction: applied=%d want=%d pending=%t updateErr=%v; resolveErr=%v result=%+v", b.applied, want, b.pending != nil, b.applyErr, err, result)
	}
}

// A re-resolution is one transaction per cohort, so the call can commit one
// cohort and refuse another. The result must say which: a cohort that committed
// is never reported by the failure of one that did not, and a call in which
// nothing could commit is still a plain refusal.
func TestLatestResolveReportsEachCohortWhenAuthorityChangesMidCall(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	owner := latestOwnerSession(t, h, "owner")
	devices := &fakeLatestDevices{complete: true, devices: map[string][]LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}},
	}}
	pool, barrier := latestAuthorityPool(ctx, t, h)
	service, err := NewLatestOwner(pool, devices)
	if err != nil {
		t.Fatal(err)
	}
	seedLatestCatalogue(t, h, true)
	intent := LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: MajorUpgradesInclude}
	macRoles := []string{"laptop", "server"}
	for _, role := range macRoles {
		if _, err := service.Set(ctx, owner, LatestSetRequest{Role: role, Intent: intent}); err != nil {
			t.Fatal(err)
		}
	}
	revisions := func() map[string]int64 {
		t.Helper()
		found := map[string]int64{}
		rows, err := h.AdminPool().Query(ctx, `SELECT role,resolution_revision FROM mdm_update_latest_intents`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var role string
			var revision int64
			if err := rows.Scan(&role, &revision); err != nil {
				t.Fatal(err)
			}
			found[role] = revision
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return found
	}
	byRole := func(result LatestResolveResult) map[string]LatestCohortResult {
		t.Helper()
		found := map[string]LatestCohortResult{}
		for _, item := range result.Roles {
			found[item.Role] = item
		}
		if len(found) != len(macRoles) {
			t.Fatalf("the result does not name each cohort once: %+v", result.Roles)
		}
		return found
	}

	// The session is revoked while the first cohort is being resolved. The first
	// cohort committed before that, so it is reported committed with its stored
	// target; the second is refused for authority. The call is not a refusal.
	victim := latestOwnerSession(t, h, "owner")
	revokeAt := devices.calls + 2
	devices.onCall = func(call int) {
		if call == revokeAt {
			barrier.queue(ctx, t, h, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, victim.ID)
		}
	}
	result, err := service.Resolve(ctx, victim, LatestResolveRequest{})
	devices.onCall = nil
	barrier.requireApplied(t, 1, result, err)
	if err != nil {
		t.Fatalf("a late loss of authority discarded the cohort that committed: %v; result=%+v", err, result)
	}
	cohorts := byRole(result)
	laptop, server := cohorts["laptop"], cohorts["server"]
	if laptop.Outcome != LatestOutcomeCommitted || laptop.Error != "" || laptop.Resolution.State != LatestResolved || laptop.Resolution.Effective == nil {
		t.Fatalf("laptop committed before the revocation and must say so: %+v", laptop)
	}
	if server.Outcome != LatestOutcomeRefused || server.Error == "" || server.Resolution.State != LatestUnresolved {
		t.Fatalf("server was refused and must say so: %+v", server)
	}
	// A refused cohort still names the intent it holds, so the console, whose
	// parser requires a well-formed intent in every entry, can show the cohort
	// that committed beside it.
	if server.Intent != intent.Normalized() {
		t.Fatalf("the refused cohort lost its intent: %+v", server.Intent)
	}
	if got := revisions(); got["laptop"] != 1 || got["server"] != 0 {
		t.Fatalf("stored resolution revisions disagree with the reported outcomes: %+v", got)
	}

	// An admin whose role is taken away after the call began is refused for the
	// cohort they acknowledged, while the cohort with no acknowledgement still
	// commits: the refusal comes first and does not hide the commit after it.
	ack := LatestAcknowledgement{LatestHold: LatestHold{Version: "27.0.1", BeforeDeadline: "2099-01-01T17:00:00", AfterDeadline: "2099-01-02T17:00:00"}, Reason: "approved"}
	demoted := latestOwnerSession(t, h, "admin")
	demoteAt := devices.calls + 1
	devices.onCall = func(call int) {
		if call == demoteAt {
			barrier.queue(ctx, t, h, `UPDATE access_assignments SET role='operator' WHERE user_id=(SELECT id FROM users WHERE id=$1 FOR UPDATE)`, demoted.UserID)
		}
	}
	// The pre-check holds the acknowledging authority. Queue the demotion while
	// it reads devices; the acquisition barrier waits for it after the pre-check
	// releases its locks and before either cohort's own transaction begins.
	mixed, err := service.Resolve(ctx, demoted, LatestResolveRequest{Acknowledgements: map[string]LatestAcknowledgement{"laptop": ack}})
	devices.onCall = nil
	barrier.requireApplied(t, 2, mixed, err)
	if err != nil {
		t.Fatalf("a refused cohort discarded the one that committed: %v; result=%+v", err, mixed)
	}
	cohorts = byRole(mixed)
	if cohorts["laptop"].Outcome != LatestOutcomeRefused || cohorts["laptop"].Error == "" || cohorts["server"].Outcome != LatestOutcomeCommitted || cohorts["server"].Error != "" {
		t.Fatalf("outcomes after a demotion = %+v", mixed.Roles)
	}

	// When every cohort is refused for authority nothing committed, so the whole
	// call is the plain refusal it always was.
	gone := latestOwnerSession(t, h, "owner")
	goneAt := devices.calls + 1
	devices.onCall = func(call int) {
		if call == goneAt {
			barrier.queue(ctx, t, h, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, gone.ID)
		}
	}
	final, err := service.Resolve(ctx, gone, LatestResolveRequest{})
	devices.onCall = nil
	barrier.requireApplied(t, 3, final, err)
	if !errors.Is(err, ErrLatestForbidden) {
		t.Fatalf("a call in which no cohort could commit = %v; result=%+v", err, final)
	}
}

func TestLatestResolveRetainsExactAgentGrantThroughCohortCommit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 180*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	owner := latestOwnerSession(t, h, "owner")
	tokens, err := apitoken.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	minted, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "Fixture writer", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		t.Fatal("fixture grant could not be issued")
	}
	const operation = "POST /api/v1/mdm/update-latest/resolutions"
	admitted, err := tokens.AdmitAgent(ctx, minted.Secret, operation)
	if err != nil {
		t.Fatal("fixture grant was not admitted")
	}
	actor := auth.Session{UserID: admitted.MintedByUserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.MustParse(admitted.TokenID), UseID: admitted.UseID, Capability: authz.OperationsCreate}}
	devices := &fakeLatestDevices{complete: true, devices: map[string][]LatestDevice{
		"laptop": {{ID: "44444444-4444-4444-8444-444444444444", Hardware: "J700AP", OSVersion: "27.0"}},
		"server": {{ID: "55555555-5555-4555-8555-555555555555", Hardware: "J700AP", OSVersion: "27.0"}},
	}}
	pool, barrier := latestAuthorityPool(ctx, t, h)
	service, err := NewLatestOwner(pool, devices)
	if err != nil {
		t.Fatal(err)
	}
	seedLatestCatalogue(t, h, true)
	for _, role := range []string{"laptop", "server"} {
		if _, err := service.Set(ctx, owner, LatestSetRequest{Role: role, Intent: LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00"}}); err != nil {
			t.Fatal(err)
		}
	}
	devices.onCall = func(call int) {
		if call == 2 {
			barrier.queue(ctx, t, h, `UPDATE api_tokens SET revoked_at=clock_timestamp(),revoked_by_user_id=$2 WHERE id=$1`, admitted.TokenID, owner.UserID)
		}
	}
	request := LatestResolveRequest{Key: "synthetic-mid-cohort-revocation"}
	result, err := service.Resolve(ctx, actor, request)
	barrier.requireApplied(t, 1, result, err)
	if err != nil || len(result.Roles) != 2 || result.Roles[0].Role != "laptop" || result.Roles[0].Outcome != LatestOutcomeCommitted ||
		result.Roles[1].Role != "server" || result.Roles[1].Outcome != LatestOutcomeRefused {
		t.Fatal("revoking the locked grant did not preserve only its first cohort's commit")
	}
	// No middleware context: the writer itself binds the checked use.
	var all, exact int
	if err := h.AdminPool().QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE l.use_event_id=$1 AND a.actor_user_id=$2 AND a.data='{"schemaVersion":1,"scope":"laptop","resolutionRevision":1,"outcome":"stored"}'::jsonb)
FROM audit_events a LEFT JOIN api_agent_domain_events l ON l.event_id=a.id WHERE a.event_type='mdm.update-latest.resolution-committed'`, admitted.UseID, owner.UserID).Scan(&all, &exact); err != nil {
		t.Fatal(err)
	}
	if all != 1 || exact != 1 {
		t.Fatal("the actual locked use did not get the only committed outcome")
	}
	if _, err := service.Resolve(ctx, actor, request); !errors.Is(err, ErrLatestForbidden) {
		t.Fatal("a revoked grant retrieved its previously stored receipt")
	}
}
