package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/access"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// A bearer token carries its minter's authority without a session, so the
// minter's lifecycle must reach it: removal and a demotion that drops the
// scope revoke the token in the lifecycle transaction, and every use
// re-checks the minter's live state and role. Each assertion goes through
// RequireAPIToken, the boundary the production export and plan routes mount.
type minterLifecycleFixture struct {
	ctx      context.Context
	h        *testdb.Harness
	tokens   *apitoken.Service
	access   *access.Service
	actor    auth.Session
	minter   auth.Session
	bystand  auth.Session
	servers  map[apitoken.Scope]*httptest.Server
	t        *testing.T
	appender audit.Appender
}

func newMinterLifecycleFixture(t *testing.T) *minterLifecycleFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	h := startAPITokenHarness(t)
	tokens, err := apitoken.NewServiceWithLimits(h.ApplicationPool(), apitoken.RateLimit{Requests: 1000, Window: time.Minute}, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	f := &minterLifecycleFixture{
		ctx: ctx, h: h, tokens: tokens, t: t,
		appender: audit.NewPostgresAppender(),
		actor:    seedAPITokenBrowserSession(ctx, t, h, authz.Owner),
		minter:   seedAPITokenBrowserSession(ctx, t, h, authz.Owner),
		bystand:  seedAPITokenBrowserSession(ctx, t, h, authz.Owner),
		servers:  map[apitoken.Scope]*httptest.Server{},
	}
	f.access = access.NewService(h.ApplicationPool(), f.appender)
	for _, scope := range []apitoken.Scope{apitoken.FleetConfigExport, apitoken.FleetConfigPlan} {
		server := httptest.NewServer(httpapi.RequireAPIToken(tokens, scope, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			writer.WriteHeader(http.StatusNoContent)
		})))
		t.Cleanup(server.Close)
		f.servers[scope] = server
	}
	return f
}

func (f *minterLifecycleFixture) assignRole(userID string, role authz.Role) error {
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		return err
	}
	current, err := access.ReadAssignments(f.ctx, tx, userID)
	if rollbackErr := tx.Rollback(f.ctx); rollbackErr != nil {
		return rollbackErr
	}
	if err != nil {
		return err
	}
	_, err = f.access.SetAssignments(f.ctx, f.actor, userID, access.AssignmentSet{
		ExpectedVersion: current.Version, Assignments: []access.RoleChoice{{Role: role, Scope: access.Scope{Kind: "fleet"}}},
	})
	return err
}

func (f *minterLifecycleFixture) mint(session auth.Session, name string, scopes ...apitoken.Scope) apitoken.Minted {
	f.t.Helper()
	minted, err := f.tokens.Mint(f.ctx, session, apitoken.MintInput{Name: name, Scopes: scopes, ExpiresAt: time.Now().UTC().Add(time.Hour)})
	if err != nil {
		f.t.Fatalf("mint %s: %v", name, err)
	}
	return minted
}

// useResult is a bearer request's outcome as a value, so a goroutine reports
// a transport failure over its channel instead of calling t.Fatal off the test
// goroutine.
type useResult struct {
	code int
	err  error
}

func (f *minterLifecycleFixture) request(scope apitoken.Scope, secret string) useResult {
	server := f.servers[scope]
	request, err := http.NewRequestWithContext(f.ctx, http.MethodGet, server.URL, nil)
	if err != nil {
		return useResult{err: err}
	}
	request.Header.Set("Authorization", "Bearer "+secret)
	response, err := server.Client().Do(request)
	if err != nil {
		return useResult{err: err}
	}
	if err := response.Body.Close(); err != nil {
		return useResult{err: err}
	}
	return useResult{code: response.StatusCode}
}

// requestAsync issues the request on its own goroutine; the receiver reads the
// result on the test goroutine.
func (f *minterLifecycleFixture) requestAsync(scope apitoken.Scope, secret string) <-chan useResult {
	result := make(chan useResult, 1)
	go func() { result <- f.request(scope, secret) }()
	return result
}

// code returns the status of a completed request, failing the test goroutine
// on a transport error.
func (f *minterLifecycleFixture) code(result useResult) int {
	f.t.Helper()
	if result.err != nil {
		f.t.Fatal(result.err)
	}
	return result.code
}

func (f *minterLifecycleFixture) status(scope apitoken.Scope, secret string) int {
	f.t.Helper()
	return f.code(f.request(scope, secret))
}

func (f *minterLifecycleFixture) expectStatus(label string, scope apitoken.Scope, secret string, want int) {
	f.t.Helper()
	if got := f.status(scope, secret); got != want {
		f.t.Fatalf("%s %s status=%d, want %d", label, scope, got, want)
	}
}

// expectLifecycleRevocation checks the token row and its closed-vocabulary
// audit row: revoked by the lifecycle actor, recorded as a browser-user revoke
// of exactly the token's scopes.
func (f *minterLifecycleFixture) expectLifecycleRevocation(minted apitoken.Minted) {
	f.t.Helper()
	var revokedBy string
	var revokes int
	var scopesMatch bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `
		SELECT COALESCE(token.revoked_by_user_id::text,''),
			(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=token.id AND operation='revoke' AND actor_kind='browser-user' AND actor_user_id=$2 AND actor_token_id IS NULL),
			(SELECT bool_and(event.scopes = ARRAY(SELECT scope FROM api_token_scopes WHERE token_id=token.id ORDER BY scope)) FROM api_token_audit_events AS event WHERE event.subject_token_id=token.id AND event.operation='revoke')
		FROM api_tokens AS token WHERE token.id=$1`, minted.Token.ID, f.actor.UserID).Scan(&revokedBy, &revokes, &scopesMatch); err != nil {
		f.t.Fatal(err)
	}
	if revokedBy != f.actor.UserID || revokes != 1 || !scopesMatch {
		f.t.Fatalf("token %s revoked_by=%q revoke audits=%d scopes match=%t, want lifecycle actor and one revoke of its scopes", minted.Token.ID, revokedBy, revokes, scopesMatch)
	}
}

func (f *minterLifecycleFixture) expectNotRevoked(minted apitoken.Minted) {
	f.t.Helper()
	var revoked bool
	var revokes int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT revoked_at IS NOT NULL,(SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='revoke') FROM api_tokens WHERE id=$1`, minted.Token.ID).Scan(&revoked, &revokes); err != nil {
		f.t.Fatal(err)
	}
	if revoked || revokes != 0 {
		f.t.Fatalf("token %s revoked=%t revoke audits=%d, want untouched", minted.Token.ID, revoked, revokes)
	}
}

// expectNoTokenMaterial scans every audit, outbox and token-audit row for the
// presentations and any encoding of their digests.
func (f *minterLifecycleFixture) expectNoTokenMaterial(minted ...apitoken.Minted) {
	f.t.Helper()
	var ledger string
	if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT COALESCE((SELECT string_agg(row_to_json(a)::text, E'\n') FROM api_token_audit_events a),'') || COALESCE((SELECT string_agg(row_to_json(e)::text, E'\n') FROM audit_events e),'') || COALESCE((SELECT string_agg(row_to_json(o)::text, E'\n') FROM outbox_events o),'')`).Scan(&ledger); err != nil {
		f.t.Fatal(err)
	}
	if ledger == "" {
		f.t.Fatal("empty audit ledger; the scan would assert nothing")
	}
	for _, token := range minted {
		raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token.Secret, "bmdm_"))
		if err != nil {
			f.t.Fatal(err)
		}
		sum := sha256.Sum256(append([]byte("brewmdm.api-token.v1\x00"), raw...))
		for _, needle := range []string{token.Secret, strings.TrimPrefix(token.Secret, "bmdm_"), hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(sum[:]), base64.RawURLEncoding.EncodeToString(sum[:])} {
			if strings.Contains(ledger, needle) {
				f.t.Fatalf("audit ledger carries token material for %s", token.Token.ID)
			}
		}
	}
}

func TestAPITokenBearerRefusedAfterMinterRemoved(t *testing.T) {
	t.Parallel()
	f := newMinterLifecycleFixture(t)
	export := f.mint(f.minter, "removed-export", apitoken.FleetConfigExport)
	plan := f.mint(f.minter, "removed-plan", apitoken.FleetConfigPlan)
	both := f.mint(f.minter, "removed-both", apitoken.FleetConfigExport, apitoken.FleetConfigPlan)
	apply := f.mint(f.minter, "removed-apply", apitoken.FleetConfigApply)
	survivor := f.mint(f.bystand, "bystander-export", apitoken.FleetConfigExport, apitoken.FleetConfigPlan)

	f.expectStatus("pre-removal export", apitoken.FleetConfigExport, export.Secret, http.StatusNoContent)
	f.expectStatus("pre-removal plan", apitoken.FleetConfigPlan, plan.Secret, http.StatusNoContent)

	if err := f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Remove); err != nil {
		t.Fatalf("remove minter: %v", err)
	}

	f.expectStatus("removed minter export", apitoken.FleetConfigExport, export.Secret, http.StatusUnauthorized)
	f.expectStatus("removed minter plan", apitoken.FleetConfigPlan, plan.Secret, http.StatusUnauthorized)
	f.expectStatus("removed minter combined export", apitoken.FleetConfigExport, both.Secret, http.StatusUnauthorized)
	f.expectStatus("removed minter combined plan", apitoken.FleetConfigPlan, both.Secret, http.StatusUnauthorized)
	if err := f.tokens.PreflightApply(f.ctx, apply.Secret); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("removed minter apply preflight=%v, want unauthorized", err)
	}
	for _, minted := range []apitoken.Minted{export, plan, both, apply} {
		f.expectLifecycleRevocation(minted)
	}

	// Another Owner's token is not part of the removal.
	f.expectNotRevoked(survivor)
	f.expectStatus("bystander export", apitoken.FleetConfigExport, survivor.Secret, http.StatusNoContent)
	f.expectStatus("bystander plan", apitoken.FleetConfigPlan, survivor.Secret, http.StatusNoContent)

	var removedAudits int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='user.removed' AND subject_id=$1`, f.minter.UserID).Scan(&removedAudits); err != nil || removedAudits != 1 {
		t.Fatalf("user.removed audits=%d err=%v", removedAudits, err)
	}
	f.expectNoTokenMaterial(export, plan, both, apply, survivor)
}

func TestAPITokenBearerRefusedAfterMinterDemoted(t *testing.T) {
	t.Parallel()
	f := newMinterLifecycleFixture(t)
	export := f.mint(f.minter, "demoted-export", apitoken.FleetConfigExport)
	plan := f.mint(f.minter, "demoted-plan", apitoken.FleetConfigPlan)
	survivor := f.mint(f.bystand, "bystander-plan", apitoken.FleetConfigPlan)

	if err := f.assignRole(f.minter.UserID, authz.Operator); err != nil {
		t.Fatalf("demote minter: %v", err)
	}
	f.expectStatus("demoted minter export", apitoken.FleetConfigExport, export.Secret, http.StatusUnauthorized)
	f.expectStatus("demoted minter plan", apitoken.FleetConfigPlan, plan.Secret, http.StatusUnauthorized)
	f.expectLifecycleRevocation(export)
	f.expectLifecycleRevocation(plan)
	f.expectNotRevoked(survivor)
	f.expectStatus("bystander plan", apitoken.FleetConfigPlan, survivor.Secret, http.StatusNoContent)

	// A role change that leaves no token behind still commits.
	operator := seedAPITokenBrowserSession(f.ctx, t, f.h, authz.Operator)
	if err := f.assignRole(operator.UserID, authz.Auditor); err != nil {
		t.Fatalf("token-less role change: %v", err)
	}
	f.expectNoTokenMaterial(export, plan, survivor)
}

// Revocation is the lifecycle effect; this is the defence in depth. A minter
// whose row changes by any path (a disable, or a role written without the
// lifecycle service) is refused at use until its authority is live again.
func TestAPITokenUseRequiresLiveMinterAuthority(t *testing.T) {
	t.Parallel()
	f := newMinterLifecycleFixture(t)
	minted := f.mint(f.minter, "live-authority", apitoken.FleetConfigExport, apitoken.FleetConfigPlan)
	f.expectStatus("active owner export", apitoken.FleetConfigExport, minted.Secret, http.StatusNoContent)
	f.expectStatus("active owner plan", apitoken.FleetConfigPlan, minted.Secret, http.StatusNoContent)

	for _, role := range []authz.Role{authz.Operator, authz.Auditor} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role=$2 WHERE user_id=$1`, f.minter.UserID, string(role)); err != nil {
			t.Fatal(err)
		}
		f.expectStatus(string(role)+" minter export", apitoken.FleetConfigExport, minted.Secret, http.StatusForbidden)
		f.expectStatus(string(role)+" minter plan", apitoken.FleetConfigPlan, minted.Secret, http.StatusForbidden)
	}
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE access_assignments SET role='owner' WHERE user_id=$1`, f.minter.UserID); err != nil {
		t.Fatal(err)
	}
	f.expectStatus("restored owner export", apitoken.FleetConfigExport, minted.Secret, http.StatusNoContent)

	// A state written without the lifecycle service (which would also revoke)
	// is still refused at use.
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE users SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, f.minter.UserID); err != nil {
		t.Fatal(err)
	}
	f.expectStatus("directly disabled minter export", apitoken.FleetConfigExport, minted.Secret, http.StatusForbidden)
	f.expectStatus("directly disabled minter plan", apitoken.FleetConfigPlan, minted.Secret, http.StatusForbidden)
	if _, err := f.h.ApplicationPool().Exec(f.ctx, `UPDATE users SET state='active',disabled_at=NULL WHERE id=$1`, f.minter.UserID); err != nil {
		t.Fatal(err)
	}
	f.expectStatus("directly reinstated minter export", apitoken.FleetConfigExport, minted.Secret, http.StatusNoContent)
}

// Disable is the containment action: it revokes the minter's tokens in the
// lifecycle transaction, as it revokes sessions, so Reinstate cannot bring a
// token back.
func TestAPITokenBearerRefusedAfterMinterDisabled(t *testing.T) {
	t.Parallel()
	f := newMinterLifecycleFixture(t)
	export := f.mint(f.minter, "disabled-export", apitoken.FleetConfigExport)
	plan := f.mint(f.minter, "disabled-plan", apitoken.FleetConfigPlan)
	apply := f.mint(f.minter, "disabled-apply", apitoken.FleetConfigApply)
	survivor := f.mint(f.bystand, "bystander-plan", apitoken.FleetConfigPlan)

	if err := f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Disable); err != nil {
		t.Fatalf("disable minter: %v", err)
	}
	f.expectStatus("disabled minter export", apitoken.FleetConfigExport, export.Secret, http.StatusUnauthorized)
	f.expectStatus("disabled minter plan", apitoken.FleetConfigPlan, plan.Secret, http.StatusUnauthorized)
	if err := f.tokens.PreflightApply(f.ctx, apply.Secret); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("disabled minter apply preflight=%v, want unauthorized", err)
	}
	for _, minted := range []apitoken.Minted{export, plan, apply} {
		f.expectLifecycleRevocation(minted)
	}
	f.expectNotRevoked(survivor)
	f.expectStatus("bystander plan", apitoken.FleetConfigPlan, survivor.Secret, http.StatusNoContent)

	if err := f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Reinstate); err != nil {
		t.Fatalf("reinstate minter: %v", err)
	}
	f.expectStatus("reinstated minter export", apitoken.FleetConfigExport, export.Secret, http.StatusUnauthorized)
	f.expectStatus("reinstated minter plan", apitoken.FleetConfigPlan, plan.Secret, http.StatusUnauthorized)
	if err := f.tokens.PreflightApply(f.ctx, apply.Secret); !errors.Is(err, apitoken.ErrUnauthorized) {
		t.Fatalf("reinstated minter apply preflight=%v, want unauthorized", err)
	}
	for _, minted := range []apitoken.Minted{export, plan, apply} {
		f.expectLifecycleRevocation(minted)
	}
	f.expectNoTokenMaterial(export, plan, apply, survivor)
}

// lifecycleCommitBarrier holds the lifecycle transaction after every effect,
// token revocation included, and just before commit.
type lifecycleCommitBarrier struct {
	reached chan struct{}
	release chan struct{}
}

func (b lifecycleCommitBarrier) Append(ctx context.Context, tx audit.Transaction, entry audit.Entry) error {
	if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
		return err
	}
	close(b.reached)
	select {
	case <-b.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// waitForLockWaiter observes a waiter blocked by the transaction locking one
// of these exact token rows (xmax), not an unrelated waiter in the database.
func waitForLockWaiter[T any](t *testing.T, f *minterLifecycleFixture, done <-chan T, label string, tokenIDs ...string) {
	t.Helper()
	waitForWaiterOn(t, f, done, label, []string{"transactionid", "tuple"}, tokenIDs)
}

// waitForOwnerLockWaiter observes a waiter queued on an advisory lock held by
// the transaction that has already locked these exact token rows.
func waitForOwnerLockWaiter[T any](t *testing.T, f *minterLifecycleFixture, done <-chan T, label string, tokenIDs ...string) {
	t.Helper()
	waitForWaiterOn(t, f, done, label, []string{"advisory"}, tokenIDs)
}

func waitForWaiterOn[T any](t *testing.T, f *minterLifecycleFixture, done <-chan T, label string, events, tokenIDs []string) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		waiting, err := lockWaiterCount(f, events, tokenIDs)
		if err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		select {
		case value := <-done:
			t.Fatalf("%s finished without waiting on the lock: %v", label, value)
		case <-ticker.C:
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		}
	}
}

func tokenLockWaiterCount(f *minterLifecycleFixture, tokenIDs []string) (int, error) {
	return lockWaiterCount(f, []string{"transactionid", "tuple"}, tokenIDs)
}

func lockWaiterCount(f *minterLifecycleFixture, events, tokenIDs []string) (int, error) {
	var waiting int
	err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity waiter
WHERE datname=current_database() AND wait_event_type='Lock' AND wait_event=ANY($2::text[])
AND EXISTS (SELECT 1 FROM api_tokens token JOIN pg_locks holder ON holder.transactionid::text=token.xmax::text
 WHERE token.id=ANY($1::uuid[]) AND holder.granted AND holder.locktype='transactionid'
 AND holder.pid=ANY(pg_blocking_pids(waiter.pid)))`, tokenIDs, events).Scan(&waiting)
	return waiting, err
}

// Remove commits after the token's in-flight use, or the use is refused after
// Remove commits; a use never succeeds against a committed removal.
func TestAPITokenRemovalSerialisesWithInFlightUse(t *testing.T) {
	t.Parallel()
	t.Run("use in flight completes before removal commits", func(t *testing.T) {
		f := newMinterLifecycleFixture(t)
		minted := f.mint(f.minter, "in-flight-use", apitoken.FleetConfigExport)
		// Pause a real use after its authority reads, holding its token lock,
		// at its use-audit insert.
		const pauseKey = 344001
		if _, err := f.h.MigrationPool().Exec(f.ctx, `
			CREATE FUNCTION pause_api_token_use() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN
				PERFORM pg_advisory_xact_lock_shared(344001);
				RETURN NEW;
			END
			$$;
			CREATE TRIGGER pause_api_token_use BEFORE INSERT ON api_token_audit_events
			FOR EACH ROW WHEN (NEW.operation = 'use') EXECUTE FUNCTION pause_api_token_use()`); err != nil {
			t.Fatal(err)
		}
		gate, err := f.h.AdminPool().Acquire(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer gate.Release()
		if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_lock($1)`, pauseKey); err != nil {
			t.Fatal(err)
		}
		used := f.requestAsync(apitoken.FleetConfigExport, minted.Secret)
		ticker := time.NewTicker(5 * time.Millisecond)
		for paused := false; !paused; {
			var count int
			if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory'`).Scan(&count); err != nil {
				t.Fatal(err)
			}
			paused = count > 0
			if !paused {
				select {
				case result := <-used:
					t.Fatalf("use finished before pausing: %d %v", result.code, result.err)
				case <-ticker.C:
				}
			}
		}
		ticker.Stop()
		removed := make(chan error, 1)
		go func() { removed <- f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Remove) }()
		waitForLockWaiter(t, f, removed, "remove", minted.Token.ID)
		// An unrelated token must not satisfy this concurrency witness.
		if waiting, err := tokenLockWaiterCount(f, []string{f.mint(f.bystand, "unrelated-witness", apitoken.FleetConfigPlan).Token.ID}); err != nil || waiting != 0 {
			t.Fatalf("unrelated token waiters=%d err=%v, want zero", waiting, err)
		}
		if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_unlock($1)`, pauseKey); err != nil {
			t.Fatal(err)
		}
		if code := f.code(<-used); code != http.StatusNoContent {
			t.Fatalf("use admitted before removal status=%d, want %d", code, http.StatusNoContent)
		}
		if err := <-removed; err != nil {
			t.Fatalf("remove after in-flight use: %v", err)
		}
		f.expectStatus("post-removal export", apitoken.FleetConfigExport, minted.Secret, http.StatusUnauthorized)
		f.expectLifecycleRevocation(minted)
	})

	t.Run("use after an uncommitted removal is refused", func(t *testing.T) {
		f := newMinterLifecycleFixture(t)
		minted := f.mint(f.minter, "removal-in-flight", apitoken.FleetConfigExport)
		barrier := lifecycleCommitBarrier{make(chan struct{}), make(chan struct{})}
		removed := make(chan error, 1)
		go func() {
			removed <- access.NewService(f.h.ApplicationPool(), barrier).ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Remove)
		}()
		select {
		case <-barrier.reached:
		case err := <-removed:
			t.Fatalf("remove finished before its commit barrier: %v", err)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		}
		used := f.requestAsync(apitoken.FleetConfigExport, minted.Secret)
		waitForLockWaiter(t, f, used, "use", minted.Token.ID)
		close(barrier.release)
		if err := <-removed; err != nil {
			t.Fatalf("remove: %v", err)
		}
		// The waiting use observes the committed revocation (401), or its
		// bounded lock wait expires first (409, retryable); never 204.
		if code := f.code(<-used); code != http.StatusUnauthorized && code != http.StatusConflict {
			t.Fatalf("use during uncommitted removal status=%d, want refusal", code)
		}
		var uses int
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM api_token_audit_events WHERE subject_token_id=$1 AND operation='use'`, minted.Token.ID).Scan(&uses); err != nil || uses != 0 {
			t.Fatalf("recorded uses=%d err=%v, want none", uses, err)
		}
		f.expectLifecycleRevocation(minted)
	})

	t.Run("apply holding its minter waits out removal without deadlock", func(t *testing.T) {
		f := newMinterLifecycleFixture(t)
		minted := f.mint(f.minter, "apply-in-flight", apitoken.FleetConfigApply)
		actor, err := f.tokens.AdmitApply(f.ctx, minted.Secret)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if err := f.tokens.RevalidateApplyInTx(f.ctx, tx, minted.Secret, actor); err != nil {
			t.Fatal(err)
		}
		removed := make(chan error, 1)
		go func() { removed <- f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, access.Remove) }()
		waitForLockWaiter(t, f, removed, "remove", minted.Token.ID)
		if err := tx.Commit(f.ctx); err != nil {
			t.Fatalf("apply commit beside removal: %v", err)
		}
		if err := <-removed; err != nil {
			t.Fatalf("remove after apply: %v", err)
		}
		if err := f.tokens.PreflightApply(f.ctx, minted.Secret); !errors.Is(err, apitoken.ErrUnauthorized) {
			t.Fatalf("post-removal apply preflight=%v, want unauthorized", err)
		}
		f.expectLifecycleRevocation(minted)
	})
}

// A lifecycle mutation that revokes tokens takes the subject's token locks
// before the subject's user row, the order apply revalidation takes them in
// (token, then minter FOR SHARE). Without the early token lock, a mutation
// that has locked the user waits for a token an in-flight apply holds while
// that apply waits for the user: a deadlock, and Postgres aborts one side.
//
// The trigger pauses the mutation at its user write, after the user row is
// locked and before any token revocation. An apply that starts meanwhile then
// has to queue behind the mutation's token lock (taken first) rather than
// hold the token; when the mutation resumes it commits and the apply finds its
// token revoked.
func TestAPITokenLifecycleLocksTokensBeforeUser(t *testing.T) {
	t.Parallel()
	const pauseKey = 346001
	for _, tc := range []struct {
		name   string
		action string
		role   authz.Role
	}{
		{"remove", access.Remove, ""},
		{"disable", access.Disable, ""},
		{"demote", "", authz.Operator},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newMinterLifecycleFixture(t)
			minted := f.mint(f.minter, "lock-order-apply", apitoken.FleetConfigApply)
			actor, err := f.tokens.AdmitApply(f.ctx, minted.Secret)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.h.MigrationPool().Exec(f.ctx, `
				CREATE FUNCTION pause_user_lifecycle() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN
					PERFORM pg_advisory_xact_lock_shared(346001);
					RETURN NEW;
				END
				$$;
				CREATE TRIGGER pause_user_lifecycle BEFORE UPDATE ON users
				FOR EACH ROW WHEN (OLD.state IS DISTINCT FROM NEW.state) EXECUTE FUNCTION pause_user_lifecycle();
				CREATE TRIGGER pause_assignment_change BEFORE UPDATE ON access_assignments
				FOR EACH ROW WHEN (OLD.role IS DISTINCT FROM NEW.role) EXECUTE FUNCTION pause_user_lifecycle()`); err != nil {
				t.Fatal(err)
			}
			gate, err := f.h.AdminPool().Acquire(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer gate.Release()
			if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_lock($1)`, pauseKey); err != nil {
				t.Fatal(err)
			}
			mutated := make(chan error, 1)
			go func() {
				if tc.role != "" {
					mutated <- f.assignRole(f.minter.UserID, tc.role)
					return
				}
				mutated <- f.access.ChangeLifecycle(f.ctx, f.actor, f.minter.UserID, tc.action)
			}()
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			for paused := false; !paused; {
				var count int
				if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory'`).Scan(&count); err != nil {
					t.Fatal(err)
				}
				paused = count > 0
				if !paused {
					select {
					case err := <-mutated:
						t.Fatalf("%s finished before pausing: %v", tc.name, err)
					case <-ticker.C:
					case <-f.ctx.Done():
						t.Fatal(f.ctx.Err())
					}
				}
			}

			applied := make(chan error, 1)
			applyTx, err := f.h.ApplicationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = applyTx.Rollback(f.ctx) }()
			go func() { applied <- f.tokens.RevalidateApplyInTx(f.ctx, applyTx, minted.Secret, actor) }()
			waitForLockWaiter(t, f, applied, "apply revalidation", minted.Token.ID)
			if _, err := gate.Exec(f.ctx, `SELECT pg_advisory_unlock($1)`, pauseKey); err != nil {
				t.Fatal(err)
			}

			select {
			case err := <-mutated:
				if err != nil {
					t.Fatalf("%s beside an in-flight apply: %v, want it to commit without a deadlock", tc.name, err)
				}
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			select {
			case err := <-applied:
				if !errors.Is(err, apitoken.ErrUnauthorized) {
					t.Fatalf("apply revalidation after %s=%v, want unauthorized", tc.name, err)
				}
			case <-f.ctx.Done():
				t.Fatal(f.ctx.Err())
			}
			f.expectLifecycleRevocation(minted)
		})
	}
}
