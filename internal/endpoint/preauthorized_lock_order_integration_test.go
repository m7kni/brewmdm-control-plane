package endpoint_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func TestPreauthorizedCompletionLocksRosterLeaseAndMinterBeforeAggregate(t *testing.T) {
	t.Parallel()
	fixture, _, prepare, authorizations := newPreparedLifecycleEnvironment(t, 1)
	coordinate := lifecycleCoordinate(t, authorizations[0])
	claim := initiateLifecycleClaim(t, prepare, coordinate)
	digest := consumeLifecycleClaimProof(t, fixture, claim)
	claimID := claim.Message["claimId"].(string)
	policy := testEnrollmentPolicyRecorder()
	challenge, err := endpoint.NewClaimConsumptionChallengeService(fixture.harness.ApplicationPool(), policy, nil).Issue(t.Context(), endpoint.ClaimConsumptionChallengeRequest{ClaimID: claimID, SecretDigest: digest, UnsignedBody: platformPrefixProposalBody()})
	if err != nil {
		t.Fatal(err)
	}

	// Only the real Complete call uses this pool. Identify its backend and
	// directly observe each wait rather than inferring progress from timing.
	const applicationName = "completion-roster-lock-order"
	config := fixture.harness.ApplicationPool().Config().Copy()
	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["application_name"] = applicationName
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	begin := func() (pgx.Tx, int32) {
		t.Helper()
		tx, err := fixture.harness.MigrationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
		var pid int32
		if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
			t.Fatal(err)
		}
		return tx, pid
	}
	lease, leasePID := begin()
	const leaseQuery = `SELECT singleton FROM group_protected_target_lease WHERE singleton FOR UPDATE`
	if _, err := lease.Exec(ctx, leaseQuery); err != nil {
		t.Fatal(err)
	}
	minter, minterPID := begin()
	if _, err := minter.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, fixture.session.UserID); err != nil {
		t.Fatal(err)
	}

	var result endpoint.ClaimCompletionResult
	var completionErr error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, completionErr = endpoint.NewClaimCompletionService(pool, audit.NewPostgresAppender(), policy).Complete(ctx, completionRequest(claimID, digest, fixedDigest(0x47)), floorBoundEnrollmentCommitmentVerifier{authorityVersion: challenge.DeviceAuthorityVersion, policyEpoch: challenge.ExpectedPolicyKeyEpoch})
	}()
	defer func() { cancel(); <-done }()
	wait := func(holder int32, statement string) int32 {
		t.Helper()
		ticker := time.NewTicker(10 * time.Millisecond)
		defer ticker.Stop()
		for {
			var pid int32
			if err := fixture.harness.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity
				WHERE datname=current_database() AND application_name=$1 AND query=$2
				AND wait_event_type='Lock' AND $3=ANY(pg_blocking_pids(pid))),0)`, applicationName, statement, holder).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			if pid != 0 {
				return pid
			}
			select {
			case <-done:
				t.Fatalf("completion left without waiting at %s: %v", statement, completionErr)
			case <-ctx.Done():
				t.Fatalf("completion did not wait at %s: %v", statement, ctx.Err())
			case <-ticker.C:
			}
		}
	}
	assertAggregateAvailable := func(tx pgx.Tx, waitSite string) {
		t.Helper()
		// This is the aggregate row an Owner's revoke needs. A
		// backend waiting on the lease or minter must not already hold it.
		var id uuid.UUID
		if err := tx.QueryRow(ctx, `SELECT id FROM preauthorized_enrollment_authorizations WHERE id=$1 FOR UPDATE NOWAIT`, coordinate.authorization.ID).Scan(&id); err != nil {
			t.Fatalf("aggregate unavailable while completion waits for the %s: %v", waitSite, err)
		}
	}
	completionPID := wait(leasePID, leaseQuery)
	assertAggregateAvailable(lease, "writer lease")
	if err := lease.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	const minterQuery = `SELECT id FROM users WHERE id=$1 FOR KEY SHARE`
	if pid := wait(minterPID, minterQuery); pid != completionPID {
		t.Fatalf("different completion backend at minter pin: %d, want %d", pid, completionPID)
	}
	assertAggregateAvailable(minter, "minter row")
	if err := minter.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	<-done
	if completionErr != nil || result.CredentialState != endpoint.CredentialIssued || result.SessionToken == "" || result.Receipt.DeviceID != claim.Message["deviceId"].(string) {
		t.Fatalf("completion after lock release did not issue the expected credential: %v", completionErr)
	}
	var revision int64
	var member bool
	if err := fixture.harness.ApplicationPool().QueryRow(ctx, `SELECT g.current_revision,
		EXISTS (SELECT 1 FROM device_group_memberships m WHERE m.group_id=g.id AND m.revision=g.current_revision AND m.endpoint_id=$2)
		FROM device_groups g WHERE g.id=$1`, fixture.groupID, result.Receipt.DeviceID).Scan(&revision, &member); err != nil || revision != 2 || !member {
		t.Fatalf("completion roster: revision=%d member=%t err=%v", revision, member, err)
	}
}
